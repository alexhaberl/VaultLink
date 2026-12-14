use super::*;
use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn fixture() -> (Arc<ServerConfig>, rustls::RootCertStore) {
    let directory = tempfile::tempdir().unwrap();
    let certificate_path = directory.path().join("certificate.pem");
    let key_path = directory.path().join("key.pem");
    let result = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-keyout",
        ])
        .arg(&key_path)
        .arg("-out")
        .arg(&certificate_path)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "test certificate generation failed"
    );
    let certificate =
        CertificateDer::from_pem_slice(&std::fs::read(certificate_path).unwrap()).unwrap();
    let key = PrivateKeyDer::from_pem_slice(&std::fs::read(key_path).unwrap()).unwrap();
    let mut tls =
        rustls::ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)
            .unwrap();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    (Arc::new(tls), roots)
}

fn client_config(
    roots: rustls::RootCertStore,
    provider: rustls::crypto::CryptoProvider,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> rustls::ClientConfig {
    let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    client
}

#[tokio::test]
async fn ordinary_tls_preserves_service_and_transfers_application_bytes() {
    let (tls, roots) = fixture();
    let acceptor = StandaloneTlsAcceptor::new(tls).unwrap();
    let client_config = client_config(
        roots,
        aws_lc_rs::default_provider(),
        rustls::DEFAULT_VERSIONS,
    );
    let (client, server) = tokio::io::duplex(4096);
    let server = async move {
        let service = Arc::new(String::from("http service"));
        let (mut stream, returned_service) =
            acceptor.accept(server, service.clone()).await.unwrap();
        assert!(Arc::ptr_eq(&service, &returned_service));
        let mut request = [0; 4];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        stream.write_all(b"pong").await.unwrap();
        stream.flush().await.unwrap();
    };
    let client = async move {
        let connector = rustls_acme::futures_rustls::TlsConnector::from(Arc::new(client_config));
        let mut stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), client.compat())
            .await
            .unwrap()
            .compat();
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut response = [0; 4];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"pong");
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn prefers_hybrid_for_tls13_and_keeps_classical_fallbacks() {
    let (tls, roots) = fixture();
    let acceptor = StandaloneTlsAcceptor::new(tls).unwrap();
    for (version, groups, expected) in [
        (
            &rustls::version::TLS13,
            vec![kx_group::X25519, kx_group::X25519MLKEM768],
            NamedGroup::X25519MLKEM768,
        ),
        (
            &rustls::version::TLS13,
            vec![kx_group::X25519],
            NamedGroup::X25519,
        ),
        (
            &rustls::version::TLS12,
            vec![kx_group::SECP256R1],
            NamedGroup::secp256r1,
        ),
    ] {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = groups;
        let connector = rustls_acme::futures_rustls::TlsConnector::from(Arc::new(client_config(
            roots.clone(),
            provider,
            &[version],
        )));
        let (client, server) = tokio::io::duplex(8192);
        let (accepted, connected) =
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                tokio::join!(
                    acceptor.accept(server, ()),
                    connector.connect(ServerName::try_from("localhost").unwrap(), client.compat())
                )
            })
            .await
            .unwrap();
        accepted.unwrap();
        let client = connected.unwrap();
        let (_, connection) = client.get_ref();
        assert_eq!(connection.protocol_version(), Some(version.version));
        assert_eq!(
            connection.negotiated_key_exchange_group().unwrap().name(),
            expected
        );
    }
}

#[tokio::test]
async fn completed_acme_challenge_never_reaches_the_http_service() {
    let (tls, roots) = fixture();
    let acceptor = StandaloneTlsAcceptor::new(tls)
        .unwrap()
        .with_acme_validation();
    let mut client_config = client_config(
        roots,
        aws_lc_rs::default_provider(),
        rustls::DEFAULT_VERSIONS,
    );
    client_config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let (client, server) = tokio::io::duplex(4096);
    let connector = rustls_acme::futures_rustls::TlsConnector::from(Arc::new(client_config));
    let (accepted, connected) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(
            acceptor.accept(server, ()),
            connector.connect(ServerName::try_from("localhost").unwrap(), client.compat())
        )
    })
    .await
    .unwrap();
    let error = accepted.expect_err("ACME challenge reached the HTTP service");
    assert_eq!(error.to_string(), "TLS-ALPN-01 validation request");
    let stream = connected.expect("ACME validation handshake failed");
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"acme-tls/1"[..]));
}

#[test]
fn certificate_reload_updates_both_handshake_configs() {
    let (tls, _) = fixture();
    let acceptor = StandaloneTlsAcceptor::new(tls).unwrap();
    let (replacement, _) = fixture();
    let resolver = replacement.cert_resolver.clone();
    acceptor.reload(replacement).unwrap();
    let configs = acceptor.configs.load();
    assert!(Arc::ptr_eq(&configs.default.cert_resolver, &resolver));
    assert!(Arc::ptr_eq(&configs.hybrid.cert_resolver, &resolver));
}

#[tokio::test]
async fn malformed_handshake_is_rejected() {
    let (tls, _) = fixture();
    let acceptor = StandaloneTlsAcceptor::new(tls).unwrap();
    let (mut client, server) = tokio::io::duplex(4096);
    client.write_all(b"not a TLS handshake").await.unwrap();
    drop(client);
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        acceptor.accept(server, ()),
    )
    .await
    .unwrap();
    assert!(result.is_err());
}
