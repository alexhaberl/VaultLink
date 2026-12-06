use std::{future::Future, io, pin::Pin, sync::Arc};

use arc_swap::ArcSwap;
use axum_server::accept::Accept;
use rustls::{
    crypto::{aws_lc_rs, aws_lc_rs::kx_group, ActiveKeyExchange, SupportedKxGroup},
    NamedGroup, ProtocolVersion, ServerConfig,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

type TlsStream<I> = Compat<rustls_acme::futures_rustls::server::TlsStream<Compat<I>>>;

// rustls-acme's optional Axum adapter still implements axum-server 0.8's trait.
// Use its low-level TLS API to select the server configuration after ClientHello.
#[derive(Clone)]
pub(super) struct StandaloneTlsAcceptor {
    configs: Arc<ArcSwap<ServerTlsConfigs>>,
    validation_tls: Option<Arc<ServerConfig>>,
}

struct ServerTlsConfigs {
    default: Arc<ServerConfig>,
    hybrid: Arc<ServerConfig>,
}

impl ServerTlsConfigs {
    fn new(default: Arc<ServerConfig>) -> Result<Self, rustls::Error> {
        // Rustls 0.23 selects TLS 1.3 groups in client order. When a client
        // advertises the hybrid group, use a config that only offers it for
        // TLS 1.3 and retains the standard groups for TLS 1.2.
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![
            kx_group::X25519MLKEM768,
            &TLS12_X25519,
            &TLS12_SECP256R1,
            &TLS12_SECP384R1,
        ];
        let mut hybrid = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(default.cert_resolver.clone());
        hybrid.alpn_protocols = default.alpn_protocols.clone();
        Ok(Self {
            default,
            hybrid: Arc::new(hybrid),
        })
    }
}

impl StandaloneTlsAcceptor {
    pub(super) fn new(tls: Arc<ServerConfig>) -> Result<Self, rustls::Error> {
        Ok(Self {
            configs: Arc::new(ArcSwap::from_pointee(ServerTlsConfigs::new(tls)?)),
            validation_tls: None,
        })
    }

    pub(super) fn reload(&self, tls: Arc<ServerConfig>) -> Result<(), rustls::Error> {
        self.configs.store(Arc::new(ServerTlsConfigs::new(tls)?));
        Ok(())
    }

    pub(super) fn with_acme_validation(mut self) -> Self {
        let mut validation_tls = (*self.configs.load().default).clone();
        validation_tls.alpn_protocols = vec![rustls_acme::acme::ACME_TLS_ALPN_NAME.to_vec()];
        self.validation_tls = Some(Arc::new(validation_tls));
        self
    }
}

#[derive(Debug)]
struct Tls12Group(&'static dyn SupportedKxGroup);

static TLS12_X25519: Tls12Group = Tls12Group(kx_group::X25519);
static TLS12_SECP256R1: Tls12Group = Tls12Group(kx_group::SECP256R1);
static TLS12_SECP384R1: Tls12Group = Tls12Group(kx_group::SECP384R1);

impl SupportedKxGroup for Tls12Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        self.0.start()
    }

    fn name(&self) -> NamedGroup {
        self.0.name()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_2 && self.0.usable_for_version(version)
    }
}

impl<I, S> Accept<I, S> for StandaloneTlsAcceptor
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Send + 'static,
{
    type Stream = TlsStream<I>;
    type Service = S;
    type Future =
        Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send + 'static>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let handshake = rustls_acme::futures_rustls::LazyConfigAcceptor::new(
            rustls::server::Acceptor::default(),
            stream.compat(),
        );
        let acceptor = self.clone();
        Box::pin(async move {
            let handshake = handshake.await?;
            let hello = handshake.client_hello();
            if let Some(validation_tls) = acceptor
                .validation_tls
                .filter(|_| rustls_acme::is_tls_alpn_challenge(&hello))
            {
                handshake.into_stream(validation_tls).await?;
                // Validation ends at TLS; it must never invoke the HTTP service.
                return Err(io::Error::other("TLS-ALPN-01 validation request"));
            }
            let config = {
                let configs = acceptor.configs.load();
                if hello
                    .named_groups()
                    .is_some_and(|groups| groups.contains(&NamedGroup::X25519MLKEM768))
                {
                    configs.hybrid.clone()
                } else {
                    configs.default.clone()
                }
            };
            let stream = handshake.into_stream(config).await?;
            Ok((stream.compat(), service))
        })
    }
}

#[cfg(test)]
#[path = "tests/tls_acceptor.rs"]
mod tests;
