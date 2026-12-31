use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicBool, Ordering};

async fn run_bootstrap_health() -> io::Result<()> {
    let version = env!("CARGO_PKG_VERSION");
    let router = axum::Router::new()
        .route(
            "/api/v2/health/live",
            axum::routing::get(move || async move {
                axum::Json(serde_json::json!({"ok": true, "version": version}))
            }),
        )
        .route(
            "/api/v2/health/ready",
            axum::routing::get(move || async move {
                (
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    axum::Json(serde_json::json!({"ok": false, "version": version})),
                )
            }),
        );
    let address: std::net::SocketAddr = config::PROXY_HEALTH_ADDRESS
        .parse()
        .expect("constant health address");
    let mut server = axum_server::bind(address)
        .map(|acceptor| ConnectionLimitAcceptor::new(acceptor, None))
        .http1_only();
    harden_http_server(&mut server);
    server.serve(router.into_make_service()).await
}

async fn local_health_check(args: &[String]) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let path = match args.get(2).map(String::as_str) {
        Some("--live") if args.len() == 3 => "/api/v2/health/live",
        Some("--ready") if args.len() == 3 => "/api/v2/health/ready",
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: vaultlink health-check --live|--ready",
            ))
        }
    };
    let mut stream = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::TcpStream::connect(config::PROXY_HEALTH_ADDRESS),
    )
    .await??;
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    tokio::time::timeout(Duration::from_secs(3), stream.write_all(request.as_bytes())).await??;
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        stream.take(4097).read_to_end(&mut response),
    )
    .await??;
    if response.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "health response exceeds limit",
        ));
    }
    let text = std::str::from_utf8(&response).map_err(io::Error::other)?;
    let body = format!(
        "{{\"ok\":true,\"version\":\"{}\"}}",
        env!("CARGO_PKG_VERSION")
    );
    if !text.starts_with("HTTP/1.1 200 ") || !text.ends_with(&body) {
        return Err(io::Error::other("local health check failed"));
    }
    Ok(())
}

fn bind_protected_proxy_socket(
    path: &std::path::Path,
) -> io::Result<std::os::unix::net::UnixListener> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("Unix proxy socket has no parent"))?;
    for ancestor in parent.ancestors() {
        let metadata = std::fs::symlink_metadata(ancestor)?;
        if !metadata.file_type().is_dir() || metadata.permissions().mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Unix proxy socket ancestors must be directories without group/world write access",
            ));
        }
    }
    let metadata = std::fs::symlink_metadata(parent)?;
    if metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.gid() != rustix::process::getegid().as_raw()
        || metadata.permissions().mode() & 0o777 != 0o750
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied,
            "Unix proxy socket directory must be owned by the service and proxy group with mode 0750"));
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    let socket = std::fs::symlink_metadata(path)?;
    if !socket.file_type().is_socket()
        || socket.uid() != rustix::process::geteuid().as_raw()
        || socket.gid() != rustix::process::getegid().as_raw()
        || socket.permissions().mode() & 0o777 != 0o660
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unix proxy socket ownership or permissions changed",
        ));
    }
    listener.set_nonblocking(true)?;
    Ok(listener)
}

async fn serve_proxy_application(
    config: &Config,
    state: AppState,
    cleanup: vaultlink::storage_cleanup::StorageCleanupCoordinator,
    app: axum::Router,
) -> Result<(), Box<dyn std::error::Error>> {
    serve_proxy_until(
        config,
        state,
        cleanup,
        app,
        config::PROXY_HEALTH_ADDRESS.parse()?,
        shutdown_signal(),
    )
    .await
}

async fn serve_proxy_until(
    config: &Config,
    state: AppState,
    cleanup: vaultlink::storage_cleanup::StorageCleanupCoordinator,
    app: axum::Router,
    health_addr: std::net::SocketAddr,
    stop: impl Future<Output = ()>,
) -> Result<(), Box<dyn std::error::Error>> {
    let listening = Arc::new(AtomicBool::new(false));
    let transport = config
        .reverse_proxy
        .transport
        .as_ref()
        .ok_or("proxy transport missing")?;
    // Both listeners must drain the same set of active connections. In particular,
    // a quiet health listener finishing first must not truncate an HTTP response.
    let control = axum_server::Control::new();
    let application: Pin<Box<dyn Future<Output = io::Result<()>> + Send>> = match transport {
        ProxyTransport::Unix {
            socket_path,
            proxy_uids,
        } => {
            install_noop_sighup_handler("Unix proxy transport does not reload certificates");
            let listener = bind_protected_proxy_socket(socket_path)?;
            let handle = axum_server::Handle::with_control(control.clone());
            let mut server = axum_server::from_unix(listener)?
                .map(|_| UnixProxyAcceptor::new(proxy_uids.clone()))
                .http1_only();
            harden_http_server(&mut server);
            mark_proxy_ready(handle.clone(), listening.clone());
            Box::pin(server.handle(handle).serve(app.into_make_service()))
        }
        ProxyTransport::Mtls {
            client_ca_file,
            client_fingerprints,
            handshake_timeout_seconds,
        } => {
            install_noop_sighup_handler("mTLS trust configuration requires a coordinated restart");
            let addr: std::net::SocketAddr = config.server.listen_address.parse()?;
            let tls = load_proxy_mtls_config(config, client_ca_file, client_fingerprints).await?;
            let handshake_timeout = Duration::from_secs(handshake_timeout_seconds.unwrap_or(10));
            let handle = axum_server::Handle::with_control(control.clone());
            let mut server = axum_server::bind_rustls(addr, tls)
                .map(|acceptor| {
                    MtlsProxyAcceptor::new(ConnectionLimitAcceptor::new_mtls(
                        acceptor.handshake_timeout(handshake_timeout),
                        handshake_timeout,
                    ))
                })
                .http1_only();
            harden_http_server(&mut server);
            mark_proxy_ready(handle.clone(), listening.clone());
            Box::pin(server.handle(handle).serve(app.into_make_service()))
        }
    };

    let mut health = axum_server::bind(health_addr)
        .map(|acceptor| ConnectionLimitAcceptor::new(acceptor, None))
        .http1_only();
    harden_http_server(&mut health);
    let health = health
        .handle(axum_server::Handle::with_control(control.clone()))
        .serve(vaultlink::api::local_health_router(&state, listening).into_make_service());
    run_proxy_pair(application, health, control, cleanup, stop).await?;
    Ok(())
}

fn mark_proxy_ready<A: axum_server::Address + Send + 'static>(
    handle: axum_server::Handle<A>,
    ready: Arc<AtomicBool>,
) {
    tokio::spawn(async move {
        if handle.listening().await.is_some() {
            ready.store(true, Ordering::Release);
        }
    });
}

async fn run_proxy_pair(
    application: impl Future<Output = io::Result<()>>,
    health: impl Future<Output = io::Result<()>>,
    control: axum_server::Control,
    cleanup: vaultlink::storage_cleanup::StorageCleanupCoordinator,
    stop: impl Future<Output = ()>,
) -> io::Result<()> {
    let servers = async { tokio::try_join!(application, health).map(|_| ()) };
    tokio::pin!(servers);
    let result = tokio::select! {
        result = &mut servers => result,
        () = stop => {
            tracing::info!("shutdown signal received; draining active connections");
            cleanup.request_shutdown();
            control.graceful_shutdown(None);
            // Bound the entire drain once, including a stalled second listener.
            tokio::time::timeout(SERVER_DRAIN_TIMEOUT, servers).await.unwrap_or_else(|_| {
                Err(io::Error::new(io::ErrorKind::TimedOut, "proxy drain timed out"))
            })
        }
    };
    cleanup.request_shutdown();
    // Also stop spawned connection tasks on a bind/serve error or timeout.
    control.shutdown();
    result
}

#[cfg(test)]
mod proxy_socket_tests {
    use super::*;

    #[tokio::test]
    async fn idle_health_listener_does_not_cancel_an_inflight_response() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let socket_dir = tempfile::tempdir_in(std::env::var("HOME").unwrap()).unwrap();
        std::fs::set_permissions(socket_dir.path(), std::fs::Permissions::from_mode(0o750))
            .unwrap();
        let socket = socket_dir.path().join("drain.sock");
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let mut config = Config::load("config/development.toml").unwrap();
        config.storage.root_mount_path = root.path().into();
        config.storage.internal_directory = Some(root.path().join(".vaultlink-internal"));
        config.storage.data_directory = data.path().into();
        let state = AppState::new(config.clone()).unwrap();
        let cleanup = state.storage_cleanup_coordinator();
        config.reverse_proxy.transport = Some(ProxyTransport::Unix {
            socket_path: socket.clone(),
            proxy_uids: vec![rustix::process::geteuid().as_raw()],
        });
        let started = Arc::new(tokio::sync::Notify::new());
        let stop = started.clone();
        let app = axum::Router::new().route(
            "/",
            axum::routing::get(move || async move {
                started.notify_one();
                tokio::time::sleep(Duration::from_millis(100)).await;
                "completed"
            }),
        );
        let serve = serve_proxy_until(
            &config,
            state,
            cleanup,
            app,
            "127.0.0.1:0".parse().unwrap(),
            stop.notified(),
        );
        let request = async {
            while !socket.exists() {
                tokio::task::yield_now().await;
            }
            let mut client = tokio::net::UnixStream::connect(socket).await.unwrap();
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert!(response.ends_with(b"completed"));
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(serve, request)
        })
        .await
        .unwrap();
        result.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn proxy_listeners_share_a_single_drain_deadline() {
        let start = tokio::time::Instant::now();
        let error = run_proxy_pair(
            std::future::pending(),
            async { Ok(()) },
            axum_server::Control::new(),
            vaultlink::storage_cleanup::StorageCleanupCoordinator::new(),
            std::future::ready(()),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), SERVER_DRAIN_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_listener_error_during_drain_is_reported() {
        let result = run_proxy_pair(
            async { Ok(()) },
            async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Err(io::Error::from(io::ErrorKind::AddrInUse))
            },
            axum_server::Control::new(),
            vaultlink::storage_cleanup::StorageCleanupCoordinator::new(),
            std::future::ready(()),
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AddrInUse);
    }

    #[tokio::test]
    async fn unix_acceptor_uses_kernel_peer_uid() {
        let current_uid = rustix::process::geteuid().as_raw();
        let other_uid = if current_uid == 10002 { 10003 } else { 10002 };
        let (rejected_stream, _peer) = tokio::net::UnixStream::pair().unwrap();
        let rejected = UnixProxyAcceptor::new(vec![other_uid])
            .accept(rejected_stream, ())
            .await;
        assert!(matches!(rejected, Err(error) if error.kind() == io::ErrorKind::PermissionDenied));

        let (accepted_stream, _peer) = tokio::net::UnixStream::pair().unwrap();
        let accepted = UnixProxyAcceptor::new(vec![current_uid])
            .accept(accepted_stream, ())
            .await;
        assert!(accepted.is_ok());
    }

    #[tokio::test]
    async fn unix_acceptor_distinguishes_separate_process_uids() {
        use std::os::unix::process::CommandExt;

        if std::process::Command::new("python3")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = directory.path().join("uid-test.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777)).unwrap();

        let current = rustix::process::geteuid().as_raw();
        // Root can vary the peer identity. Unprivileged runners exercise the
        // same real child connection against matching and mismatched lists.
        let cases = if current == 0 {
            [(11002, 11002, true), (11003, 11002, false)]
        } else {
            [(current, current, true), (current, 0, false)]
        };
        for (uid, permitted, allowed) in cases {
            let mut child = std::process::Command::new("python3");
            child.arg("-c").arg(
                "import socket,sys,time; peer=socket.socket(socket.AF_UNIX); peer.connect(sys.argv[1]); time.sleep(0.2)",
            );
            child.arg(&path);
            if current == 0 {
                child.uid(uid).gid(uid);
            }
            let mut child = child.spawn().unwrap();
            let (stream, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let accepted = UnixProxyAcceptor::new(vec![permitted])
                .accept(stream, ())
                .await;
            if allowed {
                assert!(accepted.is_ok(), "expected authorization for UID {uid}");
            } else {
                assert!(
                    matches!(accepted, Err(error) if error.kind() == io::ErrorKind::PermissionDenied)
                );
            }
            assert!(child.wait().unwrap().success());
        }
    }

    #[test]
    fn unix_socket_rejects_unsafe_directory_and_existing_entries() {
        let home = std::env::var_os("HOME").expect("test HOME");
        let directory = tempfile::Builder::new()
            .prefix("vaultlink-proxy-test-")
            .tempdir_in(std::path::PathBuf::from(home))
            .unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        let socket = directory.path().join("proxy.sock");
        let listener = bind_protected_proxy_socket(&socket).unwrap();
        let metadata = std::fs::symlink_metadata(&socket).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o660);
        assert!(bind_protected_proxy_socket(&socket).is_err());
        drop(listener);
        std::fs::remove_file(&socket).unwrap();

        std::os::unix::fs::symlink(directory.path().join("missing"), &socket).unwrap();
        assert!(bind_protected_proxy_socket(&socket).is_err());
        std::fs::remove_file(&socket).unwrap();
        std::fs::write(&socket, b"foreign entry").unwrap();
        assert!(bind_protected_proxy_socket(&socket).is_err());
        std::fs::remove_file(&socket).unwrap();

        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(bind_protected_proxy_socket(&socket).is_err());
    }
}
