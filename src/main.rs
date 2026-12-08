use axum_server::tls_rustls::RustlsConfig;
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::{info, warn};

use league_voice_recorder_backend::bot_shield::IPIntelService;
use league_voice_recorder_backend::config::Config;
use league_voice_recorder_backend::db::init_db;
use league_voice_recorder_backend::notifications::DiscordNotifier;
use league_voice_recorder_backend::security::{
    InMemoryRateLimiter, generate_self_signed_cert, validate_tls_certificates,
};
use league_voice_recorder_backend::{AppState, create_app};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,rustls=error"));
    let ansi_enabled = std::env::var("NO_COLOR").is_err();
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_ansi(ansi_enabled)
        .init();

    let config = Config::from_env().map_err(|e| format!("Configuration error: {e}"))?;
    config.ensure_directories()?;

    let db = init_db(&config.database_path()).await?;
    info!(
        "Database initialized at {}",
        config.database_path().display()
    );

    let rate_limiter = InMemoryRateLimiter::new();
    let _ = rate_limiter.load_banned_ips_from_db(&db).await;

    let ip_intel = IPIntelService::new();
    let _ = ip_intel.load_cache_from_db(&db).await;

    let discord = DiscordNotifier::from_config(&config);

    info!(
        "League Voice Recorder Backend v{} initialized",
        env!("CARGO_PKG_VERSION")
    );

    let state = AppState {
        config: Arc::new(config.clone()),
        db,
        rate_limiter,
        ip_intel,
        discord,
    };

    // TLS Certificate Management
    let cert_path = &config.ssl_cert;
    let key_path = &config.ssl_key;

    if (config.dev_self_signed_cert || config.is_development())
        && (!cert_path.exists() || !key_path.exists())
    {
        generate_self_signed_cert(cert_path, key_path, &config.domain_name)
            .map_err(|e| format!("Dev certificate generation failed: {e}"))?;
    }

    if config.is_production() {
        match validate_tls_certificates(cert_path, key_path) {
            Ok(fingerprint) => {
                info!(
                    "Production TLS configuration validated (SHA-256: {})",
                    fingerprint
                );
            }
            Err(e) => {
                tracing::error!("Production TLS validation failed: {}", e);
                return Err(format!("Production TLS validation failed: {e}").into());
            }
        }
    }

    let app = create_app(state);
    let addr = SocketAddr::from(([0, 0, 0, 0], config.port));
    let std_listener = bind_tcp_listener(addr, config.reuse_port)?;

    if cert_path.exists() && key_path.exists() {
        let rustls_config = RustlsConfig::from_pem_file(cert_path, key_path).await?;
        let handle = axum_server::Handle::new();
        let shutdown_handle = handle.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            info!("Shutdown signal received — draining active connections...");
            shutdown_handle.graceful_shutdown(Some(std::time::Duration::from_secs(30)));
        });

        info!(
            "Listening on https://{} (native TLS 1.3 direct port, reuse_port={})",
            addr, config.reuse_port
        );
        axum_server::from_tcp_rustls(std_listener, rustls_config)?
            .handle(handle)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await?;
    } else {
        warn!(
            "Starting server in unencrypted HTTP mode on http://{} (development/test only, reuse_port={})",
            addr, config.reuse_port
        );
        std_listener.set_nonblocking(true)?;
        let listener = tokio::net::TcpListener::from_std(std_listener)?;
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    }

    Ok(())
}

/// Bind a TCP listener with optional `SO_REUSEPORT` (Linux/Unix) so multiple
/// replicas can share the same host port for zero-downtime rolling updates.
fn bind_tcp_listener(
    addr: SocketAddr,
    reuse_port: bool,
) -> Result<std::net::TcpListener, Box<dyn std::error::Error>> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;

    #[cfg(unix)]
    if reuse_port {
        socket.set_reuse_port(true)?;
    }

    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    Ok(socket.into())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
