//! LANS lobby + UDP relay server binary.

#[cfg(windows)]
mod win_service;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use clap::Parser;
use lans_server::{AppState, ServerConfig, build_router, run_relay};
use tokio::net::{TcpListener, UdpSocket};

#[derive(Debug, Parser)]
#[command(name = "lans-server", version, about = "LANS lobby and relay server")]
struct Args {
    /// HTTP listen address for the lobby API.
    #[arg(long, default_value = "127.0.0.1:8080")]
    http: SocketAddr,
    /// UDP listen address for the relay.
    #[arg(long, default_value = "127.0.0.1:40000")]
    udp: SocketAddr,
    /// State persistence file passed on the command line (optional).
    #[arg(long)]
    state_file: Option<PathBuf>,
    /// Relay address announced to clients (defaults to the UDP listen address).
    #[arg(long)]
    public_relay: Option<String>,
    /// Sustained UDP relay data rate per member (packets per second).
    #[arg(long, default_value_t = 2000)]
    relay_rate: u32,
    /// UDP relay data burst per member (packets).
    #[arg(long, default_value_t = 4000)]
    relay_burst: u32,
    /// Maximum number of active networks kept in memory.
    #[arg(long, default_value_t = 1000)]
    max_networks: usize,
    /// General HTTP API rate per client IP (requests per second).
    #[arg(long, default_value_t = 200)]
    http_rate: u32,
    /// General HTTP API burst per client IP (requests).
    #[arg(long, default_value_t = 400)]
    http_burst: u32,
    /// HTTP rate for network creation/join attempts per client IP (per second).
    #[arg(long, default_value_t = 10)]
    http_auth_rate: u32,
    /// Burst for network creation/join attempts per client IP.
    #[arg(long, default_value_t = 20)]
    http_auth_burst: u32,
    /// Trust the first address in X-Forwarded-For (when running behind Caddy).
    #[arg(long)]
    trust_proxy: bool,
    /// Run as a Windows service (invoked by the Service Control Manager).
    #[arg(long)]
    service: bool,
    /// Windows: install and start the LANSServer service with these flags.
    #[arg(long)]
    install_service: bool,
    /// Windows: stop and remove the LANSServer service.
    #[arg(long)]
    uninstall_service: bool,
    /// Windows: print the state of the LANSServer service.
    #[arg(long)]
    service_status: bool,
}

fn absolute_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let state_file = args.state_file.as_deref().map(absolute_path);
    let public_relay = args
        .public_relay
        .clone()
        .unwrap_or_else(|| args.udp.to_string());
    let config = ServerConfig {
        public_relay,
        state_file,
        relay_rate: args.relay_rate,
        relay_burst: args.relay_burst,
        max_networks: args.max_networks,
        http_rate: args.http_rate,
        http_burst: args.http_burst,
        http_auth_rate: args.http_auth_rate,
        http_auth_burst: args.http_auth_burst,
        trust_proxy: args.trust_proxy,
        ..ServerConfig::default()
    };

    #[cfg(windows)]
    {
        if args.uninstall_service {
            win_service::uninstall().map_err(std::io::Error::other)?;
            return Ok(());
        }
        if args.service_status {
            win_service::status().map_err(std::io::Error::other)?;
            return Ok(());
        }
        if args.install_service {
            win_service::install(args.http, args.udp, &config).map_err(std::io::Error::other)?;
            return Ok(());
        }
        if args.service {
            win_service::run_dispatcher(args.http, args.udp, config)
                .map_err(std::io::Error::other)?;
            return Ok(());
        }
    }
    #[cfg(not(windows))]
    {
        if args.service || args.install_service || args.uninstall_service || args.service_status {
            return Err("Windows service options are only supported on Windows".into());
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
        println!("lans-server: shutting down");
    };
    if let Err(err) = runtime.block_on(serve_until(
        args.http,
        args.udp,
        AppState::new(config),
        shutdown,
    )) {
        return Err(err.to_string().into());
    }
    Ok(())
}

async fn serve_until(
    http_addr: SocketAddr,
    udp_addr: SocketAddr,
    state: AppState,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let http_listener = TcpListener::bind(http_addr).await?;
    let udp_socket = UdpSocket::bind(udp_addr).await?;
    let local_http = http_listener.local_addr()?;
    let local_udp = udp_socket.local_addr()?;
    let public_relay = state.config().public_relay.clone();
    println!("lans-server: http http://{local_http}");
    println!("lans-server: udp relay {local_udp} (announced as {public_relay})");
    if let Some(path) = &state.config().state_file {
        println!("lans-server: state file {}", path.display());
    }

    let relay_state = state.clone();
    tokio::spawn(async move {
        if let Err(err) = run_relay(relay_state, udp_socket).await {
            eprintln!("lans-server: relay stopped: {err}");
        }
    });

    let app = build_router(state);
    axum::serve(
        http_listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await?;
    Ok(())
}
