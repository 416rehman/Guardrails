// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tracing_subscriber::EnvFilter;
use url::Url;

use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::peer_auth::Profile;

use grdr_proxy::control_ipc_server::{bind_local_control_endpoint, serve_local_control_once};
use grdr_proxy::egress::EgressGuardConfig;
use grdr_proxy::local_control::poll_daemon_local_once;
use grdr_proxy::otlp::{OtlpCollectorConfig, OtlpUpstreamShipper};
use grdr_proxy::router::{ProxyGatewayState, build_proxy_router};
use grdr_proxy::scm_supervision::connect_pipe_supervision;
use grdr_proxy::tls_ca::TlsInterceptionMode;
use grdr_proxy::tunnel::{UpstreamProxyConfig, run_tunnel_listener};
use grdr_proxy::web_bot_auth::WebBotAuthSigner;
use grdr_proxy::{
    CODE_PROXY_TRANSPORT, DEFAULT_DECIDE_TIMEOUT_MS, IpcProxyDecisionClient, ProxyError,
};

const CONTROL_SERVE_TIMEOUT_MS: u64 = 500;
const CONTROL_POLL_MIN_MS: u64 = 500;
const CONTROL_POLL_MAX_MS: u64 = 60_000;

const LOOPBACK_ADDRESSES: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
];

#[cfg(target_os = "linux")]
const ADDRESS_FAMILY_UNSUPPORTED: i32 = 97;
#[cfg(target_os = "macos")]
const ADDRESS_FAMILY_UNSUPPORTED: i32 = 47;
#[cfg(windows)]
const ADDRESS_FAMILY_UNSUPPORTED: i32 = 10047;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum LoopbackMode {
    Available,
    DualStack,
}

#[derive(Debug, Parser)]
#[command(
    name = "grdr-proxy",
    about = "Guardrails explicit base-URL HTTP gateway, OTLP receiver, and CONNECT/SOCKS5 proxy"
)]
// grdr:allow-s4 independent CLI boolean flags parsed by clap
struct Cli {
    /// Loopback port for the HTTP + OTLP + McpRelay gateway listener.
    #[arg(long, default_value_t = 18080)]
    http_port: u16,
    /// Loopback port for the CONNECT / SOCKS5 tunnel listener.
    #[arg(long, default_value_t = 18081)]
    tunnel_port: u16,
    /// Use available loopback addresses or require both IPv4 and IPv6.
    #[arg(long, value_enum, default_value = "available")]
    loopback_mode: LoopbackMode,
    /// Optional non-Protected override for grdr-daemon Decide IPC endpoint.
    #[arg(long)]
    daemon_endpoint: Option<String>,
    /// Optional non-Protected override for grdr-daemon Local IPC endpoint.
    #[arg(long)]
    local_endpoint: Option<String>,
    /// Optional peer-verified Local IPC endpoint where daemon pushes proxy control updates.
    #[arg(long)]
    control_endpoint: Option<String>,
    /// Optional non-Protected floor state directory override.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Enforce Protected profile (prohibits endpoint or floor directory overrides).
    #[arg(long, default_value_t = false)]
    protected: bool,
    /// Timeout in milliseconds waiting for daemon decisions before failing closed / floor.
    #[arg(long, default_value_t = DEFAULT_DECIDE_TIMEOUT_MS)]
    timeout_ms: u64,
    /// Optional OTLP HTTP upstream collector base URL (e.g. https://otlp.internal:4318).
    #[arg(long)]
    otlp_collector_url: Option<String>,
    /// Optional env var holding a base64 Ed25519 seed for RFC 9421 Web Bot Auth signing.
    #[arg(long)]
    web_bot_auth_seed_env: Option<String>,
    /// Optional Signature-Agent URL emitted with RFC 9421 Web Bot Auth signatures.
    #[arg(long)]
    signature_agent: Option<String>,
    /// Poll interval in milliseconds for fetching control updates via daemon Local IPC.
    #[arg(long, default_value_t = 5_000)]
    control_poll_ms: u64,
    /// Enable selective ephemeral leaf-CA TLS interception (Protected profile only).
    #[arg(long, default_value_t = false)]
    selective_tls_mitm: bool,
    /// Optional env var holding a shared bearer secret for stateless cloud gateway adapters.
    #[arg(long)]
    gateway_secret_env: Option<String>,
    /// Exit cleanly when stdin closes (used when supervised by grdr-daemon).
    #[arg(long, default_value_t = false)]
    exit_with_parent: bool,
    /// Single-instance private named pipe for Windows SCM / daemon supervision.
    #[arg(long)]
    ipc_pipe: Option<String>,
    /// Dispatch as a Windows SCM service.
    #[arg(long, default_value_t = false)]
    service: bool,
}

struct LoopbackListeners {
    port: u16,
    sockets: Vec<TcpListener>,
}

fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    if let Err(error) = grdr_peer_os::process_name::adopt_launch_name() {
        tracing::debug!(%error, "cannot set the process name");
    }

    let cli = Cli::parse();
    #[cfg(windows)]
    if grdr_peer_os::win_worker_containment::should_dispatch_as_scm_worker(
        grdr_wire::windows_identity::WindowsServiceRole::Proxy,
        cli.service,
        cli.ipc_pipe.as_deref(),
    ) {
        let Ok(ids) = grdr_wire::windows_identity::DeclaredWindowsIdentities::embedded() else {
            eprintln!("declared Windows identities unavailable");
            return std::process::ExitCode::FAILURE;
        };
        let Some(service_name) = ids
            .service(grdr_wire::windows_identity::WindowsServiceRole::Proxy)
            .map(|svc| svc.service_name.clone())
        else {
            eprintln!("missing declared proxy SCM service name");
            return std::process::ExitCode::FAILURE;
        };
        let base_protected = cli.protected;
        let service_label = service_name.clone();
        match grdr_os_service::win_scm::try_dispatch_service_with_args(
            &service_name,
            move |scm_args| {
                let mut argv = vec!["grdr-proxy".to_owned()];
                if base_protected && !scm_args.iter().any(|arg| arg == "--protected") {
                    argv.push("--protected".to_owned());
                }
                argv.extend(scm_args);
                let parsed = Cli::try_parse_from(argv).map_err(|err| {
                    grdr_os_service::ServiceError::NotifyFailed(format!(
                        "invalid SCM start arguments for {service_label}: {err}"
                    ))
                })?;
                if parsed.ipc_pipe.is_none() {
                    return Err(grdr_os_service::ServiceError::NotifyFailed(format!(
                        "{service_label} started by SCM without --ipc-pipe"
                    )));
                }
                run_proxy_sync(parsed, true)
                    .map_err(|err| grdr_os_service::ServiceError::NotifyFailed(err.to_string()))
            },
        ) {
            Ok(grdr_os_service::win_scm::ScmDispatchOutcome::Dispatched) => {
                return std::process::ExitCode::SUCCESS;
            }
            Ok(grdr_os_service::win_scm::ScmDispatchOutcome::NotStartedByScm) => {}
            Err(err) => {
                eprintln!("{err}");
                return std::process::ExitCode::FAILURE;
            }
        }
    }

    match run_proxy_sync(cli, false) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run_proxy_sync(cli: Cli, is_scm_service: bool) -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(run_proxy(cli, is_scm_service))
}

async fn run_proxy(cli: Cli, is_scm_service: bool) -> Result<(), Box<dyn std::error::Error>> {
    let profile = if cli.protected {
        Profile::Protected
    } else {
        Profile::User
    };
    let pending_pipe = match cli.ipc_pipe {
        Some(pipe_name) => Some(connect_pipe_supervision(
            pipe_name,
            profile,
            is_scm_service,
        )?),
        None => None,
    };
    let http = bind_loopback_listeners("HTTP", cli.http_port, cli.loopback_mode, TcpListener::bind)
        .await?;
    let tunnel = bind_loopback_listeners(
        "tunnel",
        cli.tunnel_port,
        cli.loopback_mode,
        TcpListener::bind,
    )
    .await?;

    let env_map: BTreeMap<String, String> = std::env::vars().collect();
    let upstream_chain = UpstreamProxyConfig::try_from_env_map(&env_map)?;
    if let Some(ref chain) = upstream_chain {
        chain.reject_self_ports(&[http.port, tunnel.port])?;
    }
    let egress_cfg = EgressGuardConfig::default();

    let client = IpcProxyDecisionClient::new(
        profile,
        cli.daemon_endpoint,
        cli.local_endpoint,
        cli.state_dir,
        cli.timeout_ms,
    )?;

    let otlp_shipper = if let Some(raw_url) = cli.otlp_collector_url.as_deref() {
        let parsed = Url::parse(raw_url)?;
        Some(OtlpUpstreamShipper::spawn(OtlpCollectorConfig {
            endpoint_base_url: parsed,
            egress_config: egress_cfg,
            queue_capacity: 256,
        })?)
    } else {
        None
    };

    let signer = match cli.web_bot_auth_seed_env.as_deref() {
        Some(env_var) => Some(WebBotAuthSigner::from_env(env_var, cli.signature_agent)?),
        None => None,
    };

    let poll_client = client.clone();
    let state = Arc::new(
        ProxyGatewayState::new_with_profile(profile, client, http.port, egress_cfg)?
            .with_tunnel_port(Some(tunnel.port))
            .with_upstream_chain(upstream_chain.clone())
            .with_otlp_shipper(otlp_shipper)
            .with_web_bot_signer(signer)
            .with_swg_env(&env_map),
    );
    if cli.selective_tls_mitm {
        let now_s = SystemClock::new().now_wall()?.as_second();
        drop(
            state
                .enable_selective_tls_interception(TlsInterceptionMode::Selective, now_s)
                .await?,
        );
    }
    if let Some(secret_var) = cli.gateway_secret_env.as_deref()
        && let Ok(secret_val) = std::env::var(secret_var)
    {
        let trimmed = secret_val.trim().to_owned();
        if !trimmed.is_empty() {
            state.set_gateway_shared_secret(Some(trimmed)).await;
        }
    }

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let limits = grdr_wire::limits::embedded_limits()?;
    let poll_ms = limits.scm_shutdown_poll_ms;

    let bound_control = cli
        .control_endpoint
        .as_deref()
        .map(|ctrl_ep| bind_local_control_endpoint(profile, Some(ctrl_ep)))
        .transpose()?;
    let router = build_proxy_router(Arc::clone(&state));

    if let Some(pipe) = pending_pipe {
        pipe.finish_handshake(shutdown_tx.clone())?;
    } else if cli.exit_with_parent {
        spawn_stdin_eof_watcher(shutdown_tx.clone())?;
    }

    if is_scm_service {
        let scm_shutdown_tx = shutdown_tx;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(poll_ms));
            loop {
                ticker.tick().await;
                if grdr_os_service::unix_control::shutdown_requested() {
                    let _ = scm_shutdown_tx.send(true);
                    break;
                }
            }
        });
    }

    if let Some(bound) = bound_control {
        let ctrl_state = Arc::clone(&state);
        let mut ctrl_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            while !*ctrl_shutdown.borrow() {
                tokio::select! {
                    _ = ctrl_shutdown.changed() => break,
                    res = serve_local_control_once(&bound, Arc::clone(&ctrl_state), CONTROL_SERVE_TIMEOUT_MS) => {
                        match res {
                            Ok(_) => {}
                            Err(ProxyError::Transport(ref msg)) if msg.contains("timed out") => {}
                            Err(err) => {
                                tracing::debug!(error = %err, "control IPC cycle warning");
                            }
                        }
                    }
                }
                tokio::task::yield_now().await;
            }
        });
    }

    let poll_state = Arc::clone(&state);
    let poll_interval = Duration::from_millis(
        cli.control_poll_ms
            .clamp(CONTROL_POLL_MIN_MS, CONTROL_POLL_MAX_MS),
    );
    let mut poll_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(poll_interval);
        loop {
            tokio::select! {
                _ = poll_shutdown.changed() => break,
                _ = ticker.tick() => {
                    if let Err(err) = poll_daemon_local_once(&poll_client, &poll_state).await {
                        tracing::debug!(error = %err, "daemon local control poll skipped");
                    }
                }
            }
        }
    });

    let mut listener_tasks = JoinSet::new();
    for socket in http.sockets {
        let router = router.clone();
        listener_tasks.spawn(async move {
            if let Err(err) = axum::serve(socket, router).await {
                tracing::error!(error = %err, "proxy HTTP listener stopped with error");
            }
        });
    }
    for socket in tunnel.sockets {
        let state = Arc::clone(&state);
        let upstream_chain = upstream_chain.clone();
        listener_tasks.spawn(async move {
            if let Err(err) = run_tunnel_listener(socket, state, upstream_chain).await {
                tracing::error!(error = %err, "proxy tunnel listener stopped with error");
            }
        });
    }

    let mut main_shutdown = shutdown_rx;
    while !*main_shutdown.borrow() {
        tokio::select! {
            _ = main_shutdown.changed() => break,
            next = listener_tasks.join_next() => {
                let Some(result) = next else {
                    break;
                };
                result?;
            }
        }
    }
    listener_tasks.abort_all();
    while listener_tasks.join_next().await.is_some() {}
    Ok(())
}

fn spawn_stdin_eof_watcher(shutdown_tx: tokio::sync::watch::Sender<bool>) -> io::Result<()> {
    std::thread::Builder::new()
        .name("grdr-proxy-parent-watch".to_owned())
        .spawn(move || {
            use std::io::Read;
            let mut stdin = std::io::stdin().lock();
            let mut buf = [0u8; 64];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let _ = shutdown_tx.send(true);
        })
        .map(|_| ())
}

async fn bind_loopback_listeners(
    listener: &str,
    mut port: u16,
    mode: LoopbackMode,
    mut bind: impl AsyncFnMut(SocketAddr) -> io::Result<TcpListener>,
) -> io::Result<LoopbackListeners> {
    let mut sockets = Vec::with_capacity(LOOPBACK_ADDRESSES.len());
    for ip in LOOPBACK_ADDRESSES {
        let addr = SocketAddr::new(ip, port);
        match bind(addr).await {
            Ok(socket) => {
                let bound_addr = socket.local_addr().map_err(|err| {
                    io::Error::new(
                        err.kind(),
                        format!("{CODE_PROXY_TRANSPORT}: could not read {listener} listener address on {addr}: {err}"),
                    )
                })?;
                port = bound_addr.port();
                if port == 0 {
                    return Err(io::Error::other(format!(
                        "{CODE_PROXY_TRANSPORT}: loopback {listener} listener bound to port 0"
                    )));
                }
                sockets.push(socket);
            }
            Err(err) if matches!(mode, LoopbackMode::Available) && loopback_unavailable(&err) => {
                tracing::warn!(code = CODE_PROXY_TRANSPORT, listener, %addr, error = %err, "loopback address unavailable");
            }
            Err(err) => {
                return Err(io::Error::new(
                    err.kind(),
                    format!(
                        "{CODE_PROXY_TRANSPORT}: could not bind {listener} listener on {addr}: {err}"
                    ),
                ));
            }
        }
    }
    if sockets.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!(
                "{CODE_PROXY_TRANSPORT}: no loopback address available for {listener} listener"
            ),
        ));
    }
    Ok(LoopbackListeners { port, sockets })
}

fn loopback_unavailable(err: &io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if err.raw_os_error() == Some(ADDRESS_FAMILY_UNSUPPORTED) {
        return true;
    }
    matches!(
        err.kind(),
        io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn keeps_ipv4_when_ipv6_is_unavailable() -> io::Result<()> {
        let listeners = bind_loopback_listeners("HTTP", 0, LoopbackMode::Available, async |addr| {
            if addr.is_ipv6() {
                if addr.port() == 0 {
                    return Err(io::Error::other("IPv6 bind did not reuse the IPv4 port"));
                }
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                return Err(io::Error::from_raw_os_error(ADDRESS_FAMILY_UNSUPPORTED));
                #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
                return Err(io::ErrorKind::Unsupported.into());
            }
            TcpListener::bind(addr).await
        })
        .await?;
        let [socket] = listeners.sockets.as_slice() else {
            return Err(io::Error::other("expected one loopback listener"));
        };
        let addr = socket.local_addr()?;
        if addr != SocketAddr::from((Ipv4Addr::LOCALHOST, listeners.port)) {
            return Err(io::Error::other(format!(
                "unexpected IPv4 listener address {addr}"
            )));
        }
        tokio::try_join!(tokio::net::TcpStream::connect(addr), socket.accept())?;
        Ok(())
    }

    #[tokio::test]
    async fn requires_ipv6_when_dual_stack_is_configured() {
        let result = bind_loopback_listeners("tunnel", 0, LoopbackMode::DualStack, async |addr| {
            if addr.is_ipv6() {
                return Err(io::ErrorKind::AddrNotAvailable.into());
            }
            TcpListener::bind(addr).await
        })
        .await;
        assert!(
            matches!(result, Err(err) if err.kind() == io::ErrorKind::AddrNotAvailable
            && err.to_string().contains("could not bind tunnel listener on [::1]:"))
        );
    }

    #[tokio::test]
    async fn requires_at_least_one_loopback_address() {
        let result = bind_loopback_listeners("HTTP", 0, LoopbackMode::Available, async |_| {
            Err(io::ErrorKind::AddrNotAvailable.into())
        })
        .await;
        assert!(
            matches!(result, Err(err) if err.kind() == io::ErrorKind::AddrNotAvailable
            && err.to_string().contains("no loopback address available for HTTP listener"))
        );
    }
}
