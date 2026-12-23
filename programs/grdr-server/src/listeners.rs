// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::process::ExitCode;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use grdr_server_config::{BootConfig, CODE_BOOT_CONFIG_INVALID};
use tokio::net::TcpListener;
use tracing::error;

use crate::http_routes::{
    ListenerKind, OwnerModule, RouteBinding, RouteHandlerTable, RoutePlane, RouteReason,
    RouteTableError, binding_from_table, ids_from_table, mount_owner_routes,
};
use crate::store::AppState;
use crate::tls_listener::Transport;

const HANDLERS: RouteHandlerTable<AppState> = &[
    ("livez", || RouteBinding::get(status_ok)),
    ("readyz", || RouteBinding::get(readyz_status)),
];

/// Every listen address, resolved before any port opens so start-up checks judge the exact
/// address the server then binds.
#[derive(Clone, Debug)]
pub struct PlannedListeners {
    pub console: ListenAddress,
    pub operator: ListenAddress,
    pub management: Option<ListenAddress>,
    pub metrics: Option<ListenAddress>,
}

/// Every address a listen value resolves to, all loopback or all network, so the checks
/// that judge the first address hold for whichever one binds.
#[derive(Clone, Debug)]
pub struct ListenAddress {
    text: String,
    first: SocketAddr,
    rest: Vec<SocketAddr>,
}

/// The realm listeners this process serves, from the targets it runs.
#[derive(Clone, Copy, Debug)]
pub struct Serves {
    pub console: bool,
    pub operator: bool,
}

/// A realm listener that no running target serves is never bound.
pub struct BoundListeners {
    pub console: Option<TcpListener>,
    pub operator: Option<TcpListener>,
    pub management: Option<TcpListener>,
    pub metrics: Option<TcpListener>,
}

#[derive(Debug)]
pub struct BindFailure {
    pub key: &'static str,
    pub addr: String,
    pub error: io::Error,
}

impl BindFailure {
    /// Logs why `step` refused the listen value and fails the start.
    pub fn refuse(&self, step: &str) -> ExitCode {
        error!(code = CODE_BOOT_CONFIG_INVALID, key = self.key, addr = %self.addr, error = %self.error, "{step}");
        ExitCode::FAILURE
    }
}

impl ListenAddress {
    pub(crate) fn new(text: &str, resolved: Vec<SocketAddr>) -> io::Result<Self> {
        let mut resolved = resolved.into_iter();
        let first = resolved.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "the listen address resolved to no address",
            )
        })?;
        let rest: Vec<SocketAddr> = resolved.collect();
        if rest
            .iter()
            .any(|addr| addr.ip().is_loopback() != first.ip().is_loopback())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the listen name resolves to both loopback and network addresses; listen on one IP address",
            ));
        }
        Ok(Self {
            text: text.to_owned(),
            first,
            rest,
        })
    }

    /// The address the start-up checks judge.
    pub fn addr(&self) -> SocketAddr {
        self.first
    }

    /// Every resolved address, in the order binding tries them.
    pub fn all(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        std::iter::once(self.first).chain(self.rest.iter().copied())
    }
}

pub async fn resolve(boot: &BootConfig) -> Result<PlannedListeners, BindFailure> {
    resolve_with(boot, |addr| async move {
        tokio::net::lookup_host(addr).await.map(Iterator::collect)
    })
    .await
}

async fn resolve_with<F, Fut>(boot: &BootConfig, lookup: F) -> Result<PlannedListeners, BindFailure>
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = io::Result<Vec<SocketAddr>>>,
{
    Ok(PlannedListeners {
        console: resolve_one("server.api.listen", &boot.api.listen, &lookup).await?,
        operator: resolve_one("server.operator.listen", &boot.operator.listen, &lookup).await?,
        management: match boot.management_listen.as_deref() {
            Some(addr) => Some(resolve_one("server.management.listen", addr, &lookup).await?),
            None => None,
        },
        metrics: match boot.metrics.listen.as_deref() {
            Some(addr) => Some(resolve_one("server.metrics.listen", addr, &lookup).await?),
            None => None,
        },
    })
}

/// Binds the Console, the listener users and agents reach, last, so a start refused at any
/// bind never opened it.
pub async fn bind(
    planned: &PlannedListeners,
    serves: Serves,
) -> Result<BoundListeners, BindFailure> {
    let operator = bind_when(serves.operator, "server.operator.listen", &planned.operator).await?;
    let management = match &planned.management {
        Some(addr) => Some(bind_one("server.management.listen", addr).await?),
        None => None,
    };
    let metrics = match &planned.metrics {
        Some(addr) => Some(bind_one("server.metrics.listen", addr).await?),
        None => None,
    };
    let console = bind_when(serves.console, "server.api.listen", &planned.console).await?;
    Ok(BoundListeners {
        console,
        operator,
        management,
        metrics,
    })
}

async fn bind_when(
    serves: bool,
    key: &'static str,
    addr: &ListenAddress,
) -> Result<Option<TcpListener>, BindFailure> {
    if serves {
        bind_one(key, addr).await.map(Some)
    } else {
        Ok(None)
    }
}

/// Serves one realm listener, or waits for the stop when no running target serves it.
pub async fn serve_listener(
    transport: Transport,
    listener: Option<TcpListener>,
    router: Router,
    plane: &'static str,
    stop: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    match listener {
        Some(listener) => transport.serve(listener, router, plane, stop).await,
        None => {
            stop.await;
            Ok(())
        }
    }
}

pub async fn serve_management(
    listener: Option<TcpListener>,
    state: AppState,
    stop: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    serve_optional(listener, || try_management_router(state), stop).await
}

/// Serves the router `build` makes on `listener` until `stop`; with no listener it only waits
/// for `stop`, so a listener that is not configured never ends the server's run.
pub(crate) async fn serve_optional(
    listener: Option<TcpListener>,
    build: impl FnOnce() -> Result<Router, RouteTableError>,
    stop: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    match listener {
        Some(listener) => {
            let router = build().map_err(io::Error::other)?;
            axum::serve(listener, router)
                .with_graceful_shutdown(stop)
                .await
        }
        None => {
            stop.await;
            Ok(())
        }
    }
}

pub(crate) fn handler_ids() -> impl Iterator<Item = &'static str> {
    ids_from_table(HANDLERS)
}

pub(crate) fn binding_for(id: &str) -> Option<RouteBinding<AppState>> {
    binding_from_table(HANDLERS, id)
}

pub(crate) fn try_management_router(state: AppState) -> Result<Router, RouteTableError> {
    Ok(mount_owner_routes(
        OwnerModule::Listeners,
        ListenerKind::Management,
        RoutePlane::Both,
        |spec| spec.reason == RouteReason::Probe,
        binding_for,
    )?
    .with_state(state))
}

#[cfg(test)]
pub(crate) fn management_router(state: AppState) -> Router {
    try_management_router(state).unwrap_or_else(crate::http_routes::fail_closed_router)
}

/// Resolves one listen value, such as the router's, with the system resolver.
pub async fn resolve_listen(key: &'static str, addr: &str) -> Result<ListenAddress, BindFailure> {
    resolve_one(key, addr, &|addr| async move {
        tokio::net::lookup_host(addr).await.map(Iterator::collect)
    })
    .await
}

pub async fn bind_listen(
    key: &'static str,
    addr: &ListenAddress,
) -> Result<TcpListener, BindFailure> {
    bind_one(key, addr).await
}

async fn resolve_one<F, Fut>(
    key: &'static str,
    addr: &str,
    lookup: &F,
) -> Result<ListenAddress, BindFailure>
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let failure = |error| BindFailure {
        key,
        addr: addr.to_owned(),
        error,
    };
    let resolved = lookup(addr.to_owned()).await.map_err(failure)?;
    ListenAddress::new(addr, resolved).map_err(failure)
}

/// Binds the first resolved address that accepts, as `TcpListener::bind` does for a name.
async fn bind_one(key: &'static str, addr: &ListenAddress) -> Result<TcpListener, BindFailure> {
    let mut last_error = None;
    for candidate in addr.all() {
        match TcpListener::bind(candidate).await {
            Ok(listener) => return Ok(listener),
            Err(error) => last_error = Some(error),
        }
    }
    Err(BindFailure {
        key,
        addr: addr.text.clone(),
        error: last_error.unwrap_or_else(|| io::ErrorKind::AddrNotAvailable.into()),
    })
}

/// Binds only the status listener, for a server that has not started the rest.
pub async fn bind_management(boot: &BootConfig) -> Result<Option<TcpListener>, BindFailure> {
    const KEY: &str = "server.management.listen";
    let Some(text) = boot.management_listen.as_deref() else {
        return Ok(None);
    };
    let planned = resolve_one(KEY, text, &|addr: String| async move {
        tokio::net::lookup_host(addr).await.map(Iterator::collect)
    })
    .await?;
    bind_one(KEY, &planned).await.map(Some)
}

async fn status_ok() -> &'static str {
    "ok"
}

async fn readyz_status(State(state): State<AppState>) -> (StatusCode, &'static str) {
    match state.storage_mode().await {
        Ok(_) => (StatusCode::OK, "ok"),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use clap::Parser;
    use tower::ServiceExt;

    use super::*;
    use crate::boot_config::BootFlags;

    #[derive(Debug, Parser)]
    struct TestArgs {
        #[command(flatten)]
        boot: BootFlags,
    }

    const BOTH: Serves = Serves {
        console: true,
        operator: true,
    };

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn free_loopback_port() -> u16 {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    }

    fn write_boot_file(text: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = crate::boot_config::private_test_base_dir()
            .join(format!("grdr-server-boot-{}-{seq}", std::process::id()));
        crate::boot_config::create_private_scratch_dir(&dir);
        let path = dir.join("server.toml");
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }

    #[test]
    fn a_runtime_setting_in_the_boot_file_stops_the_start_with_a_typed_error() {
        let path = write_boot_file(
            "[server.api]\nlisten = \"127.0.0.1:0\"\n\n[retention]\npreset = \"hipaa\"\n",
        );
        let args = TestArgs::parse_from(["grdr-server", "--config", path.to_str().unwrap()]);
        let err = args.boot.load(&no_env).unwrap_err();
        assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
        assert!(err.message.contains("`retention`"), "{}", err.message);
        assert!(err.message.contains("runtime setting"), "{}", err.message);
    }

    #[tokio::test]
    async fn api_listen_in_the_boot_file_sets_the_bound_address() {
        let api_port = free_loopback_port();
        let operator_port = free_loopback_port();
        let path = write_boot_file(&format!(
            "[server.api]\nlisten = \"127.0.0.1:{api_port}\"\n\n[server.operator]\nlisten = \"127.0.0.1:{operator_port}\"\n"
        ));
        let args = TestArgs::parse_from(["grdr-server", "--config", path.to_str().unwrap()]);
        let boot = args.boot.resolve(&no_env).unwrap();
        let bound = bind(&resolve(&boot).await.unwrap(), BOTH).await.unwrap();
        assert_eq!(
            bound.console.unwrap().local_addr().unwrap().port(),
            api_port
        );
        assert_eq!(
            bound.operator.unwrap().local_addr().unwrap().port(),
            operator_port
        );
        assert!(bound.management.is_none());
        assert!(bound.metrics.is_none());
    }

    #[tokio::test]
    async fn management_listen_in_the_boot_file_binds_a_distinct_port() {
        let api_port = free_loopback_port();
        let operator_port = free_loopback_port();
        let mgmt_port = free_loopback_port();
        let path = write_boot_file(&format!(
            "[server.api]\nlisten = \"127.0.0.1:{api_port}\"\n[server.operator]\nlisten = \"127.0.0.1:{operator_port}\"\n[server.management]\nlisten = \"127.0.0.1:{mgmt_port}\"\n"
        ));
        let args = TestArgs::parse_from(["grdr-server", "--config", path.to_str().unwrap()]);
        let boot = args.boot.resolve(&no_env).unwrap();
        let bound = bind(&resolve(&boot).await.unwrap(), BOTH).await.unwrap();
        assert_eq!(
            bound.management.unwrap().local_addr().unwrap().port(),
            mgmt_port
        );
    }

    async fn bound_metrics_port(boot: &BootConfig) -> u16 {
        let bound = bind(&resolve(boot).await.unwrap(), BOTH).await.unwrap();
        bound.metrics.unwrap().local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn metrics_listen_binds_its_own_port_and_the_flag_overrides_the_file() {
        let (api_port, operator_port) = (free_loopback_port(), free_loopback_port());
        let (file_port, flag_port) = (free_loopback_port(), free_loopback_port());
        let path = write_boot_file(&format!(
            "[server.api]\nlisten = \"127.0.0.1:{api_port}\"\n[server.operator]\nlisten = \"127.0.0.1:{operator_port}\"\n[server.metrics]\nlisten = \"127.0.0.1:{file_port}\"\n"
        ));
        let from_file = TestArgs::parse_from(["grdr-server", "--config", path.to_str().unwrap()]);
        let boot = from_file.boot.resolve(&no_env).unwrap();
        assert_eq!(bound_metrics_port(&boot).await, file_port);

        let flag = format!("127.0.0.1:{flag_port}");
        let from_flag = TestArgs::parse_from([
            "grdr-server",
            "--config",
            path.to_str().unwrap(),
            "--metrics-bind",
            flag.as_str(),
        ]);
        let boot = from_flag.boot.resolve(&no_env).unwrap();
        assert_eq!(bound_metrics_port(&boot).await, flag_port);
    }

    #[tokio::test]
    async fn flag_overrides_the_boot_file_listener() {
        let file_port = free_loopback_port();
        let flag_port = free_loopback_port();
        let path = write_boot_file(&format!(
            "[server.api]\nlisten = \"127.0.0.1:{file_port}\"\n[server.operator]\nlisten = \"127.0.0.1:0\"\n"
        ));
        let flag = format!("127.0.0.1:{flag_port}");
        let args = TestArgs::parse_from([
            "grdr-server",
            "--config",
            path.to_str().unwrap(),
            "--bind",
            flag.as_str(),
        ]);
        let boot = args.boot.resolve(&no_env).unwrap();
        let bound = bind(&resolve(&boot).await.unwrap(), BOTH).await.unwrap();
        assert_eq!(
            bound.console.unwrap().local_addr().unwrap().port(),
            flag_port
        );
    }

    fn two_listener_boot() -> BootConfig {
        let path = write_boot_file(
            "[server.api]
listen = \"console.test:8787\"
[server.operator]
listen = \"127.0.0.1:0\"
[server.management]
listen = \"probes.test:9000\"
",
        );
        let args = TestArgs::parse_from(["grdr-server", "--config", path.to_str().unwrap()]);
        args.boot.resolve(&no_env).unwrap()
    }

    fn resolved(addrs: &[&str]) -> io::Result<Vec<SocketAddr>> {
        Ok(addrs.iter().map(|addr| addr.parse().unwrap()).collect())
    }

    #[tokio::test]
    async fn a_listen_name_keeps_every_address_it_resolves_to() {
        let planned = resolve_with(&two_listener_boot(), |addr| async move {
            match addr.as_str() {
                "console.test:8787" => resolved(&["[::1]:8787", "127.0.0.1:8787"]),
                "probes.test:9000" => resolved(&["127.0.0.1:9000"]),
                _ => resolved(&["127.0.0.1:0"]),
            }
        })
        .await
        .unwrap();
        assert_eq!(planned.console.addr(), "[::1]:8787".parse().unwrap());
        assert_eq!(
            planned.console.all().collect::<Vec<_>>(),
            resolved(&["[::1]:8787", "127.0.0.1:8787"]).unwrap()
        );
    }

    #[tokio::test]
    async fn a_listen_name_spanning_loopback_and_network_is_refused() {
        let failure = resolve_with(&two_listener_boot(), |addr| async move {
            match addr.as_str() {
                "probes.test:9000" => resolved(&["127.0.0.1:9000", "192.0.2.10:9000"]),
                _ => resolved(&["127.0.0.1:0"]),
            }
        })
        .await
        .unwrap_err();
        assert_eq!(failure.key, "server.management.listen");
        assert_eq!(failure.error.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn an_unresolvable_management_listen_refuses_before_any_port_opens() {
        let failure = resolve_with(&two_listener_boot(), |addr| async move {
            match addr.as_str() {
                "probes.test:9000" => Err(io::ErrorKind::NotFound.into()),
                _ => resolved(&["127.0.0.1:0"]),
            }
        })
        .await
        .unwrap_err();
        assert_eq!(failure.key, "server.management.listen");
    }

    #[tokio::test]
    async fn binding_falls_back_to_the_next_resolved_address() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = held.local_addr().unwrap();
        let listen =
            ListenAddress::new("console.test", vec![taken, "127.0.0.1:0".parse().unwrap()])
                .unwrap();
        let bound = bind_one("server.api.listen", &listen).await.unwrap();
        assert_ne!(bound.local_addr().unwrap(), taken);

        let only_taken = ListenAddress::new("console.test", vec![taken]).unwrap();
        let failure = bind_one("server.api.listen", &only_taken)
            .await
            .unwrap_err();
        assert_eq!(failure.addr, "console.test");
    }

    #[tokio::test]
    async fn bind_opens_operator_and_management_before_console() {
        let held_operator = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let held_console = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let operator_addr = held_operator.local_addr().unwrap();
        let console_addr = held_console.local_addr().unwrap();

        let planned = PlannedListeners {
            console: ListenAddress::new("console.test", vec![console_addr]).unwrap(),
            operator: ListenAddress::new("operator.test", vec![operator_addr]).unwrap(),
            management: None,
            metrics: None,
        };
        let Err(failure) = bind(&planned, BOTH).await else {
            panic!("operator bind should fail before console");
        };
        assert_eq!(failure.key, "server.operator.listen");

        drop(held_operator);
        let held_management = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let management_addr = held_management.local_addr().unwrap();
        let planned = PlannedListeners {
            console: ListenAddress::new("console.test", vec![console_addr]).unwrap(),
            operator: ListenAddress::new("operator.test", vec!["127.0.0.1:0".parse().unwrap()])
                .unwrap(),
            management: Some(ListenAddress::new("probes.test", vec![management_addr]).unwrap()),
            metrics: None,
        };
        let Err(failure) = bind(&planned, BOTH).await else {
            panic!("management bind should fail before console");
        };
        assert_eq!(failure.key, "server.management.listen");

        drop(held_management);
        let held_metrics = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let metrics_addr = held_metrics.local_addr().unwrap();
        let planned = PlannedListeners {
            console: ListenAddress::new("console.test", vec![console_addr]).unwrap(),
            operator: ListenAddress::new("operator.test", vec!["127.0.0.1:0".parse().unwrap()])
                .unwrap(),
            management: None,
            metrics: Some(ListenAddress::new("scrape.test", vec![metrics_addr]).unwrap()),
        };
        let Err(failure) = bind(&planned, BOTH).await else {
            panic!("metrics bind should fail before console");
        };
        assert_eq!(failure.key, "server.metrics.listen");
    }

    #[test]
    fn unknown_boot_key_stops_the_start() {
        let path = write_boot_file("[server.api]\nlisten = \"127.0.0.1:0\"\nsmtp_host = \"x\"\n");
        let args = TestArgs::parse_from(["grdr-server", "--config", path.to_str().unwrap()]);
        let err = args.boot.resolve(&no_env).unwrap_err();
        assert_eq!(err.code, grdr_server_config::CODE_BOOT_CONFIG_INVALID);
    }

    #[test]
    fn unwired_tls_listener_options_fail_closed() {
        let ca_only = write_boot_file("[tls]\nca_file = \"/etc/grdr/certs/ca.crt\"\n");
        let args = TestArgs::parse_from(["grdr-server", "--config", ca_only.to_str().unwrap()]);
        let boot = args.boot.resolve(&no_env).unwrap();
        assert!(boot.validate_server_support().is_ok());

        let valid_tls = write_boot_file(
            "[server]\npublic_url = \"https://console.example.invalid\"\n[server.operator]\nhost = \"ops.example.invalid\"\n[tls]\ncert_file = \"/etc/grdr/tls/tls.crt\"\nkey_file = \"/etc/grdr/tls/tls.key\"\noperator_cert_file = \"/etc/grdr/tls/op.crt\"\noperator_key_file = \"/etc/grdr/tls/op.key\"\noperator_client_ca_file = \"/etc/grdr/tls/op-ca.crt\"\n",
        );
        let tls_args =
            TestArgs::parse_from(["grdr-server", "--config", valid_tls.to_str().unwrap()]);
        assert!(
            tls_args
                .boot
                .resolve(&no_env)
                .unwrap()
                .validate_server_support()
                .is_ok()
        );

        for body in [
            "[tls]\noperator_cert_file = \"/etc/grdr/tls/op.crt\"\noperator_key_file = \"/etc/grdr/tls/op.key\"\n",
            "[tls]\noperator_client_ca_file = \"/etc/grdr/tls/op-ca.crt\"\n",
        ] {
            let path = write_boot_file(body);
            let args = TestArgs::parse_from(["grdr-server", "--config", path.to_str().unwrap()]);
            let boot = args.boot.resolve(&no_env).unwrap();
            let err = boot.validate_server_support().unwrap_err();
            assert_eq!(err.code, grdr_server_config::CODE_BOOT_CONFIG_INVALID);
        }
    }

    #[tokio::test]
    async fn management_probes_report_status_only() {
        let state = AppState::init(crate::store::StorageBackend::Memory, false).unwrap();
        let router = management_router(state.clone());
        for (path, status) in [
            ("/livez", StatusCode::OK),
            ("/readyz", StatusCode::OK),
            (
                "/grdr.operator.v1alpha1.OperatorService/GetOperatorState",
                StatusCode::NOT_FOUND,
            ),
            (
                "/grdr.api.overview.v1alpha1.OverviewService/GetOverview",
                StatusCode::NOT_FOUND,
            ),
        ] {
            let response = router
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{path}");
        }

        *state.schema_health.write().await = Err(grdr_model::CodedError::new(
            grdr_model::error::CODE_STORE_IO,
            "simulated db outage",
            "Check database connectivity.",
        ));
        let liveness = router
            .clone()
            .oneshot(Request::get("/livez").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(liveness.status(), StatusCode::OK);

        let readiness = router
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(readiness.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(readiness.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"unavailable");
    }
}
