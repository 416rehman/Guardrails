// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::process::ExitCode;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use grdr_server_config::{BootConfig, CODE_BOOT_CONFIG_INVALID};
use tokio::net::TcpListener;
use tracing::error;

use crate::store::AppState;

/// Every listen address, resolved before any port opens so start-up checks judge the exact
/// address the server then binds.
#[derive(Clone, Debug)]
pub struct PlannedListeners {
    pub console: ListenAddress,
    pub operator: ListenAddress,
    pub management: Option<ListenAddress>,
}

/// Every address a listen value resolves to, tried in order when binding, as binding the
/// configured text would. All of them share one port and are all loopback or all not.
#[derive(Clone, Debug)]
pub struct ListenAddress {
    text: String,
    first: SocketAddr,
    others: Vec<SocketAddr>,
}

pub struct BoundListeners {
    pub console: TcpListener,
    pub operator: TcpListener,
    pub management: Option<TcpListener>,
}

#[derive(Debug)]
pub struct BindFailure {
    pub key: &'static str,
    pub addr: String,
    pub error: io::Error,
}

pub async fn resolve(boot: &BootConfig) -> Result<PlannedListeners, BindFailure> {
    Ok(PlannedListeners {
        console: resolve_one("server.api.listen", &boot.api.listen).await?,
        operator: resolve_one("server.operator.listen", &boot.operator.listen).await?,
        management: match boot.management_listen.as_deref() {
            Some(addr) => Some(resolve_one("server.management.listen", addr).await?),
            None => None,
        },
    })
}

pub async fn bind(planned: &PlannedListeners) -> Result<BoundListeners, BindFailure> {
    let console = bind_one("server.api.listen", &planned.console).await?;
    let operator = bind_one("server.operator.listen", &planned.operator).await?;
    let management = match &planned.management {
        Some(addr) => Some(bind_one("server.management.listen", addr).await?),
        None => None,
    };
    Ok(BoundListeners {
        console,
        operator,
        management,
    })
}

pub async fn serve_management(
    listener: Option<TcpListener>,
    state: AppState,
    stop: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    match listener {
        Some(listener) => {
            axum::serve(listener, management_router(state))
                .with_graceful_shutdown(stop)
                .await
        }
        None => {
            stop.await;
            Ok(())
        }
    }
}

fn management_router(state: AppState) -> Router {
    Router::new()
        .route("/livez", get(status_ok))
        .route("/readyz", get(readyz_status))
        .with_state(state)
}

impl BindFailure {
    /// Logs why `step` refused the listen value and fails the start.
    pub fn refuse(&self, step: &str) -> ExitCode {
        error!(code = CODE_BOOT_CONFIG_INVALID, key = self.key, addr = %self.addr, error = %self.error, "{step}");
        ExitCode::FAILURE
    }
}

impl ListenAddress {
    /// Stands for every candidate in loopback and port checks.
    pub fn addr(&self) -> SocketAddr {
        self.first
    }

    fn candidates(&self) -> Vec<SocketAddr> {
        std::iter::once(self.first)
            .chain(self.others.iter().copied())
            .collect()
    }
}

async fn resolve_one(key: &'static str, addr: &str) -> Result<ListenAddress, BindFailure> {
    let failure = |error| BindFailure {
        key,
        addr: addr.to_owned(),
        error,
    };
    let resolved = tokio::net::lookup_host(addr).await.map_err(failure)?;
    let (first, others) = one_kind(resolved).map_err(failure)?;
    Ok(ListenAddress {
        text: addr.to_owned(),
        first,
        others,
    })
}

/// Splits resolved addresses into the first and the rest, refusing none at all or a mix of
/// loopback and network addresses, which the loopback checks could not judge as one.
fn one_kind(
    mut resolved: impl Iterator<Item = SocketAddr>,
) -> io::Result<(SocketAddr, Vec<SocketAddr>)> {
    let first = resolved.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "the listen address resolved to no address",
        )
    })?;
    let others: Vec<SocketAddr> = resolved.collect();
    if others
        .iter()
        .any(|other| other.ip().is_loopback() != first.ip().is_loopback())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the listen address resolves to both loopback and network addresses",
        ));
    }
    Ok((first, others))
}

async fn bind_one(key: &'static str, addr: &ListenAddress) -> Result<TcpListener, BindFailure> {
    TcpListener::bind(addr.candidates().as_slice())
        .await
        .map_err(|error| BindFailure {
            key,
            addr: addr.text.clone(),
            error,
        })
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

    #[tokio::test]
    async fn api_listen_in_the_boot_file_sets_the_bound_address() {
        let api_port = free_loopback_port();
        let operator_port = free_loopback_port();
        let path = write_boot_file(&format!(
            "[server.api]\nlisten = \"127.0.0.1:{api_port}\"\n\n[server.operator]\nlisten = \"127.0.0.1:{operator_port}\"\n"
        ));
        let args = TestArgs::parse_from(["grdr-server", "--config", path.to_str().unwrap()]);
        let boot = args.boot.resolve(&no_env).unwrap();
        let bound = bind(&resolve(&boot).await.unwrap()).await.unwrap();
        assert_eq!(bound.console.local_addr().unwrap().port(), api_port);
        assert_eq!(bound.operator.local_addr().unwrap().port(), operator_port);
        assert!(bound.management.is_none());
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
        let bound = bind(&resolve(&boot).await.unwrap()).await.unwrap();
        assert_eq!(
            bound.management.unwrap().local_addr().unwrap().port(),
            mgmt_port
        );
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
        let bound = bind(&resolve(&boot).await.unwrap()).await.unwrap();
        assert_eq!(bound.console.local_addr().unwrap().port(), flag_port);
    }

    #[test]
    fn a_listen_value_resolves_to_one_kind_of_address() {
        let addr = |text: &str| text.parse::<SocketAddr>().unwrap();
        let loopback = [addr("127.0.0.1:8443"), addr("[::1]:8443")];
        let (first, others) = one_kind(loopback.into_iter()).unwrap();
        assert_eq!((first, others), (loopback[0], vec![loopback[1]]));
        let network = [addr("192.0.2.1:8443"), addr("[2001:db8::1]:8443")];
        assert!(one_kind(network.into_iter()).is_ok());

        let none = one_kind(std::iter::empty()).unwrap_err();
        assert_eq!(none.kind(), io::ErrorKind::AddrNotAvailable);
        let mixed = one_kind([addr("127.0.0.1:8443"), addr("192.0.2.1:8443")].into_iter());
        assert_eq!(mixed.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn an_unresolvable_management_listen_refuses_before_any_port_opens() {
        let path = write_boot_file(
            "[server.api]
listen = \"127.0.0.1:0\"
[server.operator]
listen = \"127.0.0.1:0\"
[server.management]
listen = \"not-a-host.invalid:9000\"
",
        );
        let args = TestArgs::parse_from(["grdr-server", "--config", path.to_str().unwrap()]);
        let boot = args.boot.resolve(&no_env).unwrap();
        let failure = resolve(&boot).await.unwrap_err();
        assert_eq!(failure.key, "server.management.listen");
    }

    #[test]
    fn unknown_boot_key_stops_the_start() {
        let path = write_boot_file("[server.api]\nlisten = \"127.0.0.1:0\"\nsmtp_host = \"x\"\n");
        let args = TestArgs::parse_from(["grdr-server", "--config", path.to_str().unwrap()]);
        let err = args.boot.resolve(&no_env).unwrap_err();
        assert_eq!(err.code, grdr_server_config::CODE_BOOT_CONFIG_INVALID);
    }

    #[test]
    fn unwired_keys_and_tls_listener_options_fail_closed() {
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
            "[keys]\nbackend = \"kms\"\nendpoint = \"https://vault.example.invalid\"\n",
            "[keys]\nbackend = \"pkcs11\"\npkcs11_socket = \"/run/grdr/keys/pkcs11.sock\"\n",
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
