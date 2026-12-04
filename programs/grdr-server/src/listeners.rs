// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io;

use axum::Router;
use axum::routing::get;
use grdr_server_config::BootConfig;
use tokio::net::TcpListener;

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

pub async fn bind(boot: &BootConfig) -> Result<BoundListeners, BindFailure> {
    let console = bind_one("server.api.listen", &boot.api.listen).await?;
    let operator = bind_one("server.operator.listen", &boot.operator.listen).await?;
    let management = match boot.management_listen.as_deref() {
        Some(addr) => Some(bind_one("server.management.listen", addr).await?),
        None => None,
    };
    Ok(BoundListeners {
        console,
        operator,
        management,
    })
}

pub async fn serve_management(listener: Option<TcpListener>) -> io::Result<()> {
    match listener {
        Some(listener) => axum::serve(listener, management_router()).await,
        None => std::future::pending().await,
    }
}

fn management_router() -> Router {
    Router::new()
        .route("/livez", get(status_ok))
        .route("/readyz", get(status_ok))
}

async fn bind_one(key: &'static str, addr: &str) -> Result<TcpListener, BindFailure> {
    TcpListener::bind(addr).await.map_err(|error| BindFailure {
        key,
        addr: addr.to_owned(),
        error,
    })
}

async fn status_ok() -> &'static str {
    "ok"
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
        let dir =
            std::env::temp_dir().join(format!("grdr-server-boot-{}-{seq}", std::process::id()));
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
        let bound = bind(&boot).await.unwrap();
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
        let bound = bind(&boot).await.unwrap();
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
        let bound = bind(&boot).await.unwrap();
        assert_eq!(bound.console.local_addr().unwrap().port(), flag_port);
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
        for (path, status) in [
            ("/livez", StatusCode::OK),
            ("/readyz", StatusCode::OK),
            (
                "/grdr.api.operator.v1alpha1.OperatorService/GetOperatorState",
                StatusCode::NOT_FOUND,
            ),
            (
                "/grdr.api.overview.v1alpha1.OverviewService/GetOverview",
                StatusCode::NOT_FOUND,
            ),
        ] {
            let response = management_router()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{path}");
        }
    }
}
