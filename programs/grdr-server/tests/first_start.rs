// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::Stdio;
use std::time::Duration;

use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CACHE_CONTROL, COOKIE, ORIGIN, SET_COOKIE};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use url::Url;

const PUBLIC_ORIGIN: &str = "https://console.example.invalid";
/// A non-loopback address this host does not own (RFC 5737 TEST-NET-1), so a test never
/// listens on a real network interface. Every case is refused before binding: hosts with
/// `net.ipv4.ip_nonlocal_bind=1` can bind it, so no case relies on the bind failing.
const UNBINDABLE_NETWORK_ADDRESS: &str = "192.0.2.1:0";
/// Refused by the console URL check, which runs after the credential check and before bind.
const PLAIN_HTTP_CONSOLE_URL: &str = "http://console.example.invalid";

fn server_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_grdr-server"));
    for key in [
        "GRDR_CONFIG",
        "GRDR_API_TOKEN",
        "GRDR_API_TOKEN_FILE",
        "GRDR_OPERATOR_TOKEN",
        "GRDR_OPERATOR_TOKEN_FILE",
        "GRDR_ENROLL_TOKEN",
        "GRDR_ENROLL_TOKEN_FILE",
        "GRDR_PRINCIPALS_FILE",
        "GRDR_BROWSER_AUTH_FILE",
        "GRDR_CORS_ORIGINS",
        "GRDR_OPERATOR_CORS_ORIGINS",
        "GRDR_DATA_DIR",
        "GRDR_SERVER_BIND",
        "GRDR_OPERATOR_BIND",
        "GRDR_MANAGEMENT_BIND",
        "GRDR_PUBLIC_URL",
        "GRDR_FEDERATION_LIMITS_FILE",
        "GRDR_WEB_DIR",
        "GRDR_OPERATOR_WEB_DIR",
        "GRDR_SERVER_CONFIG",
        "GRDR_TLS_CERT_FILE",
        "GRDR_TLS_KEY_FILE",
        "GRDR_TLS_CA_FILE",
        "GRDR_SERVER_TLS_CERT_FILE",
        "GRDR_SERVER_TLS_KEY_FILE",
        "GRDR_OPERATOR_TLS_CERT_FILE",
        "GRDR_OPERATOR_TLS_KEY_FILE",
        "GRDR_OPERATOR_HOST",
        "GRDR_OPERATOR_CLIENT_CA_FILE",
    ] {
        command.env_remove(key);
    }
    command
        .env("RUST_LOG", "warn")
        .args(["--profile", "embedded", "--memory"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

fn server(bind: &str, operator_bind: &str) -> Command {
    let mut command = server_command();
    command.args(["--bind", bind, "--operator-bind", operator_bind]);
    command
}

#[tokio::test]
async fn first_start_prints_one_redeemable_console_link_on_the_configured_listener() {
    let dir = private_test_base_dir().join(format!("grdr-first-start-{}", uuid::Uuid::now_v7()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    }
    #[cfg(not(unix))]
    grdr_peer_os::fs_open::create_private_dir_all(&dir).unwrap();
    let config = dir.join("server.toml");
    std::fs::write(
        &config,
        format!("[server]\npublic_url = {PUBLIC_ORIGIN:?}\n[server.api]\nlisten = \"127.0.0.1:0\"\n[server.operator]\nlisten = \"127.0.0.1:0\"\n"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut child = server_command()
        .env("GRDR_CONFIG", &config)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let mut link = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            if let Some((_, link)) = line.split_once("seconds: http://") {
                return Url::parse(&format!("http://{link}")).unwrap();
            }
        }
        panic!("server exited without a Console link")
    })
    .await
    .unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    assert_eq!(link.host_str(), Some("127.0.0.1"));
    assert!(link.port().is_some_and(|port| port != 0 && port != 8787));
    let token = link.fragment().unwrap().to_owned();
    link.set_fragment(None);
    let origin = link.origin().ascii_serialization();
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let discovery = http
        .get(link.join("/.well-known/openid-configuration").unwrap())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(discovery["issuer"], PUBLIC_ORIGIN);
    let exchange = || {
        http.post(link.clone())
            .header(ORIGIN, &origin)
            .header("sec-fetch-site", "same-origin")
            .body(token.clone())
            .send()
    };
    let opened = exchange().await.unwrap();
    assert_eq!(opened.status(), StatusCode::OK);
    let cookie = opened.headers()[SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(cookie.starts_with("__Host-grdr_console_session="));
    assert_eq!(opened.headers()[CACHE_CONTROL], "no-store");
    let issued = opened.json::<Value>().await.unwrap();
    assert!(issued.get("session").is_none());
    let overview = link.join(issued["overview"].as_str().unwrap()).unwrap();
    assert_eq!(exchange().await.unwrap().status(), StatusCode::UNAUTHORIZED);
    let auth = http
        .get(overview.clone())
        .header(COOKIE, &cookie)
        .header("sec-fetch-site", "same-origin")
        .header(ORIGIN, "http://localhost:5173")
        .send()
        .await
        .unwrap();
    assert_eq!(auth.status(), StatusCode::FORBIDDEN);
    assert!(!auth.headers().contains_key("access-control-allow-origin"));
    let auth = http
        .get(overview.clone())
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(auth.status(), StatusCode::UNAUTHORIZED);
    let response = http
        .get(overview)
        .header(COOKIE, cookie)
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    child.kill().await.unwrap();
    while let Some(line) = lines.next_line().await.unwrap() {
        assert!(!line.contains("Open the Console once"));
    }
}

fn private_test_base_dir() -> std::path::PathBuf {
    #[cfg(unix)]
    {
        for key in ["XDG_RUNTIME_DIR", "HOME"] {
            if let Some(val) = std::env::var_os(key) {
                let candidate = std::path::PathBuf::from(val);
                if candidate.is_absolute()
                    && grdr_peer_os::fs_open::check_no_ancestor_symlinks(&candidate).is_ok()
                    && grdr_peer_os::fs_open::open_nofollow_dir(&candidate)
                        .and_then(|dir| {
                            grdr_peer_os::fs_open::verify_open_dir_trust(&dir, &candidate, false)
                        })
                        .is_ok()
                {
                    return candidate;
                }
            }
        }
    }
    #[cfg(windows)]
    {
        for key in ["LOCALAPPDATA", "USERPROFILE"] {
            if let Some(val) = std::env::var_os(key) {
                let candidate = std::path::PathBuf::from(val);
                if candidate.is_absolute() && candidate.is_dir() {
                    return candidate;
                }
            }
        }
    }
    std::env::temp_dir()
}

#[tokio::test]
async fn network_listeners_check_credentials_before_binding() {
    use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};

    let dir = private_test_base_dir().join(format!("grdr-first-start-{}", uuid::Uuid::now_v7()));
    grdr_peer_os::fs_open::create_private_dir_all(&dir).unwrap();
    let issue_single_san = |stem: &str, san: &str| {
        let cert = dir.join(format!("{stem}-cert.pem"));
        let key = dir.join(format!("{stem}-key.pem"));
        let mut params = CertificateParams::new(vec![san.to_owned()]).unwrap();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key_pair = KeyPair::generate().unwrap();
        let signed_cert = params.self_signed(&key_pair).unwrap();
        grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
            &cert,
            signed_cert.pem().as_bytes(),
        )
        .unwrap();
        grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
            &key,
            key_pair.serialize_pem().as_bytes(),
        )
        .unwrap();
        (cert, key)
    };
    let (console_cert, console_key) = issue_single_san("console", "console.example.invalid");
    let (operator_cert, operator_key) = issue_single_san("operator", "operator.localhost");
    let browser_auth = dir.join("browser-auth.json");
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
        &browser_auth,
        br#"{"operator":{"origin":"https://operator.localhost","bootstrap":true}}"#,
    )
    .unwrap();
    let browser_auth = browser_auth.to_str().unwrap();
    let console_bootstrap = dir.join("console-bootstrap.json");
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
        &console_bootstrap,
        br#"{"console":{"origin":"https://console.example.invalid","bootstrap":true}}"#,
    )
    .unwrap();
    let console_bootstrap = console_bootstrap.to_str().unwrap();
    struct CredCase<'a> {
        bind: &'a str,
        operator_bind: &'a str,
        cert_arg: &'a str,
        cert_path: &'a std::path::Path,
        key_arg: &'a str,
        key_path: &'a std::path::Path,
        extra: &'a [&'a str],
        expected: &'a str,
        absent: &'a str,
    }
    let cases = [
        CredCase {
            bind: UNBINDABLE_NETWORK_ADDRESS,
            operator_bind: "127.0.0.1:0",
            cert_arg: "--tls-cert-file",
            cert_path: &console_cert,
            key_arg: "--tls-key-file",
            key_path: &console_key,
            extra: &[],
            expected: "--api-token",
            absent: "Failed binding a listener",
        },
        CredCase {
            bind: "127.0.0.1:0",
            operator_bind: UNBINDABLE_NETWORK_ADDRESS,
            cert_arg: "--operator-tls-cert-file",
            cert_path: &operator_cert,
            key_arg: "--operator-tls-key-file",
            key_path: &operator_key,
            extra: &["--operator-host", "operator.localhost"],
            expected: "--operator-token",
            absent: "Failed binding a listener",
        },
        CredCase {
            bind: "127.0.0.1:0",
            operator_bind: UNBINDABLE_NETWORK_ADDRESS,
            cert_arg: "--operator-tls-cert-file",
            cert_path: &operator_cert,
            key_arg: "--operator-tls-key-file",
            key_path: &operator_key,
            extra: &[
                "--operator-host",
                "operator.localhost",
                "--browser-auth-file",
                browser_auth,
                "--console-url",
                PLAIN_HTTP_CONSOLE_URL,
            ],
            expected: "Invalid console URL",
            absent: "--operator-token",
        },
        CredCase {
            bind: UNBINDABLE_NETWORK_ADDRESS,
            operator_bind: "127.0.0.1:0",
            cert_arg: "--tls-cert-file",
            cert_path: &console_cert,
            key_arg: "--tls-key-file",
            key_path: &console_key,
            extra: &["--browser-auth-file", console_bootstrap],
            expected: "Invalid or unavailable browser sign-in configuration",
            absent: "Failed binding a listener",
        },
    ];
    for case in &cases {
        let output = tokio::time::timeout(
            Duration::from_secs(15),
            server(case.bind, case.operator_bind)
                .env("RUST_LOG", "error")
                .args(["--public-url", PUBLIC_ORIGIN])
                .arg(case.cert_arg)
                .arg(case.cert_path)
                .arg(case.key_arg)
                .arg(case.key_path)
                .args(case.extra)
                .stdout(Stdio::piped())
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!output.status.success());
        let logs = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            logs.contains(case.expected),
            "expected `{}`; logs={logs}",
            case.expected
        );
        for absent in [
            case.absent,
            "Failed resolving a listen address",
            "Open the Console once",
        ] {
            assert!(!logs.contains(absent), "unexpected `{absent}`; logs={logs}");
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn startup_refuses_reused_and_malformed_credentials() {
    for (args, reason) in [
        (
            [
                "--api-token",
                "test-token",
                "--operator-token",
                "test-token",
            ],
            "must be distinct",
        ),
        (
            ["--api-token", "test-token", "--enroll-token", "test-token"],
            "must be distinct",
        ),
        (
            [
                "--api-token",
                "test token",
                "--operator-token",
                "operator-token",
            ],
            "valid bearer token characters",
        ),
    ] {
        let output = tokio::time::timeout(
            Duration::from_secs(15),
            server("127.0.0.1:0", "127.0.0.1:0")
                .env("RUST_LOG", "error")
                .args(args)
                .stdout(Stdio::piped())
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stdout.contains(reason) || stderr.contains(reason));
        assert!(!stdout.contains(args[1]) && !stderr.contains(args[1]));
    }
}
