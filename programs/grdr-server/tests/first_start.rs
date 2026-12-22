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
/// A non-loopback address this host does not own (RFC 5737 TEST-NET-1), for Operator checks
/// that need a network listen. Every case puts the Console on a loopback port the test holds,
/// so a check that ran after bind would log a bind failure on every host.
const UNBINDABLE_NETWORK_ADDRESS: &str = "192.0.2.1:0";
/// Refused by the console URL check, which runs after the credential check and before bind.
const PLAIN_HTTP_CONSOLE_URL: &str = "http://console.example.invalid";

fn server_command() -> Command {
    server_command_on(&["--memory"])
}

/// An Embedded server on `storage`: `--memory`, or `--data-dir` and its directory.
fn server_command_on(storage: &[&str]) -> Command {
    server_command_with("embedded", storage)
}

/// A server of `profile` on `storage`.
fn server_command_with(profile: &str, storage: &[&str]) -> Command {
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
        "GRDR_API_ALLOWED_ORIGINS",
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
        "GRDR_OPERATOR_POSTGRES_DSN",
        "GRDR_OPERATOR_POSTGRES_DSN_FILE",
        "GRDR_OPERATOR_CLIENT_CA_FILE",
        "GRDR_OUTBOX_DESTINATIONS_FILE",
        "GRDR_VPA_INSTANCES_FILE",
        "GRDR_CHAT_CALLBACKS_FILE",
        "GRDR_POLLER_SOURCES_FILE",
        "GRDR_OPENBAO_URL",
        "GRDR_OPENBAO_TOKEN",
        "GRDR_OPENBAO_KV_MOUNT",
    ] {
        command.env_remove(key);
    }
    command
        .env("RUST_LOG", "warn")
        .args(["--profile", profile])
        .args(storage)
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
    let (mut link, mut lines) = console_link(&mut child).await.unwrap();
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

/// The one-time Console link the server prints, and the rest of its stderr.
async fn console_link(
    child: &mut tokio::process::Child,
) -> Option<(
    Url,
    tokio::io::Lines<BufReader<tokio::process::ChildStderr>>,
)> {
    let mut lines = BufReader::new(child.stderr.take()?).lines();
    let link = tokio::time::timeout(Duration::from_secs(15), async {
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some((_, link)) = line.split_once("seconds: http://") {
                return Url::parse(&format!("http://{link}")).ok();
            }
        }
        None
    })
    .await
    .ok()??;
    Some((link, lines))
}

/// The Console address the server logs once its listeners are ready, from `RUST_LOG=info`
/// stdout.
async fn bound_console_address(stdout: tokio::process::ChildStdout) -> Option<String> {
    let mut logs = BufReader::new(stdout).lines();
    tokio::time::timeout(Duration::from_secs(15), async {
        while let Ok(Some(line)) = logs.next_line().await {
            if line.contains("listeners ready") {
                return line
                    .split_whitespace()
                    .find_map(|field| field.strip_prefix("bind="))
                    .map(str::to_owned);
            }
        }
        None
    })
    .await
    .ok()?
}

#[tokio::test]
async fn a_port_zero_start_issues_and_links_on_the_bound_port() {
    let mut child = server("127.0.0.1:0", "127.0.0.1:0")
        .env("RUST_LOG", "grdr_server=info")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (link, _lines) = console_link(&mut child).await.unwrap();
    let bound = bound_console_address(stdout).await.unwrap();
    assert!(!bound.ends_with(":0"), "bound={bound}");
    assert_eq!(
        format!("{}:{}", link.host_str().unwrap(), link.port().unwrap()),
        bound
    );
    let origin = link.origin().ascii_serialization();
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let fetch = |path: &str| {
        let request = http.get(link.join(path).unwrap());
        async move {
            request
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        }
    };
    let discovery = fetch("/.well-known/openid-configuration").await;
    assert_eq!(discovery["issuer"], origin);
    let resource = fetch("/.well-known/oauth-protected-resource").await;
    assert_eq!(resource["authorization_servers"][0], origin);
    assert_eq!(resource["resource"], format!("{origin}/mcp"));
    child.kill().await.unwrap();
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
    let console_without_sign_in = dir.join("console-without-sign-in.json");
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
        &console_without_sign_in,
        format!(r#"{{"console":{{"origin":{PUBLIC_ORIGIN:?}}}}}"#).as_bytes(),
    )
    .unwrap();
    let console_without_sign_in = console_without_sign_in.to_str().unwrap();
    let held_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let held_listen = held_listener.local_addr().unwrap().to_string();
    let console_tls = [
        "--tls-cert-file",
        console_cert.to_str().unwrap(),
        "--tls-key-file",
        console_key.to_str().unwrap(),
    ];
    let operator_tls = [
        "--operator-tls-cert-file",
        operator_cert.to_str().unwrap(),
        "--operator-tls-key-file",
        operator_key.to_str().unwrap(),
        "--operator-host",
        "operator.localhost",
    ];
    // An Operator bootstrap off loopback keeps its token beside a data directory.
    let state_dir = dir.join("state");
    let disk = ["--data-dir", state_dir.to_str().unwrap()];
    let memory = ["--memory"];
    struct CredCase<'a> {
        storage: &'a [&'a str],
        bind: &'a str,
        operator_bind: &'a str,
        args: Vec<&'a str>,
        expected: &'a str,
        absent: &'a str,
    }
    let cases = [
        CredCase {
            storage: &memory,
            bind: &held_listen,
            operator_bind: "127.0.0.1:0",
            args: console_tls.to_vec(),
            expected: "--api-token",
            absent: "--operator-token",
        },
        CredCase {
            storage: &memory,
            bind: &held_listen,
            operator_bind: UNBINDABLE_NETWORK_ADDRESS,
            args: operator_tls.to_vec(),
            expected: "--operator-token",
            absent: "--api-token",
        },
        CredCase {
            storage: &disk,
            bind: &held_listen,
            operator_bind: UNBINDABLE_NETWORK_ADDRESS,
            args: [
                operator_tls.as_slice(),
                &[
                    "--browser-auth-file",
                    browser_auth,
                    "--console-url",
                    PLAIN_HTTP_CONSOLE_URL,
                ],
            ]
            .concat(),
            expected: "Invalid console URL",
            absent: "--operator-token",
        },
        CredCase {
            storage: &memory,
            bind: &held_listen,
            operator_bind: "127.0.0.1:0",
            args: [
                console_tls.as_slice(),
                &["--browser-auth-file", console_bootstrap],
            ]
            .concat(),
            expected: "Invalid or unavailable browser sign-in configuration",
            absent: "--api-token",
        },
        CredCase {
            storage: &memory,
            bind: &held_listen,
            operator_bind: "127.0.0.1:0",
            args: vec!["--browser-auth-file", console_without_sign_in],
            expected: "set the Console browser origin to plain HTTP",
            absent: "Failed generating the Console launch link",
        },
    ];
    for case in &cases {
        let output = tokio::time::timeout(
            Duration::from_secs(15),
            server_command_on(case.storage)
                .args(["--bind", case.bind, "--operator-bind", case.operator_bind])
                .env("RUST_LOG", "error")
                .args(["--public-url", PUBLIC_ORIGIN])
                .args(&case.args)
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
            "Failed binding a listener",
            "Failed resolving a listen address",
            "Open the Console once",
        ] {
            assert!(!logs.contains(absent), "unexpected `{absent}`; logs={logs}");
        }
    }
    drop(held_listener);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn integration_files_are_checked_before_binding() {
    let dir = private_test_base_dir().join(format!("grdr-first-start-{}", uuid::Uuid::now_v7()));
    let data_dir = dir.join("data");
    grdr_peer_os::fs_open::create_private_dir_all(&data_dir).unwrap();
    let storage = ["--data-dir", data_dir.to_str().unwrap()];
    let mut boot = server_command_on(&storage)
        .args(["--bind", "127.0.0.1:0", "--operator-bind", "127.0.0.1:0"])
        .env("RUST_LOG", "grdr_server=info")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    bound_console_address(boot.stdout.take().unwrap())
        .await
        .unwrap();
    boot.kill().await.unwrap();
    boot.wait().await.unwrap();
    let org_id: String = rusqlite::Connection::open_with_flags(
        data_dir.join(grdr_server_config::state_layout::ORGANISATION_FILE),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
    .query_row(
        "SELECT organisation_id FROM organisation WHERE initial = 1",
        [],
        |row| row.get(0),
    )
    .unwrap();
    let malformed = dir.join("malformed.json");
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(&malformed, b"not json").unwrap();
    let registry_source = dir.join("sources.json");
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
        &registry_source,
        format!(
            r#"[{{"organisation_id":"{org_id}","source_id":"registry","kind":"mcp_registry",
            "endpoint_url":"https://registry.example.invalid","interval_secs":300}}]"#,
        )
        .as_bytes(),
    )
    .unwrap();
    let vpa_instances = dir.join("vpa.json");
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
        &vpa_instances,
        format!(
            r#"[{{"organisation_id":"{org_id}","instance_id":"vendor-1",
            "vendor":"anthropic_inference_hooks",
            "signing_secret":{{"store":"openbao","key":"hook-key"}},
            "pseudonym_key":{{"store":"openbao","key":"pseudonym"}},
            "vendor_on_failure":"closed"}}]"#,
        )
        .as_bytes(),
    )
    .unwrap();
    let chat_callbacks = dir.join("chat.json");
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
        &chat_callbacks,
        format!(
            r#"[{{"organisation_id":"{org_id}","instance_id":"slack-1",
            "signing_secret":{{"store":"openbao","key":"chat-key"}},
            "chat_users":{{"U02ALICE":"alice@example.invalid"}}}}]"#,
        )
        .as_bytes(),
    )
    .unwrap();
    let malformed = malformed.to_str().unwrap();
    let registry_source = registry_source.to_str().unwrap();
    let vpa_instances = vpa_instances.to_str().unwrap();
    let chat_callbacks = chat_callbacks.to_str().unwrap();
    let held_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let held_listen = held_listener.local_addr().unwrap().to_string();
    let outbox = "Invalid outbox delivery settings";
    /// The environment, the arguments and the refusal a start logs.
    type Case<'a> = (&'a [(&'a str, &'a str)], &'a [&'a str], &'a str);
    let cases: [Case; 8] = [
        (
            &[("GRDR_OUTBOX_DESTINATIONS_FILE", malformed)],
            &["--ephemeral-outbox"],
            outbox,
        ),
        // Delivery is disabled, but the pollers deliver through the same worker.
        (
            &[
                ("GRDR_OUTBOX_DESTINATIONS_FILE", malformed),
                ("GRDR_POLLER_SOURCES_FILE", registry_source),
            ],
            &[],
            outbox,
        ),
        (
            &[("GRDR_OPENBAO_URL", "https://openbao.example.invalid")],
            &["--ephemeral-outbox"],
            "GRDR_OPENBAO_TOKEN is not",
        ),
        (
            &[
                ("GRDR_VPA_INSTANCES_FILE", vpa_instances),
                ("GRDR_OPENBAO_URL", "https://openbao.example.invalid"),
            ],
            &[],
            "GRDR_OPENBAO_TOKEN is not",
        ),
        (
            &[
                ("GRDR_CHAT_CALLBACKS_FILE", chat_callbacks),
                ("GRDR_OPENBAO_URL", "https://openbao.example.invalid"),
            ],
            &[],
            "GRDR_OPENBAO_TOKEN is not",
        ),
        (
            &[("GRDR_VPA_INSTANCES_FILE", malformed)],
            &[],
            "Invalid vendor hook instances file",
        ),
        (
            &[("GRDR_CHAT_CALLBACKS_FILE", malformed)],
            &[],
            "Invalid chat callback instances file",
        ),
        (
            &[("GRDR_POLLER_SOURCES_FILE", malformed)],
            &[],
            "Invalid poller sources file",
        ),
    ];
    for (envs, args, expected) in &cases {
        let output = tokio::time::timeout(
            Duration::from_secs(15),
            server_command_on(&storage)
                .args(["--bind", &held_listen, "--operator-bind", "127.0.0.1:0"])
                .envs(envs.iter().copied())
                .env("RUST_LOG", "error")
                .args(*args)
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
            logs.contains(expected),
            "expected `{expected}`; logs={logs}"
        );
        for absent in ["Failed binding a listener", "Open the Console once"] {
            assert!(!logs.contains(absent), "unexpected `{absent}`; logs={logs}");
        }
    }
    drop(held_listener);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Runs a start while the test holds its Console port, and returns whether it succeeded and
/// its logs.
async fn start_holding_the_console_port(mut command: Command) -> Option<(bool, String)> {
    let held_listener = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
    let held_listen = held_listener.local_addr().ok()?.to_string();
    let output = tokio::time::timeout(
        Duration::from_secs(30),
        command
            .args(["--bind", &held_listen, "--operator-bind", "127.0.0.1:0"])
            .args(["--enroll-token", "enrol-token-878"])
            .env("RUST_LOG", "error")
            .stdout(Stdio::piped())
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    drop(held_listener);
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Some((output.status.success(), logs))
}

/// Whether `command` is refused for a delivery store that cannot open, without trying to bind;
/// the logs when it is not.
async fn store_refused_before_binding(command: Command) -> Result<(), String> {
    let (started, logs) = start_holding_the_console_port(command)
        .await
        .ok_or("the start did not finish")?;
    if !started
        && logs.contains("Failed opening the outbox delivery store")
        && !logs.contains("Failed binding a listener")
    {
        Ok(())
    } else {
        Err(logs)
    }
}

#[tokio::test]
async fn a_delivery_store_that_cannot_open_is_refused_before_binding() {
    let dir = private_test_base_dir().join(format!("grdr-first-start-{}", uuid::Uuid::now_v7()));
    let data_dir = dir.join("data");
    let outbox = data_dir.join(grdr_server_config::state_layout::OUTBOX_JOBS_FILE);
    grdr_peer_os::fs_open::create_private_dir_all(&outbox).unwrap();

    let storage = ["--data-dir", data_dir.to_str().unwrap()];
    assert_eq!(
        store_refused_before_binding(server_command_on(&storage)).await,
        Ok(())
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// The key the shared outbox tests seal the cluster signing seed with.
const CLUSTER_OUTBOX_KEY: [u8; 32] = [71; 32];

#[tokio::test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN and GRDR_TEST_POSTGRES_OPERATOR_DSN on a disposable, schema-applied PostgreSQL database"]
async fn a_replica_with_another_shared_outbox_key_is_refused_before_binding() {
    let dsn = std::env::var("GRDR_TEST_POSTGRES_DSN").unwrap();
    let pg = grdr_rel_postgres::PostgresRelationalStore::connect(
        grdr_rel_postgres::PostgresConfig::parse_dsn(&dsn).unwrap(),
    )
    .unwrap();
    // Store the cluster seed when none is stored yet, as the first replica does.
    let seal =
        grdr_rel_postgres::OutboxSeal::new(grdr_crypto::AeadKey::from_bytes(CLUSTER_OUTBOX_KEY));
    pg.outbox_delivery_signer(&seal).unwrap();
    let dir = private_test_base_dir().join(format!("grdr-first-start-{}", uuid::Uuid::now_v7()));
    grdr_peer_os::fs_open::create_private_dir_all(&dir).unwrap();
    let key_file = dir.join("outbox.key");
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(&key_file, &[72; 32]).unwrap();
    let state_dir = dir.join("state");
    let mut command = server_command_with("ha", &["--data-dir", state_dir.to_str().unwrap()]);
    command
        .env("GRDR_POSTGRES_DSN", &dsn)
        .env(
            "GRDR_OPERATOR_POSTGRES_DSN",
            std::env::var("GRDR_TEST_POSTGRES_OPERATOR_DSN").unwrap(),
        )
        .env("GRDR_OBJECT_STORE_DIR", dir.join("objects"))
        .env("GRDR_OUTBOX_KEY_FILE", &key_file);

    assert_eq!(store_refused_before_binding(command).await, Ok(()));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn destinations_for_two_organisations_are_refused_before_binding() {
    let dir = private_test_base_dir().join(format!("grdr-first-start-{}", uuid::Uuid::now_v7()));
    let data_dir = dir.join("data");
    grdr_peer_os::fs_open::create_private_dir_all(&data_dir).unwrap();
    let destinations = dir.join("destinations.json");
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
        &destinations,
        br#"{"destinations": [
            {"organisation_id": "org-a", "destination_id": "siem",
             "endpoint_url": "https://siem.example.invalid/hook", "host_constraints": [],
             "sink_kind": {"kind": "webhook_ed25519"}, "paused": true},
            {"organisation_id": "org-b", "destination_id": "siem",
             "endpoint_url": "https://siem.example.invalid/hook", "host_constraints": [],
             "sink_kind": {"kind": "webhook_ed25519"}, "paused": true}]}"#,
    )
    .unwrap();
    let mut command = server_command_on(&["--data-dir", data_dir.to_str().unwrap()]);
    command.env("GRDR_OUTBOX_DESTINATIONS_FILE", &destinations);

    let (started, logs) = start_holding_the_console_port(command).await.unwrap();
    assert!(!started, "logs={logs}");
    assert!(
        logs.contains("Invalid outbox delivery settings"),
        "logs={logs}"
    );
    assert!(!logs.contains("Failed binding a listener"), "logs={logs}");
    let outbox = data_dir.join(grdr_server_config::state_layout::OUTBOX_JOBS_FILE);
    let saved: i64 =
        rusqlite::Connection::open_with_flags(&outbox, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .query_row(
                "SELECT (SELECT COUNT(*) FROM outbox_destination)
                      + (SELECT COUNT(*) FROM outbox_local_organisation)",
                [],
                |row| row.get(0),
            )
            .unwrap();
    assert_eq!(saved, 0);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_start_refused_at_bind_leaves_no_enrolment_key_or_destination() {
    let dir = private_test_base_dir().join(format!("grdr-first-start-{}", uuid::Uuid::now_v7()));
    let data_dir = dir.join("data");
    grdr_peer_os::fs_open::create_private_dir_all(&data_dir).unwrap();
    let destinations = dir.join("destinations.json");
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
        &destinations,
        br#"{"destinations": [{"organisation_id": "org-default", "destination_id": "siem",
            "endpoint_url": "https://siem.example.invalid/hook", "host_constraints": [],
            "sink_kind": {"kind": "webhook_ed25519"}, "paused": true}]}"#,
    )
    .unwrap();
    let storage = ["--data-dir", data_dir.to_str().unwrap()];
    let held_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let held_listen = held_listener.local_addr().unwrap().to_string();
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        server_command_on(&storage)
            .args(["--bind", &held_listen, "--operator-bind", "127.0.0.1:0"])
            .args(["--enroll-token", "enrol-token-878"])
            .env("GRDR_OUTBOX_DESTINATIONS_FILE", &destinations)
            .env("RUST_LOG", "error")
            .stdout(Stdio::piped())
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    drop(held_listener);
    assert!(!output.status.success());
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(logs.contains("Failed binding a listener"), "logs={logs}");

    // The delivery store opens before bind; the declared destination is saved only after it.
    let outbox = data_dir.join(grdr_server_config::state_layout::OUTBOX_JOBS_FILE);
    let saved: i64 =
        rusqlite::Connection::open_with_flags(&outbox, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM outbox_destination", [], |row| {
                row.get(0)
            })
            .unwrap();
    assert_eq!(saved, 0);

    let mut child = server_command_on(&storage)
        .args(["--bind", "127.0.0.1:0", "--operator-bind", "127.0.0.1:0"])
        .args(["--api-token", "api-token-878"])
        .env("RUST_LOG", "grdr_server=info")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let bound = bound_console_address(child.stdout.take().unwrap())
        .await
        .unwrap();
    let keys = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
        .get(format!("http://{bound}/v1/deployment-keys"))
        .header(AUTHORIZATION, "Bearer api-token-878")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(keys["keys"], Value::Array(Vec::new()), "keys={keys}");
    child.kill().await.unwrap();
    child.wait().await.unwrap();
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
