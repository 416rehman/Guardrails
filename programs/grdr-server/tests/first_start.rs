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
    let dir = std::env::temp_dir().join(format!("grdr-first-start-{}", uuid::Uuid::now_v7()));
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

#[tokio::test]
async fn network_listeners_refuse_missing_credentials_in_their_own_realm() {
    for (bind, operator_bind, expected) in [
        ("0.0.0.0:0", "127.0.0.1:0", "--api-token"),
        ("127.0.0.1:0", "0.0.0.0:0", "--operator-token"),
    ] {
        let output = tokio::time::timeout(
            Duration::from_secs(15),
            server(bind, operator_bind)
                .args(["--public-url", PUBLIC_ORIGIN])
                .stdout(Stdio::piped())
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stdout.contains(expected) || stderr.contains(expected));
        assert!(!stderr.contains("Open the Console once"));
    }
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
