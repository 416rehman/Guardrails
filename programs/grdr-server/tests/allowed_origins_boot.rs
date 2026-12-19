// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

const BOOT_CODE: &str = "GRDR-BOOT-0002";

fn server_with_origin(origin: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_grdr-server"));
    command
        .env_remove("GRDR_CONFIG")
        .env_remove("GRDR_API_ALLOWED_ORIGINS")
        .env("RUST_LOG", "error")
        .args(["--memory", "--profile", "embedded"])
        .args(["--bind", "127.0.0.1:0", "--operator-bind", "127.0.0.1:0"])
        .args(["--allowed-origin", origin])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

#[tokio::test]
async fn an_invalid_allowed_origin_stops_startup_naming_the_entry() {
    for entry in [
        "*",
        "null",
        "https://a.example/",
        "https://a.example/path",
        "http://a.example",
        "https://*.a.example",
    ] {
        let output =
            tokio::time::timeout(Duration::from_secs(30), server_with_origin(entry).output())
                .await
                .unwrap()
                .unwrap();
        assert!(!output.status.success(), "{entry}");
        let logs = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(logs.contains(BOOT_CODE), "{entry}: {logs}");
        assert!(logs.contains(entry), "{entry}: {logs}");
        assert!(logs.contains("scheme://host[:port]"), "{entry}: {logs}");
    }
}

#[tokio::test]
async fn the_removed_cors_flag_is_an_unknown_argument() {
    let output = Command::new(env!("CARGO_BIN_EXE_grdr-server"))
        .args(["--memory", "--cors-origins", "https://a.example"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--cors-origins"));
}
