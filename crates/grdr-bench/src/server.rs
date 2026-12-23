// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use grdr_model::CodedError;
use tokio::io::{AsyncBufReadExt as _, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use crate::error::{CODE_BENCH_SERVER, failed};

const READY_MARKER: &str = "listeners ready";
const BIND_FIELD: &str = "bind=";
const TOKEN_BYTES: usize = 32;
const ENV_PREFIX: &str = "GRDR_";

/// A `grdr-server` process on loopback ports it chose itself, with one console token.
#[derive(Clone)]
pub struct Server {
    child: Arc<Mutex<Child>>,
    console: String,
    token: Arc<str>,
}

impl Server {
    pub async fn start(binary: &Path, wait: Duration) -> Result<Self, CodedError> {
        let token = fresh_token()?;
        let mut command = Command::new(binary);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with(ENV_PREFIX) {
                command.env_remove(key);
            }
        }
        let mut child = command
            .args([
                "--profile",
                "embedded",
                "--memory",
                "--bind",
                "127.0.0.1:0",
                "--operator-bind",
                "127.0.0.1:0",
            ])
            .env("GRDR_API_TOKEN", &token)
            .env("GRDR_OPERATOR_TOKEN", fresh_token()?)
            .env("RUST_LOG", "grdr_server=info")
            .env("NO_COLOR", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|err| failed(CODE_BENCH_SERVER, "start the server", err))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| failed(CODE_BENCH_SERVER, "read the server log", "no output pipe"))?;
        let console = tokio::time::timeout(wait, ready_address(stdout))
            .await
            .map_err(|_| {
                failed(
                    CODE_BENCH_SERVER,
                    "start the server",
                    "it was not ready in time",
                )
            })??;
        Ok(Self {
            child: Arc::new(Mutex::new(child)),
            console,
            token: Arc::from(token),
        })
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.console)
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub async fn stop(&self) {
        let mut child = self.child.lock().await;
        let _ = child.kill().await;
    }
}

/// The console address the server logs once its listeners are ready.
async fn ready_address(stdout: tokio::process::ChildStdout) -> Result<String, CodedError> {
    let mut lines = BufReader::new(stdout).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if line.contains(READY_MARKER) {
            return line
                .split_whitespace()
                .find_map(|field| field.strip_prefix(BIND_FIELD))
                .map(str::to_owned)
                .ok_or_else(|| {
                    failed(
                        CODE_BENCH_SERVER,
                        "read the server address",
                        "the ready line names none",
                    )
                });
        }
    }
    Err(failed(
        CODE_BENCH_SERVER,
        "start the server",
        "it exited before it was ready",
    ))
}

fn fresh_token() -> Result<String, CodedError> {
    let mut bytes = [0_u8; TOKEN_BYTES];
    grdr_crypto::fill_random(&mut bytes)
        .map_err(|err| failed(CODE_BENCH_SERVER, "make a token", err))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}
