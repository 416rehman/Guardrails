// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The `grdr-server` binary as a child process, and the trust anchor it logs when it starts.

use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use grdr_model::TrustedKeyInfo;

const STARTUP_DEADLINE: Duration = Duration::from_secs(60);
const READY_LINE: &str = "listeners ready";

/// What a machine needs to trust this server, as the server prints it at start.
pub struct TrustAnchor {
    pub deployment_id: String,
    pub fleet_key: TrustedKeyInfo,
}

pub struct RunningServer {
    child: Child,
    pub console: SocketAddr,
    pub anchor: TrustAnchor,
    pub enrol_token: String,
}

impl RunningServer {
    /// Starts an embedded in-memory server on loopback ports of its choosing and waits for it to
    /// report ready.
    pub fn start() -> Self {
        let enrol_token = format!("enrol-{}", uuid::Uuid::now_v7().simple());
        let mut command = Command::new(env!("CARGO_BIN_EXE_grdr-server"));
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("GRDR_") {
                command.env_remove(name);
            }
        }
        let mut child = command
            .args(["--profile", "embedded", "--memory"])
            .args(["--bind", "127.0.0.1:0", "--operator-bind", "127.0.0.1:0"])
            .env("GRDR_ENROLL_TOKEN", &enrol_token)
            .env("RUST_LOG", "grdr_server=info")
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn grdr-server");
        let stdout = child.stdout.take().expect("server stdout");
        let (lines, received) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if lines.send(line).is_err() {
                    break;
                }
            }
        });
        let (console, anchor) = read_startup(received);
        Self {
            child,
            console,
            anchor,
            enrol_token,
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read_startup(received: mpsc::Receiver<String>) -> (SocketAddr, TrustAnchor) {
    let deadline = Instant::now() + STARTUP_DEADLINE;
    let mut deployment_id = None;
    let mut fleet_key = None;
    let console = loop {
        let wait = deadline.saturating_duration_since(Instant::now());
        let line = received
            .recv_timeout(wait)
            .expect("the server logged its listeners before the deadline");
        deployment_id = deployment_id.or_else(|| field(&line, "deployment_id="));
        fleet_key = fleet_key.or_else(|| {
            let spec = field(&line, "pinned_key=")?;
            TrustedKeyInfo::parse_pinned(&spec).ok()
        });
        if line.contains(READY_LINE) {
            let bind = field(&line, "bind=").expect("ready line names the Console bind");
            break bind.parse().expect("bound Console address");
        }
    };
    std::thread::spawn(move || while received.recv().is_ok() {});
    let anchor = TrustAnchor {
        deployment_id: deployment_id.expect("server logged its deployment id"),
        fleet_key: fleet_key.expect("server logged its fleet key"),
    };
    (console, anchor)
}

fn field(line: &str, prefix: &str) -> Option<String> {
    line.split_whitespace()
        .find_map(|word| word.strip_prefix(prefix))
        .map(str::to_owned)
}
