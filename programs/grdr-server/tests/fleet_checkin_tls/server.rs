// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The `grdr-server` binary as a child process, and the trust anchor it logs when it starts.

use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use grdr_crypto::{KeyFileScope, write_private_key_bytes};
use grdr_keys::{KeyBackendConfig, OnlineKeySet, open_key_port};
use grdr_model::TrustedKeyInfo;
use grdr_schema::limits::load_embedded_limits;
use grdr_server_config::identity::new_deployment_id;
use grdr_server_config::state_layout::{DEPLOYMENT_KEYS_FILE, ROOT_KEY_FILE};
use grdr_update::{DEPLOYMENT_ONLINE_ROLES, tuf_role_name};
use jiff::Timestamp;

const STARTUP_DEADLINE: Duration = Duration::from_secs(60);
const READY_LINE: &str = "listeners ready";

/// What a machine needs to trust this server, as the server prints it at start.
pub struct TrustAnchor {
    pub deployment_id: String,
    pub fleet_key: TrustedKeyInfo,
}

pub struct RunningServer {
    child: Child,
    data_dir: PathBuf,
    pub console: SocketAddr,
    pub anchor: TrustAnchor,
    pub enrol_token: String,
}

impl RunningServer {
    /// Starts an embedded server with placed online keys on loopback ports of its choosing and
    /// waits for it to report ready.
    pub fn start() -> Self {
        let enrol_token = format!("enrol-{}", uuid::Uuid::now_v7().simple());
        let data_dir = create_placed_data_dir();
        let mut command = Command::new(env!("CARGO_BIN_EXE_grdr-server"));
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("GRDR_") {
                command.env_remove(name);
            }
        }
        let mut child = command
            .args(["--profile", "embedded", "--data-dir"])
            .arg(&data_dir)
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
            data_dir,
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
        let _ = std::fs::remove_dir_all(&self.data_dir);
    }
}

fn create_placed_data_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "grdr-server-tls-data-{}",
        uuid::Uuid::now_v7().simple()
    ));
    std::fs::create_dir_all(&dir).expect("create server data dir");
    let limits = load_embedded_limits().expect("embedded limits").server.keys;
    let deployment_id = new_deployment_id().expect("new deployment id");
    let port = open_key_port(
        &KeyBackendConfig::default(),
        &dir.join(ROOT_KEY_FILE),
        &limits,
    )
    .expect("open root key port");
    let roles: Vec<String> = DEPLOYMENT_ONLINE_ROLES
        .iter()
        .map(|role| tuf_role_name(*role).expect("valid role name"))
        .collect();
    let role_refs: Vec<&str> = roles.iter().map(String::as_str).collect();
    let set = OnlineKeySet::place(port.as_ref(), &deployment_id, &role_refs, Timestamp::now())
        .expect("place online keys");
    let bytes = serde_json::to_vec(&set).expect("encode online key set");
    write_private_key_bytes(
        &dir.join(DEPLOYMENT_KEYS_FILE),
        &bytes,
        KeyFileScope::User,
        true,
    )
    .expect("write deployment keys file");
    dir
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
