// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `grdr join` end to end: the CLI, the service, the uplink and a real server set up by
//! `grdr server init`, joined by the server certificate's fingerprint alone.

use std::error::Error;
use std::io::Write as _;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use grdr_model::enrolment::{DeviceLifecycleState, ENROLMENT_RECORD_FILE};
use grdr_model::enrolment_seal::SignedEnrolmentRecord;

const SERVER_READY_TIMEOUT: Duration = Duration::from_secs(120);
const DEVICE_LIST_TIMEOUT: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_millis(250);
const OPERATOR_HOST: &str = "localhost.localdomain";
const LIST_DEVICES_PATH: &str = "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices";
const CREATE_KEY_PATH: &str = "/grdr.api.inventory.v1alpha1.InventoryService/CreateDeploymentKey";
const KEY_READER: &str = "security-team";
const FINGERPRINT_LINE: &str = "Server certificate fingerprint: ";

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Lab {
    root: PathBuf,
    bin: PathBuf,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// What `grdr server init` wrote that a test reads back.
struct InitOutput {
    fingerprint: String,
    console_token: String,
    ca_pem: Vec<u8>,
    /// The signed `enrol.toml` that names the server and carries its enrolment key.
    enrol_file: PathBuf,
}

#[test]
#[ignore = "requires a non-agent host shell: grdr-daemon refuses local join/leave mutations under agent or script-interpreter lineage (GRDR-DAEM-0004)"]
fn join_by_fingerprint_enrols_the_machine_and_it_appears_in_its_organisation() {
    run_join_by_fingerprint().expect("join by fingerprint");
}

#[test]
#[ignore = "requires a non-agent host shell: grdr-daemon refuses local join/leave mutations under agent or script-interpreter lineage (GRDR-DAEM-0004)"]
fn install_apply_enrols_from_the_install_file_and_removes_the_credential() {
    run_install_apply().expect("install apply");
}

/// A real server and a service that is not yet joined.
struct Fleet {
    lab: Lab,
    origin: String,
    init: InitOutput,
    console: reqwest::blocking::Client,
    data_dir: PathBuf,
    state_dir: PathBuf,
    local_endpoint: String,
    daemon_log: PathBuf,
    _server: ChildGuard,
    _daemon: ChildGuard,
}

fn start_fleet() -> Result<Fleet, Box<dyn Error>> {
    let lab = Lab::new()?;
    let api_port = free_port()?;
    let operator_port = free_port()?;
    let origin = format!("https://127.0.0.1:{api_port}");
    let server_dir = lab.root.join("server");
    let init = grdr(&lab.root)
        .args(["server", "init", "--data-dir"])
        .arg(&server_dir)
        .args(["--server-origin", &origin])
        .args(["--bind", &format!("127.0.0.1:{api_port}")])
        .args(["--operator-bind", &format!("127.0.0.1:{operator_port}")])
        .args(["--operator-host", OPERATOR_HOST])
        .output()?;
    let init = read_init(&init, &server_dir)?;

    let server = ChildGuard(
        Command::new(lab.sibling("grdr-server"))
            .arg("--config")
            .arg(server_dir.join("server.toml"))
            .env("RUST_LOG", "warn")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    wait_for_listener(SocketAddr::from(([127, 0, 0, 1], api_port)))?;
    let console = console_client(&init)?;

    let id = std::process::id();
    let local_endpoint = lab.endpoint("local", id);
    let data_dir = lab.root.join("data");
    let state_dir = lab.root.join("state");
    let daemon_log = lab.root.join("daemon.log");
    let daemon = ChildGuard(
        Command::new(lab.sibling("grdr-daemon"))
            .args(["--profile", "user", "--data-dir"])
            .arg(&data_dir)
            .arg("--state-dir")
            .arg(&state_dir)
            .args(["--decide-endpoint", &lab.endpoint("decide", id)])
            .args(["--local-endpoint", &local_endpoint])
            .args(["--sensor-ingest-endpoint", &lab.endpoint("ingest", id)])
            .arg("--uplink-bin")
            .arg(lab.sibling("grdr-uplink"))
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&daemon_log)?))
            .spawn()?,
    );
    Ok(Fleet {
        lab,
        origin,
        init,
        console,
        data_dir,
        state_dir,
        local_endpoint,
        daemon_log,
        _server: server,
        _daemon: daemon,
    })
}

fn run_join_by_fingerprint() -> Result<(), Box<dyn Error>> {
    let fleet = start_fleet()?;
    let Fleet {
        lab,
        origin,
        init,
        console,
        data_dir,
        state_dir,
        local_endpoint,
        ..
    } = &fleet;
    let enrol_key = &issue_key_with_reader(console, origin, init)?;

    let joined = join_when_service_answers(lab, origin, init, enrol_key, local_endpoint)?;
    let stderr = String::from_utf8_lossy(&joined.stderr);
    if !joined.status.success() {
        return Err(format!(
            "grdr join failed: {}{stderr}",
            String::from_utf8_lossy(&joined.stdout)
        )
        .into());
    }
    let reply: serde_json::Value = serde_json::from_slice(&joined.stdout)?;
    if reply.pointer("/joined/outcome").and_then(|o| o.as_str()) != Some("joined") {
        return Err(format!("join did not finish: {reply}").into());
    }
    let org = reply
        .pointer("/joined/server_org_id")
        .and_then(|o| o.as_str())
        .ok_or("join reply names no organisation")?;

    let record = read_record(data_dir, state_dir)?;
    let DeviceLifecycleState::Enrolled {
        server_url,
        server_org_id,
        readers,
        locked_rules,
        fleet_trust,
        ..
    } = record
    else {
        return Err(format!("the service did not record an enrolment: {record:?}").into());
    };
    if server_url != *origin || server_org_id != org {
        return Err(format!("record names {server_url} / {server_org_id}").into());
    }
    if readers != [KEY_READER] {
        return Err(
            format!("the key names {KEY_READER} as its reader, recorded {readers:?}").into(),
        );
    }
    if !locked_rules.is_empty() {
        return Err("the server locks no rules, so none may be recorded".into());
    }
    if fleet_trust.spki_pins != vec![init.fingerprint.clone()]
        || fleet_trust.server_tls_anchors.is_some()
    {
        return Err("the machine must trust the server by the pinned key alone".into());
    }

    let devices = list_devices_until_one(console, origin, init)?;
    if devices.len() != 1 {
        return Err(format!("expected the one joined machine, got {devices:?}").into());
    }

    let left = grdr(&lab.root)
        .args(["leave", "--json"])
        .env("GRDR_LOCAL_ENDPOINT", local_endpoint)
        .output()?;
    if !left.status.success() {
        return Err(format!(
            "grdr leave failed: {}{}",
            String::from_utf8_lossy(&left.stdout),
            String::from_utf8_lossy(&left.stderr),
        )
        .into());
    }
    let after_leave = read_record(data_dir, state_dir)?;
    if !matches!(after_leave, DeviceLifecycleState::Standalone { .. }) {
        return Err(format!("expected Standalone record after leave, got {after_leave:?}").into());
    }
    Ok(())
}

/// A silent install: the install file names the server and the signed enrolment file `grdr
/// server init` wrote; `grdr install apply` enrols the machine through the service and deletes
/// the enrolment file, and applying again changes nothing.
fn run_install_apply() -> Result<(), Box<dyn Error>> {
    let fleet = start_fleet()?;
    let enrol_file = fleet.lab.root.join("enrol.toml");
    std::fs::copy(&fleet.init.enrol_file, &enrol_file)?;
    let install_file = fleet.lab.root.join("install.toml");
    std::fs::write(
        &install_file,
        format!(
            "schema = \"grdr.install.v1alpha1\"\n[enrolment]\nserver_origin = \"{}\"\nenrol_file = \"enrol.toml\"\n",
            fleet.origin
        ),
    )?;
    let apply = |label: &str| -> Result<serde_json::Value, Box<dyn Error>> {
        let output = grdr(&fleet.lab.root)
            .args(["install", "apply", "--json", "--install-file"])
            .arg(&install_file)
            .arg("--state-dir")
            .arg(&fleet.state_dir)
            .env("GRDR_LOCAL_ENDPOINT", &fleet.local_endpoint)
            .output()?;
        if !output.status.success() {
            return Err(format!(
                "{label}: grdr install apply failed: {}{}\nservice log: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
                std::fs::read_to_string(&fleet.daemon_log).unwrap_or_default()
            )
            .into());
        }
        Ok(serde_json::from_slice(&output.stdout)?)
    };

    let first = apply("first")?;
    if first.pointer("/applied/outcome").and_then(|o| o.as_str()) != Some("enrolled") {
        return Err(format!("the first apply did not enrol: {first}").into());
    }
    if enrol_file.exists() {
        return Err("the enrolment file must be deleted once the join is accepted".into());
    }
    let record = read_record(&fleet.data_dir, &fleet.state_dir)?;
    let DeviceLifecycleState::Enrolled { server_url, .. } = record else {
        return Err(format!("the service did not record an enrolment: {record:?}").into());
    };
    if server_url != fleet.origin {
        return Err(format!("the record names {server_url}, not {}", fleet.origin).into());
    }
    let devices = list_devices_until_one(&fleet.console, &fleet.origin, &fleet.init)?;
    if devices.len() != 1 {
        return Err(format!("expected the one enrolled machine, got {devices:?}").into());
    }

    let second = apply("second")?;
    if second.pointer("/applied/outcome").and_then(|o| o.as_str()) != Some("already_enrolled") {
        return Err(format!("applying again must change nothing: {second}").into());
    }
    Ok(())
}

impl Lab {
    fn new() -> Result<Self, Box<dyn Error>> {
        let root = private_base_dir().join(format!("grdr-join-e2e-{}", uuid::Uuid::now_v7()));
        grdr_peer_os::fs_open::create_private_dir_all(&root)?;
        let bin = root.join("bin");
        grdr_peer_os::fs_open::create_private_dir_all(&bin)?;
        for name in ["grdr-server", "grdr-daemon", "grdr-uplink"] {
            let built = built_sibling(name)?;
            std::fs::copy(&built, bin.join(exe(name)))?;
        }
        Ok(Self { root, bin })
    }

    fn sibling(&self, name: &str) -> PathBuf {
        self.bin.join(exe(name))
    }

    fn endpoint(&self, service: &str, id: u32) -> String {
        if cfg!(windows) {
            format!(r"\\.\pipe\grdr-it-{service}-{id}")
        } else {
            self.root
                .join(format!("{service}-{id}.sock"))
                .display()
                .to_string()
        }
    }
}

fn grdr(workdir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_grdr"));
    command
        .current_dir(workdir)
        .env("GRDR_TEST_CALLER", "person")
        .env_remove("GRDR_ENROL_KEY")
        .env_remove("GRDR_CONFIG")
        .env_remove("GRDR_DATA_DIR");
    command
}

fn read_init(output: &Output, server_dir: &Path) -> Result<InitOutput, Box<dyn Error>> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Err(format!(
            "grdr server init failed: {stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let fingerprint = stdout
        .lines()
        .find_map(|line| line.strip_prefix(FINGERPRINT_LINE))
        .and_then(|value| value.strip_prefix("sha256:"))
        .ok_or("grdr server init printed no certificate fingerprint")?
        .trim()
        .to_owned();
    let bootstrap = std::fs::read_dir(server_dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("bootstrap-"))
        })
        .ok_or("grdr server init wrote no bootstrap folder")?;
    Ok(InitOutput {
        fingerprint,
        console_token: std::fs::read_to_string(bootstrap.join("console-token"))?
            .trim()
            .to_owned(),
        ca_pem: std::fs::read(bootstrap.join("ca.pem"))?,
        enrol_file: bootstrap.join("enrol.toml"),
    })
}

/// Runs `grdr join` once, relying on the CLI's own bounded wait while the service starts listening.
fn join_when_service_answers(
    lab: &Lab,
    origin: &str,
    init: &InitOutput,
    enrol_key: &str,
    local_endpoint: &str,
) -> Result<Output, Box<dyn Error>> {
    let mut join = grdr(&lab.root)
        .args(["join", origin, "--server-fingerprint"])
        .arg(format!("sha256:{}", init.fingerprint))
        .args(["--key-file", "-", "--yes", "--json"])
        .env("GRDR_LOCAL_ENDPOINT", local_endpoint)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    join.stdin
        .take()
        .ok_or("grdr join has no standard input")?
        .write_all(enrol_key.as_bytes())?;
    Ok(join.wait_with_output()?)
}

fn read_record(data_dir: &Path, state_dir: &Path) -> Result<DeviceLifecycleState, Box<dyn Error>> {
    let key = grdr_crypto::load_or_create_keypair_with_scope(
        &data_dir.join("daemon-signing.key"),
        grdr_crypto::KeyFileScope::User,
    )?;
    let raw = std::fs::read(state_dir.join(ENROLMENT_RECORD_FILE))?;
    let signed: SignedEnrolmentRecord = serde_json::from_slice(&raw)?;
    Ok(signed.verify(&key)?)
}

fn console_client(init: &InitOutput) -> Result<reqwest::blocking::Client, Box<dyn Error>> {
    Ok(reqwest::blocking::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(&init.ca_pem)?])
        .no_proxy()
        .build()?)
}

/// An administrator issues a key that names a reader, so the test can tell terms the server
/// signed from anything the machine could have filled in itself.
fn issue_key_with_reader(
    client: &reqwest::blocking::Client,
    origin: &str,
    init: &InitOutput,
) -> Result<String, Box<dyn Error>> {
    let response = client
        .post(format!("{origin}{CREATE_KEY_PATH}"))
        .bearer_auth(&init.console_token)
        .header("connect-protocol-version", "1")
        .header("x-grdr-confirm", "confirmed")
        .json(&serde_json::json!({
            "label": "join e2e",
            "maxUses": 1,
            "ttlDays": 1,
            "readers": [KEY_READER],
        }))
        .send()?;
    let status = response.status();
    let reply: serde_json::Value = response.json()?;
    if !status.is_success() {
        return Err(format!("issuing a deployment key returned {status}: {reply}").into());
    }
    Ok(reply
        .get("plaintextToken")
        .and_then(|token| token.as_str())
        .ok_or("the server issued no enrolment key")?
        .to_owned())
}

/// The first check-in lands the device in the inventory just after the join returns.
fn list_devices_until_one(
    client: &reqwest::blocking::Client,
    origin: &str,
    init: &InitOutput,
) -> Result<Vec<serde_json::Value>, Box<dyn Error>> {
    let deadline = Instant::now() + DEVICE_LIST_TIMEOUT;
    loop {
        let reply: serde_json::Value = client
            .post(format!("{origin}{LIST_DEVICES_PATH}"))
            .bearer_auth(&init.console_token)
            .header("connect-protocol-version", "1")
            .json(&serde_json::json!({}))
            .send()?
            .error_for_status()?
            .json()?;
        let devices = reply
            .get("devices")
            .and_then(|d| d.as_array())
            .cloned()
            .unwrap_or_default();
        if !devices.is_empty() || Instant::now() >= deadline {
            return Ok(devices);
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn wait_for_listener(addr: SocketAddr) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + SERVER_READY_TIMEOUT;
    while TcpStream::connect_timeout(&addr, POLL_INTERVAL).is_err() {
        if Instant::now() >= deadline {
            return Err(format!("the server did not listen on {addr}").into());
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    Ok(())
}

fn free_port() -> Result<u16, Box<dyn Error>> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

fn exe(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
}

/// `cargo test -p grdr` does not build the other programs, so build them next to `grdr`. Cargo
/// leaves an up-to-date binary alone; a build that fails fails the test.
fn built_sibling(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let grdr = PathBuf::from(env!("CARGO_BIN_EXE_grdr"));
    let bin_dir = grdr.parent().ok_or("grdr binary has no directory")?;
    let mut build = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    build.args(["build", "--locked", "-p", name]);
    if bin_dir.file_name().is_some_and(|dir| dir == "release") {
        build.arg("--release");
    }
    let status = build.status()?;
    let path = bin_dir.join(exe(name));
    if !status.success() || !path.is_file() {
        return Err(format!("building {name} failed ({status})").into());
    }
    Ok(path)
}

/// A folder this user owns: the service and the server refuse state under a folder another
/// principal owns.
fn private_base_dir() -> PathBuf {
    #[cfg(windows)]
    let keys = ["LOCALAPPDATA", "USERPROFILE"];
    #[cfg(not(windows))]
    let keys = ["XDG_RUNTIME_DIR", "HOME"];
    keys.iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .find(|dir| dir.is_absolute() && dir.is_dir())
        .unwrap_or_else(std::env::temp_dir)
}
