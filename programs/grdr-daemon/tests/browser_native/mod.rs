// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A fake extension talks to the real `grdr-hook` native host over stdio, and the host talks to a
//! live `grdr-daemon`: the way a browser starts the host, the signed `hello`, a decision, a
//! recorded event, and a refused caller (`docs/design/17` section 4).

use std::collections::BTreeSet;
use std::error::Error;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline, SystemConnector};
use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, ControlPoint, KillSwitchState, Mode, PolicyPack,
    PolicyRule, RuleMatch,
};
use grdr_os_clock::{Clock, SystemClock};
use grdr_store_local::spool::{SegmentedSpool, SpoolPolicy};
use grdr_store_local::spool_io::SpoolLane;
use grdr_store_local::{PersistedDaemonSnapshot, SNAPSHOT_SCHEMA_VERSION};
use grdr_wire::browser_allowlist::{BROWSER_ALLOWLIST_FILENAME, FloorSyncFields};
use grdr_wire::browser_native::{
    NATIVE_PROTOCOL_VERSION, NativeActionClass, NativeBrowserTarget, NativeClientMessage,
    NativeDecideRequest, NativeEventKind, NativeEventMessage, NativeHelloReply, NativeHelloRequest,
    NativeHostMessage, decode_native_frame, encode_native_frame,
};

use super::support::{
    built_sibling_exe, open_daemon_sealed_snapshot_store, stage_trusted_test_bin,
};
use super::{ChildGuard, RunRoot, TempDirGuard, endpoint_to_addr, staged_bin_dir};

const DECLARATION: &str = include_str!("../../../../contracts/browser/native-messaging-host.json");
const DEGRADED_RULE_ID: &str = "browser.degraded.fail-closed";
const READY_TIMEOUT: Duration = Duration::from_secs(20);
const REFUSAL_CODE: &str = "GRDR-HOOK-0010";

/// The extension identities the host declaration allows: the Chromium origin and the Firefox ID.
fn declared_identities() -> Result<(String, String), Box<dyn Error>> {
    let decl: serde_json::Value = serde_json::from_str(DECLARATION)?;
    let chrome_id = decl
        .pointer("/allowed_extensions/chrome/0")
        .and_then(serde_json::Value::as_str)
        .ok_or("no declared Chromium extension")?;
    let firefox_id = decl
        .pointer("/allowed_extensions/firefox/0")
        .and_then(serde_json::Value::as_str)
        .ok_or("no declared Firefox extension")?;
    Ok((
        format!("chrome-extension://{chrome_id}/"),
        firefox_id.to_owned(),
    ))
}

struct LiveHost {
    _root: RunRoot,
    _bins: TempDirGuard,
    daemon: Option<ChildGuard>,
    hook_exe: PathBuf,
    state_dir: PathBuf,
    decide_endpoint: String,
    device_id: &'static str,
    floor_key_id: String,
    floor_key_b64: String,
}

impl LiveHost {
    /// Starts a daemon whose organisation policy holds the degraded rule at `degraded_mode`.
    fn start(device_id: &'static str, degraded_mode: Mode) -> Result<Self, Box<dyn Error>> {
        let root = RunRoot::create()?;
        let data_dir = root.path.join("data");
        let state_dir = root.path.join("state");
        let bin_dir = staged_bin_dir(root.id);
        let _ = std::fs::remove_dir_all(&bin_dir);
        let bins = TempDirGuard::new(bin_dir.clone());
        let daemon_exe =
            stage_trusted_test_bin(&bin_dir, &PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon")))?;
        let hook_exe = stage_trusted_test_bin(&bin_dir, &built_sibling_exe("grdr-hook")?)?;

        open_daemon_sealed_snapshot_store(&data_dir)?
            .save_snapshot(&organisation_snapshot(device_id, degraded_mode))?;
        let (decide_endpoint, local_endpoint, ingest_endpoint) = root.endpoints(0);
        let stderr_log = root.path.join("daemon.stderr.log");
        let daemon = ChildGuard(
            Command::new(&daemon_exe)
                .args(["--profile", "user", "--data-dir"])
                .arg(&data_dir)
                .arg("--state-dir")
                .arg(&state_dir)
                .args(["--decide-endpoint", &decide_endpoint])
                .args(["--local-endpoint", &local_endpoint])
                .args(["--sensor-ingest-endpoint", &ingest_endpoint])
                .stdout(Stdio::null())
                .stderr(Stdio::from(std::fs::File::create(&stderr_log)?))
                .spawn()?,
        );
        wait_until_ready(&state_dir, &decide_endpoint).map_err(|err| {
            let log = std::fs::read_to_string(&stderr_log).unwrap_or_default();
            format!("{err}; daemon stderr: {log}")
        })?;
        let floor_pub = std::fs::read_to_string(state_dir.join("floor.pub"))?;
        let (key_id, key_b64) = floor_pub
            .trim()
            .split_once(':')
            .ok_or("floor.pub must read `<key_id>:<key>`")?;
        Ok(Self {
            _root: root,
            _bins: bins,
            daemon: Some(daemon),
            hook_exe,
            floor_key_id: key_id.to_owned(),
            floor_key_b64: key_b64.to_owned(),
            state_dir,
            decide_endpoint,
            device_id,
        })
    }

    fn launch_host(&self, browser_args: &[&str]) -> Command {
        let mut command = Command::new(&self.hook_exe);
        command
            .args(["--socket", &self.decide_endpoint, "--state-dir"])
            .arg(&self.state_dir)
            .args(browser_args);
        command
    }

    /// Runs one browser session: the host reads every message, answers each, and ends at end of input.
    fn session(
        &self,
        browser_args: &[&str],
        messages: &[NativeClientMessage],
    ) -> Result<Vec<NativeHostMessage>, Box<dyn Error>> {
        let mut child = self
            .launch_host(browser_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut wire_in = Vec::new();
        for message in messages {
            wire_in.extend(encode_native_frame(message)?);
        }
        child
            .stdin
            .take()
            .ok_or("stdin was not piped")?
            .write_all(&wire_in)?;
        let mut stdout = Vec::new();
        child
            .stdout
            .take()
            .ok_or("stdout was not piped")?
            .read_to_end(&mut stdout)?;
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .ok_or("stderr was not piped")?
            .read_to_string(&mut stderr)?;
        let status = child.wait()?;
        if !status.success() {
            return Err(format!("grdr-hook exited {status}: {stderr}").into());
        }
        let mut replies = Vec::new();
        let mut rest = stdout.as_slice();
        while !rest.is_empty() {
            let (reply, used) = decode_native_frame(rest)?;
            replies.push(reply);
            rest = rest.get(used..).ok_or("native frame length")?;
        }
        Ok(replies)
    }

    fn stop_daemon(&mut self) {
        self.daemon = None;
    }

    fn assert_hello_is_signed(&self, hello: &NativeHelloReply, fail_closed: bool) {
        assert_eq!(hello.protocol_version, NATIVE_PROTOCOL_VERSION);
        assert_eq!(hello.device_id, self.device_id);
        assert_eq!(hello.floor_signer_key_id, self.floor_key_id);
        assert_eq!(hello.fail_closed_on_degraded, fail_closed);
        assert!(hello.policy_revision.starts_with("epoch-"), "{hello:?}");
        assert!(!hello.floor_digest.is_empty() && !hello.policy_digest.is_empty());
        let signed = FloorSyncFields {
            device_id: &hello.device_id,
            policy_epoch: hello.policy_epoch,
            policy_revision: &hello.policy_revision,
            floor_digest: &hello.floor_digest,
            policy_digest: &hello.policy_digest,
            fail_closed_on_degraded: hello.fail_closed_on_degraded,
        };
        assert!(
            signed.verify(&self.floor_key_b64, &hello.floor_signature_b64),
            "the hello summary must verify against floor.pub"
        );
    }
}

fn wait_until_ready(state_dir: &Path, decide_endpoint: &str) -> Result<(), String> {
    let addr = endpoint_to_addr(decide_endpoint);
    let started = Instant::now();
    while started.elapsed() < READY_TIMEOUT {
        let signed_files_ready = state_dir.join(BROWSER_ALLOWLIST_FILENAME).is_file()
            && state_dir.join("floor.pub").is_file();
        let stamp = FixedTimestampSource::new(
            SystemClock::new()
                .now_wall()
                .unwrap_or(jiff::Timestamp::UNIX_EPOCH),
        );
        if signed_files_ready
            && SystemConnector::default()
                .connect(&addr, IpcDeadline::from_millis_capped(500, 500), &stamp)
                .is_ok()
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err("timed out waiting for the daemon's signed files and decide endpoint".to_owned())
}

fn organisation_snapshot(device_id: &str, degraded_mode: Mode) -> PersistedDaemonSnapshot {
    let rule = PolicyRule {
        id: DEGRADED_RULE_ID.to_owned(),
        title: "Fail closed when the browser host is degraded".to_owned(),
        description: String::new(),
        mode: degraded_mode,
        min_grade: ApprovalGrade::G1,
        enabled: true,
        locked: false,
        matcher: RuleMatch {
            action_classes: vec![ActionClass::DataFlow],
            target_prefixes: Vec::new(),
            target_contains: vec!["chatgpt.com".to_owned()],
            agents: vec!["browser-chrome".to_owned()],
        },
        hits: 0,
        would_ask_hits: 0,
        would_block_hits: 0,
        reason_template: "Browser degraded policy".to_owned(),
        cedar: None,
    };
    PersistedDaemonSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        device_id: device_id.to_owned(),
        hostname: "browser-host-test".to_owned(),
        packs: vec![PolicyPack {
            id: "pack-org-browser".to_owned(),
            name: "Organisation browser policy".to_owned(),
            description: String::new(),
            version: "1.0.0".to_owned(),
            channel: "local".to_owned(),
            rules: vec![rule],
            key_id: None,
            signature: None,
            declared_reads: Default::default(),
        }],
        grants: Vec::new(),
        approvals: Vec::new(),
        approval_streaks: Default::default(),
        revoked_grant_ids: Vec::new(),
        trusted_keys: Vec::new(),
        operator_pins: Vec::new(),
        kill_switch: KillSwitchState::Inactive,
        attempts: Vec::new(),
        receipts: Vec::new(),
        pending_attempts: Vec::new(),
        pending_receipts: Vec::new(),
        session_owners: Vec::new(),
        receipt_owners: Vec::new(),
        last_checkin_server_s: None,
        last_state_reset_id: None,
        org_intel_packs: Default::default(),
        org_intel_watermarks: Default::default(),
    }
}

fn hello(browser: NativeBrowserTarget) -> NativeClientMessage {
    NativeClientMessage::Hello(NativeHelloRequest {
        protocol_version: NATIVE_PROTOCOL_VERSION,
        extension_version: "0.2.0".to_owned(),
        browser,
        organization_id: "org-live".to_owned(),
    })
}

fn upload_decision(request_id: &str, browser_budget_ms: u32) -> NativeClientMessage {
    NativeClientMessage::Decide(NativeDecideRequest {
        request_id: request_id.to_owned(),
        budget_ms: browser_budget_ms,
        action_class: NativeActionClass::DataFlow,
        hostname: "chatgpt.com".to_owned(),
        url_path: "/backend-api/conversation".to_owned(),
        transport: "fetch".to_owned(),
        has_file_upload: true,
        file_extensions: vec![".env".to_owned()],
        secret_rule_ids: Vec::new(),
        tool_name: None,
        server_id: None,
    })
}

#[test]
fn a_chromium_and_a_firefox_session_get_a_signed_hello_a_decision_and_a_recorded_event() {
    let (chrome_origin, firefox_id) = declared_identities().expect("declared identities");
    let mut host = LiveHost::start("dev-live-browser-01", Mode::Block).expect("start live host");

    let chromium = host
        .session(
            &[chrome_origin.as_str(), "--parent-window=12345"],
            &[
                hello(NativeBrowserTarget::Chrome),
                upload_decision("live-chrome-decide-1", 2_000),
                NativeClientMessage::Event(NativeEventMessage {
                    event_id: "083c80a9-8a5f-43c6-932a-4191b9630584".to_owned(),
                    kind: NativeEventKind::Upload,
                    hostname: "chatgpt.com".to_owned(),
                    transport: "fetch".to_owned(),
                    tool_name: None,
                    server_id: None,
                    secret_rule_ids: vec!["dlp.secret.aws-access-key".to_owned()],
                    file_extensions: vec![".env".to_owned()],
                }),
            ],
        )
        .expect("Chromium session");
    let [
        NativeHostMessage::Hello(chrome_hello),
        NativeHostMessage::Verdict(verdict),
        NativeHostMessage::EventAck(ack),
    ] = chromium.as_slice()
    else {
        panic!("unexpected Chromium replies: {chromium:?}");
    };
    host.assert_hello_is_signed(chrome_hello, true);
    assert_eq!(verdict.request_id, "live-chrome-decide-1");
    assert!(!verdict.rule_id.is_empty(), "{verdict:?}");
    assert!(ack.accepted);
    let attempt_id = ack.attempt_id.clone().expect("the ack names the attempt");

    let manifest_path = "/usr/lib/mozilla/native-messaging-hosts/grdr.browser.json";
    let firefox = host
        .session(
            &[manifest_path, firefox_id.as_str()],
            &[
                hello(NativeBrowserTarget::Firefox),
                upload_decision("live-firefox-decide-1", 2_000),
            ],
        )
        .expect("Firefox session");
    let [
        NativeHostMessage::Hello(firefox_hello),
        NativeHostMessage::Verdict(firefox_verdict),
    ] = firefox.as_slice()
    else {
        panic!("unexpected Firefox replies: {firefox:?}");
    };
    host.assert_hello_is_signed(firefox_hello, true);
    assert_eq!(firefox_verdict.request_id, "live-firefox-decide-1");

    host.stop_daemon();
    let spool = SegmentedSpool::open(
        host.state_dir.join("spool"),
        SpoolPolicy::from_embedded_limits(),
    )
    .expect("open the daemon spool");
    let recorded = spool
        .read_lane_records(SpoolLane::Decision)
        .expect("read the decision lane")
        .into_iter()
        .filter_map(|record| serde_json::from_slice::<ActionAttempt>(&record.payload).ok())
        .find(|attempt| attempt.id == attempt_id)
        .expect("the daemon recorded an attempt for the browser event");
    assert_eq!(recorded.control_point, ControlPoint::Browser);
    assert_eq!(recorded.agent_name, "browser-chrome");
    assert_eq!(recorded.target, "chatgpt.com");
}

#[test]
fn an_extension_outside_the_signed_list_is_refused_before_the_daemon_is_asked() {
    let host = LiveHost::start("dev-live-browser-02", Mode::Watch).expect("start live host");
    for args in [
        &["chrome-extension://zzcdefghijklmnopabcdefghijklmnop/"][..],
        &["/native/grdr.browser.json", "intruder@example.test"][..],
    ] {
        let out = host
            .launch_host(args)
            .stdin(Stdio::null())
            .output()
            .expect("run the host");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{stderr}");
        assert!(stderr.contains(REFUSAL_CODE), "{stderr}");
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn the_hello_follows_the_organisation_rule_that_makes_a_degraded_extension_fail_closed() {
    let (chrome_origin, _) = declared_identities().expect("declared identities");
    let mut digests = Vec::new();
    for (device_id, mode, fail_closed) in [
        ("dev-live-block", Mode::Block, true),
        ("dev-live-ask", Mode::Ask, true),
        ("dev-live-watch", Mode::Watch, false),
    ] {
        let host = LiveHost::start(device_id, mode).expect("start live host");
        let replies = host
            .session(
                &[chrome_origin.as_str()],
                &[hello(NativeBrowserTarget::Chrome)],
            )
            .expect("hello session");
        let [NativeHostMessage::Hello(reply)] = replies.as_slice() else {
            panic!("unexpected replies: {replies:?}");
        };
        host.assert_hello_is_signed(reply, fail_closed);
        digests.push(reply.policy_digest.clone());
    }
    let distinct = digests.iter().collect::<BTreeSet<_>>().len();
    assert_eq!(distinct, digests.len(), "each policy has its own digest");
}
