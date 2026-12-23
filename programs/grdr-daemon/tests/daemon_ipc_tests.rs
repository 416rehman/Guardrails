// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod browser_native;
mod support;

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use grdr_crypto::{SigningKeypair, load_or_create_keypair};
use grdr_ipc_os::LocalEndpointAddress;
use grdr_ipc_os::proto_io::ProtoIpcStream;
use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline, SystemConnector};
use grdr_model::enrolment::{
    CaptureLevel, DeviceAdmission, DeviceLifecycleState, ENROLMENT_RECORD_FILE, LOCAL_ORG_ID,
};
use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, ApprovalState, ControlPoint, Grant, GrantScope,
    InstallProfile, KillSwitchState, LocalApproval, Mode, PolicyPack, PolicyRule, ProvenanceSource,
    RuleMatch, SigningKeypairExt, Verdict, verify_receipt,
};
use grdr_os_clock::{Clock, SystemClock};
use grdr_os_service::pipe_dacl::{
    NamedPipeAccessRight, PipeMandatoryLabel, PipeSecurityProfile, build_named_pipe_dacl,
};
use grdr_store_local::daemon_codecs::{
    decode_history_entries_json, decode_receipt_list_json, encode_grant_json,
};
use grdr_store_local::spool::{SegmentedSpool, SpoolPolicy};
use grdr_store_local::spool_io::SpoolLane;
use grdr_store_local::{LocalStore, PersistedDaemonSnapshot, SNAPSHOT_SCHEMA_VERSION};
use grdr_wire::frame::{IPC_WIRE_VERSION, WireFrame, WirePayload};
use grdr_wire::messages::{
    AnswerApprovalFrame, ApprovalAnswer, ChannelProfileKind, DecideRequestFrame,
    DecideVerdictFrame, EndpointServiceKind, HelloFrame, LocalCommandKind, LocalRequestFrame,
    SetRuleModeFrame, WireActionClass, WireControlPoint, WireVerdict,
};
use grdr_wire::peer_auth::{ClientIdentityPolicy, Evidence, OsPeerClaims, Profile, Refusal, open};
use jiff::Timestamp;
use prost::Message;
use support::{
    open_daemon_sealed_snapshot_store, stage_trusted_test_bin, stage_trusted_test_bin_as,
};

/// One staged engine copy at a time: each copy is a full debug binary, and the test root may be
/// a small per-user runtime directory (`/run/user/<uid>` on Linux).
static STAGED_ENGINE: std::sync::Mutex<()> = std::sync::Mutex::new(());
const SAMPLE_INTEL_PACK_JSON: &str =
    include_str!("../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json");
const DAEMON_LOG_TAIL_LINES: usize = 40;
static SIBLING_BUILDS: OnceLock<SiblingBuildCache> = OnceLock::new();
static HOST_TPM_LOCK: Mutex<()> = Mutex::new(());
const PREBUILT_SIBLINGS: [&str; 4] = ["grdr-engine", "grdr-hook", "grdr-uplink", "grdr-updater"];

#[derive(Debug, Clone, PartialEq, Eq)]
enum SiblingCargoProfile {
    Dev,
    Release,
    Custom(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SiblingBuildPlan {
    exe: PathBuf,
    target_dir: Option<PathBuf>,
    target_triple: Option<String>,
    profile: SiblingCargoProfile,
}

type SiblingBuildCell = Arc<OnceLock<Result<PathBuf, String>>>;

#[derive(Default)]
struct SiblingBuildCache {
    build_lock: Mutex<()>,
    builds: Mutex<BTreeMap<String, SiblingBuildCell>>,
}

impl SiblingBuildCache {
    fn cell(&self, package: &str) -> Result<SiblingBuildCell, String> {
        let mut map = self
            .builds
            .lock()
            .map_err(|_| "sibling build cache mutex poisoned".to_string())?;
        Ok(Arc::clone(
            map.entry(package.to_owned())
                .or_insert_with(|| Arc::new(OnceLock::new())),
        ))
    }

    fn get_or_build(
        &self,
        package: &str,
        build: impl FnOnce() -> Result<PathBuf, String>,
    ) -> Result<PathBuf, String> {
        let cell = self.cell(package)?;
        if let Some(cached) = cell.get() {
            return cached.clone();
        }
        let _lock = self
            .build_lock
            .lock()
            .map_err(|_| "sibling build lock poisoned".to_string())?;
        cell.get_or_init(build).clone()
    }
}

struct UpdaterStateGuard {
    updater_exe: PathBuf,
    updater_state_root: PathBuf,
}

impl UpdaterStateGuard {
    fn new(updater_exe: PathBuf, state_dir: &Path) -> Self {
        Self {
            updater_exe,
            updater_state_root: state_dir.join(grdr_wire::data_dirs::UPDATER_STATE_LEAF),
        }
    }

    fn cleanup(&self) -> Result<i32, Box<dyn Error>> {
        for attempt in 0..20 {
            let output = Command::new(&self.updater_exe)
                .args([
                    "remove-journal-key",
                    "--install-profile",
                    "user",
                    "--state-root",
                ])
                .arg(&self.updater_state_root)
                .env_remove("GRDR_TEST_JOURNAL_KEY_STORE")
                .output()?;
            let code = output.status.code().unwrap_or(-1);
            if output.status.success() || code == 5 {
                return Ok(code);
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            if attempt < 19 && stderr.contains("GRDR-UPDATER-0022") {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            return Err(format!(
                "grdr-updater remove-journal-key failed ({}): {}",
                output.status,
                stderr.trim()
            )
            .into());
        }
        Err("grdr-updater remove-journal-key timed out waiting for state lock".into())
    }
}

impl Drop for UpdaterStateGuard {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

struct ChildGuard(Child);

fn staged_engine_turn() -> std::sync::MutexGuard<'static, ()> {
    STAGED_ENGINE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct TempDirGuard {
    path: PathBuf,
    cleanup: bool,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            cleanup: true,
        }
    }

    fn disarm(mut self) -> PathBuf {
        self.cleanup = false;
        self.path.clone()
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// A test directory and endpoint id unique to one run. Pids are reused quickly on
/// Windows, so a pid-derived directory can inherit an earlier run's files.
/// Removed when the test passes; kept with the daemon logs when it fails.
struct RunRoot {
    path: PathBuf,
    id: u32,
}

impl RunRoot {
    fn create() -> Result<Self, Box<dyn Error>> {
        let mut nonce = [0u8; 4];
        grdr_wire::fill_random_bytes(&mut nonce)?;
        // Above every pid-plus-offset id the other tests in this file use.
        let id = 2_000_000_000u32.saturating_add(u32::from_le_bytes(nonce) >> 3);
        let path = test_root_dir(id);
        if path.exists() {
            return Err(format!("test root {} already exists", path.display()).into());
        }
        grdr_peer_os::fs_open::create_private_dir_all(&path)?;
        Ok(Self { path, id })
    }

    fn endpoints(&self, step: u32) -> (String, String, String) {
        test_endpoints(&self.path, self.id.saturating_add(step))
    }
}

impl Drop for RunRoot {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("kept test root with daemon logs: {}", self.path.display());
        } else {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn signed_org_intel(
    key: &SigningKeypair,
    id: &str,
    version: u64,
    mode: grdr_model::Mode,
    role: grdr_intel::OrgIntelSignerRole,
    pack: &str,
) -> Result<String, Box<dyn Error>> {
    let expires_at = Timestamp::now().checked_add(jiff::SignedDuration::from_secs(3600))?;
    let env = grdr_intel::sign_org_intel_pack(
        key,
        grdr_intel::OrgIntelPackDraft {
            id,
            version,
            expires_at,
            mode,
            signer_role: role,
            pack,
        },
    )?;
    Ok(serde_json::to_string(&env)?)
}

fn craft_signed_org_intel(
    key: &SigningKeypair,
    id: &str,
    version: u64,
    mode: grdr_model::Mode,
    role: grdr_intel::OrgIntelSignerRole,
    pack: &str,
) -> Result<String, Box<dyn Error>> {
    let expires_at = Timestamp::now().checked_add(jiff::SignedDuration::from_secs(3600))?;
    let mut env = grdr_intel::SignedOrgIntelPack {
        kind: grdr_intel::ORG_INTEL_KIND.to_owned(),
        id: id.to_owned(),
        version,
        expires_at,
        mode,
        signer_role: role,
        key_id: key.key_id().to_owned(),
        signature: String::new(),
        pack: pack.to_owned(),
    };
    env.signature = key.sign_bytes(
        grdr_intel::ORG_INTEL_SIGNATURE_DOMAIN,
        &env.signing_payload(),
    );
    Ok(serde_json::to_string(&env)?)
}

fn read_log_tail(path: &std::path::Path) -> String {
    let log = std::fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = log.lines().collect();
    let tail = lines
        .get(lines.len().saturating_sub(DAEMON_LOG_TAIL_LINES)..)
        .unwrap_or_default();
    tail.join("\n")
}

fn query_status_json_and_health(
    local_ep: &str,
    seq: u64,
) -> Result<(serde_json::Value, grdr_wire::messages::DaemonHealthSummary), Box<dyn Error>> {
    query_status_json_and_health_for_daemon(local_ep, seq, None)
}

fn query_status_json_and_health_for_daemon(
    local_ep: &str,
    seq: u64,
    daemon: Option<(&mut Child, Option<&std::path::Path>)>,
) -> Result<(serde_json::Value, grdr_wire::messages::DaemonHealthSummary), Box<dyn Error>> {
    let mut lchan = connect_and_open_for_daemon(
        &endpoint_to_addr(local_ep),
        EndpointServiceKind::Local,
        daemon,
    )?;
    lchan.send_frame(WireFrame::with_payload(
        1,
        seq,
        WirePayload::LocalRequest(LocalRequestFrame {
            request_id: format!("status-{seq}"),
            kind: LocalCommandKind::Status as i32,
            argument: String::new(),
            payload: Vec::new(),
            limit: 0,
        }),
    ))?;
    let Some(WirePayload::LocalResponse(resp)) = lchan.recv_frame()?.payload else {
        return Err("expected LocalResponse for Status".into());
    };
    if !resp.ok {
        return Err(format!("Status failed: {}", resp.message).into());
    }
    let json: serde_json::Value = serde_json::from_slice(&resp.payload)?;
    let health = resp.health.ok_or("Status missing health summary")?;
    Ok((json, health))
}

fn wait_for_engine_alive_for_daemon(
    local_ep: &str,
    daemon: &mut Child,
    stderr_log: &std::path::Path,
) -> Result<(), Box<dyn Error>> {
    let deadline = std::time::Instant::now() + TEST_IPC_DEADLINE;
    let (_, initial_health) =
        query_status_json_and_health_for_daemon(local_ep, 1, Some((daemon, Some(stderr_log))))?;
    if initial_health.engine_alive {
        return Ok(());
    }
    let mut last_status = format!(
        "engine_alive=false degraded_reason={}",
        initial_health.degraded_reason
    );
    while std::time::Instant::now() < deadline {
        if let Ok(Some(exit)) = daemon.try_wait() {
            return Err(format!(
                "daemon exited early ({exit}) while waiting for engine readiness; stderr:\n{}",
                read_log_tail(stderr_log)
            )
            .into());
        }
        match query_status_json_and_health(local_ep, 1) {
            Ok((_, health)) if health.engine_alive => return Ok(()),
            Ok((_, health)) => {
                last_status = format!(
                    "engine_alive=false degraded_reason={}",
                    health.degraded_reason
                );
            }
            Err(err) => {
                last_status = err.to_string();
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!(
        "live grdr-engine did not become ready (last={last_status}); stderr:\n{}",
        read_log_tail(stderr_log)
    )
    .into())
}

fn wait_for_updater_alive_for_daemon(
    local_ep: &str,
    daemon: &mut Child,
    stderr_log: &std::path::Path,
) -> Result<(), Box<dyn Error>> {
    let deadline = std::time::Instant::now() + TEST_IPC_DEADLINE;
    let mut last_status = "updater_alive=false".to_owned();
    while std::time::Instant::now() < deadline {
        if let Ok(Some(exit)) = daemon.try_wait() {
            return Err(format!(
                "daemon exited early ({exit}) while waiting for updater readiness; stderr:\n{}",
                read_log_tail(stderr_log)
            )
            .into());
        }
        match query_status_json_and_health(local_ep, 1) {
            Ok((_, health)) if health.updater_alive => return Ok(()),
            Ok((doc, health)) => {
                let err_code = doc
                    .get("updater_journal_key_error")
                    .and_then(serde_json::Value::as_str);
                if let Some(code) = err_code
                    && matches!(
                        code,
                        "GRDR-UPDATER-0014" | "GRDR-UPDATER-0015" | "GRDR-UPDATER-0016"
                    )
                {
                    return Err(format!(
                        "grdr-updater hit fatal start error {code}; stderr:\n{}",
                        read_log_tail(stderr_log)
                    )
                    .into());
                }
                last_status = format!(
                    "updater_alive=false updater_journal_key_error={err_code:?} degraded_reason={}",
                    health.degraded_reason
                );
            }
            Err(err) => {
                last_status = err.to_string();
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!(
        "live grdr-updater did not become ready (last={last_status}); stderr:\n{}",
        read_log_tail(stderr_log)
    )
    .into())
}

fn start_daemon_and_query_status(
    daemon_exe: &std::path::Path,
    data_dir: &std::path::Path,
    state_dir: &std::path::Path,
    log_path: &std::path::Path,
    (decide_ep, local_ep, ingest_ep): &(String, String, String),
) -> Result<(serde_json::Value, grdr_wire::messages::DaemonHealthSummary), Box<dyn Error>> {
    let mut daemon = ChildGuard(
        Command::new(daemon_exe)
            .args(["--profile", "user", "--data-dir"])
            .arg(data_dir)
            .args(["--state-dir"])
            .arg(state_dir)
            .args(["--decide-endpoint", decide_ep])
            .args(["--local-endpoint", local_ep])
            .args(["--sensor-ingest-endpoint", ingest_ep])
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(log_path)?)
            .spawn()?,
    );
    let status =
        query_status_json_and_health_for_daemon(local_ep, 1, Some((&mut daemon.0, Some(log_path))));
    drop(daemon);
    status.map_err(|err| {
        let tail = read_log_tail(log_path);
        format!("{err}; daemon stderr ({}):\n{tail}", log_path.display()).into()
    })
}

fn assert_missing_seal_recovery(
    status: &serde_json::Value,
    health: &grdr_wire::messages::DaemonHealthSummary,
) {
    assert_eq!(
        status.get("lifecycle").and_then(serde_json::Value::as_str),
        Some("safe_recovery")
    );
    assert_eq!(
        status
            .get("recovery_snapshot_code")
            .and_then(serde_json::Value::as_str),
        Some("GRDR-LSTORE-0018")
    );
    assert!(health.degraded_reason.contains("GRDR-LSTORE-0018"));
    assert_planted_trust(status, false);
}

/// Checks whether the grant, pack, device id and kill switch planted in the e2e snapshot are live.
fn assert_planted_trust(status: &serde_json::Value, loaded: bool) {
    let field = |name: &str| status.get(name).cloned().unwrap_or_default();
    let (packs, grants, kill_state) = if loaded {
        (2, 1, "killed")
    } else {
        (0, 0, "inactive")
    };
    assert_eq!(field("packs_count").as_u64(), Some(packs), "{status:?}");
    assert_eq!(field("grants_count").as_u64(), Some(grants), "{status:?}");
    assert_eq!(
        field("kill_switch")
            .get("state")
            .and_then(serde_json::Value::as_str),
        Some(kill_state),
        "{status:?}"
    );
    assert_eq!(
        field("device_id").as_str() == Some(E2E_PLANTED_DEVICE_ID),
        loaded,
        "{status:?}"
    );
}

const E2E_PLANTED_DEVICE_ID: &str = "dev-e2e-sealed";

#[test]
fn daemon_self_test_non_destructive_and_cross_crate_dacl_contract() {
    let res = run_daemon_self_test_and_dacl_checks();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn daemon_serves_peer_authenticated_decide_local_grants_killswitch_and_audit() {
    let res = run_live_daemon_ipc_e2e();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn pending_approval_is_removed_after_a_live_deny() {
    let result = run_live_approval_deny();
    assert!(result.is_ok(), "{result:?}");
}

fn run_live_approval_deny() -> Result<(), Box<dyn Error>> {
    let pid = std::process::id().saturating_add(557_000);
    let root = test_root_dir(pid);
    let _ = std::fs::remove_dir_all(&root);
    let _root_guard = TempDirGuard::new(root.clone());
    let data_dir = root.join("data");
    let state_dir = root.join("state");
    let target = "/work/approval-review.txt";
    let store = open_daemon_sealed_snapshot_store(&data_dir)?;
    store.save_snapshot(&PersistedDaemonSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        device_id: "test-device-approval".into(),
        hostname: "local-workstation".into(),
        packs: vec![PolicyPack {
            id: "local.approvals".into(),
            name: "File review".into(),
            description: String::new(),
            version: "1".into(),
            channel: "local".into(),
            rules: vec![PolicyRule {
                id: "local.review-on-read".into(),
                title: "Review this file".into(),
                description: String::new(),
                mode: Mode::Ask,
                min_grade: ApprovalGrade::G0,
                enabled: true,
                locked: false,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::FileRead],
                    target_prefixes: vec![target.into()],
                    target_contains: vec![],
                    agents: vec![],
                },
                hits: 0,
                would_ask_hits: 0,
                would_block_hits: 0,
                reason_template: "Read needs approval".into(),
                cedar: None,
            }],
            declared_reads: Default::default(),
            key_id: None,
            signature: None,
        }],
        grants: vec![],
        approvals: vec![],
        approval_streaks: Default::default(),
        revoked_grant_ids: vec![],
        trusted_keys: vec![],
        operator_pins: vec![],
        kill_switch: KillSwitchState::Inactive,
        attempts: vec![],
        receipts: vec![],
        pending_attempts: vec![],
        pending_receipts: vec![],
        session_owners: Vec::new(),
        receipt_owners: Vec::new(),
        last_checkin_server_s: None,
        last_state_reset_id: None,
        org_intel_packs: Vec::new(),
        org_intel_watermarks: Default::default(),
    })?;
    let (decide_ep, local_ep, ingest_ep) = test_endpoints(&root, pid);
    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let stderr_log = root.join("daemon-approval.stderr");
    let mut daemon = ChildGuard(
        Command::new(&daemon_exe)
            .args(["--profile", "user", "--data-dir"])
            .arg(&data_dir)
            .arg("--state-dir")
            .arg(&state_dir)
            .args([
                "--decide-endpoint",
                &decide_ep,
                "--local-endpoint",
                &local_ep,
            ])
            .args(["--sensor-ingest-endpoint", &ingest_ep])
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&stderr_log)?))
            .spawn()?,
    );
    let local_addr = endpoint_to_addr(&local_ep);
    let mut local_status = connect_and_open_for_daemon(
        &local_addr,
        EndpointServiceKind::Local,
        Some((&mut daemon.0, Some(&stderr_log))),
    )?;
    let can_answer = daemon_reports_privileged_caller(&mut local_status, 1)?;
    drop(local_status);
    let mut decide = connect_and_open(&endpoint_to_addr(&decide_ep), EndpointServiceKind::Decide)?;
    decide.send_frame(WireFrame::with_payload(
        1,
        1,
        WirePayload::DecideRequest(DecideRequestFrame {
            request_id: "read-for-approval".into(),
            session_id: "approval-session".into(),
            agent: "test-agent".into(),
            target: target.into(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::FileRead as i32,
            ..DecideRequestFrame::default()
        }),
    ))?;
    if !matches!(
        decide.recv_frame()?.payload,
        Some(WirePayload::DecideAck(_))
    ) {
        return Err("expected DecideAck".into());
    }
    let Some(WirePayload::DecideVerdict(verdict)) = decide.recv_frame()?.payload else {
        return Err("expected DecideVerdict".into());
    };
    let Some(id) = verdict.approval_request_id else {
        return Err("missing approval reference from StepUp".into());
    };
    if !matches!(WireVerdict::try_from(verdict.verdict), Ok(WireVerdict::Ask))
        || verdict.required_grade.as_deref() != Some("G0")
        || !verdict
            .retry_token
            .as_deref()
            .is_some_and(grdr_wire::approval_frames::is_retry_token)
        || verdict.binding_code.as_ref().map(String::len) != Some(6)
    {
        return Err("StepUp reply did not carry complete approval metadata".into());
    }
    decide.send_frame(WireFrame::with_payload(
        1,
        0,
        WirePayload::LocalRequest(LocalRequestFrame {
            kind: LocalCommandKind::AnswerApproval as i32,
            payload: AnswerApprovalFrame::request_payload(id.clone(), ApprovalAnswer::Deny),
            ..LocalRequestFrame::default()
        }),
    ))?;
    if !matches!(
        decide.recv_frame()?.payload,
        Some(WirePayload::Error(error)) if error.code == "GRDR-DAEM-0004"
    ) {
        return Err("the Decide channel must reject approval commands".into());
    }
    drop(decide);
    if !can_answer {
        note_unprivileged_test_caller("live approval queue mutation and CLI");
        drop(daemon);
        std::fs::remove_dir_all(root)?;
        return Ok(());
    }
    let local = |kind, payload| -> Result<_, Box<dyn Error>> {
        let mut channel = connect_and_open(&local_addr, EndpointServiceKind::Local)?;
        channel.send_frame(WireFrame::with_payload(
            1,
            1,
            WirePayload::LocalRequest(LocalRequestFrame {
                kind: kind as i32,
                payload,
                ..LocalRequestFrame::default()
            }),
        ))?;
        match channel.recv_frame()?.payload {
            Some(WirePayload::LocalResponse(response)) if response.ok => Ok(response.payload),
            response => Err(format!("local approval command failed: {response:?}").into()),
        }
    };
    let waiting = || -> Result<Vec<LocalApproval>, Box<dyn Error>> {
        let data = local(LocalCommandKind::ListApprovals, vec![])?;
        if let Some(grdr) = daemon_exe
            .parent()
            .map(|bin| bin.join(format!("grdr{}", std::env::consts::EXE_SUFFIX)))
            .filter(|bin| bin.is_file())
        {
            let output = Command::new(grdr)
                .args(["approvals", "list", "--json"])
                .env("GRDR_LOCAL_ENDPOINT", &local_ep)
                .env("GRDR_TEST_CALLER", "person")
                .output()?;
            let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)?;
            let expected: serde_json::Value = serde_json::from_slice(&data)?;
            if !output.status.success()
                || envelope.get("type").and_then(serde_json::Value::as_str)
                    != Some("approvals.list")
                || envelope.get("data") != Some(&expected)
            {
                return Err(format!("CLI list differs from daemon queue: {envelope}").into());
            }
        }
        Ok(serde_json::from_slice(&data)?)
    };
    let before = waiting()?;
    if before.len() != 1 || before.first().is_none_or(|entry| entry.request.id != id) {
        return Err("waiting list must contain the daemon's StepUp request".into());
    }
    let answer = AnswerApprovalFrame::request_payload(id, ApprovalAnswer::Deny);
    let denied: LocalApproval =
        serde_json::from_slice(&local(LocalCommandKind::AnswerApproval, answer)?)?;
    if !matches!(denied.request.state, ApprovalState::Denied { .. }) || !waiting()?.is_empty() {
        return Err("denial did not clear the waiting list".into());
    }
    drop(daemon);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn engine_asks_for_a_relative_read_by_its_resolved_path() {
    let _turn = staged_engine_turn();
    let pid = std::process::id().saturating_add(563_000);
    let root = test_root_dir(pid);
    let _ = std::fs::remove_dir_all(&root);
    let _root_guard = TempDirGuard::new(root.clone());
    let result = run_relative_read_checks(&root, pid);
    assert!(result.is_ok(), "{result:?}");
}

/// The daemon resolves `../vault/release-notes.txt` against the caller's directory before the
/// engine sees it, so the engine's `/srv/vault/` rule asks. Approving needs a user-presence proof;
/// `approvals::tests::an_approved_relative_read_matches_its_resolved_retry` covers the retry.
fn run_relative_read_checks(root: &std::path::Path, pid: u32) -> Result<(), Box<dyn Error>> {
    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let engine_exe = built_sibling_exe("grdr-engine")?;
    let bin_dir = staged_bin_dir(pid);
    let _ = std::fs::remove_dir_all(&bin_dir);
    let _bin_guard = TempDirGuard::new(bin_dir.clone());
    let data_dir = root.join("data");
    let state_dir = root.join("state");
    let staged_engine = stage_trusted_test_bin(&bin_dir, &engine_exe)?;
    let pack_key = SigningKeypair::generate()?;
    let mut pack = PolicyPack {
        id: "local.vault".into(),
        name: "Vault review".into(),
        description: String::new(),
        version: "1".into(),
        channel: "local".into(),
        rules: vec![PolicyRule {
            id: "local.vault-read".into(),
            title: "Review vault reads".into(),
            description: String::new(),
            mode: Mode::Ask,
            min_grade: ApprovalGrade::G0,
            enabled: true,
            locked: false,
            matcher: RuleMatch {
                action_classes: vec![ActionClass::FileRead],
                target_prefixes: vec!["/srv/vault/".into()],
                target_contains: vec![],
                agents: vec![],
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "Vault reads need approval".into(),
            cedar: None,
        }],
        declared_reads: Default::default(),
        key_id: None,
        signature: None,
    };
    pack_key.sign_pack(&mut pack)?;
    let store = open_daemon_sealed_snapshot_store(&data_dir)?;
    store.save_snapshot(&PersistedDaemonSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        device_id: "test-device-relative".into(),
        hostname: "local-workstation".into(),
        packs: vec![pack],
        grants: vec![],
        approvals: vec![],
        approval_streaks: Default::default(),
        revoked_grant_ids: vec![],
        trusted_keys: vec![grdr_model::TrustedKeyInfo::new(
            pack_key.key_id(),
            pack_key.public_key_b64(),
            &[grdr_model::KeyPurpose::PolicyBundle],
        )],
        operator_pins: vec![],
        kill_switch: KillSwitchState::Inactive,
        attempts: vec![],
        receipts: vec![],
        pending_attempts: vec![],
        pending_receipts: vec![],
        session_owners: Vec::new(),
        receipt_owners: Vec::new(),
        last_checkin_server_s: None,
        last_state_reset_id: None,
        org_intel_packs: Vec::new(),
        org_intel_watermarks: Default::default(),
    })?;
    let (decide_ep, local_ep, ingest_ep) = test_endpoints(root, pid);
    let stderr_log = root.join("daemon.stderr");
    let mut daemon = ChildGuard(
        Command::new(&daemon_exe)
            .args(["--profile", "user", "--data-dir"])
            .arg(&data_dir)
            .arg("--state-dir")
            .arg(&state_dir)
            .args(["--decide-endpoint", &decide_ep])
            .args(["--local-endpoint", &local_ep])
            .args(["--sensor-ingest-endpoint", &ingest_ep])
            .arg("--engine-bin")
            .arg(&staged_engine)
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&stderr_log)?))
            .spawn()?,
    );
    wait_for_engine_alive_for_daemon(&local_ep, &mut daemon.0, &stderr_log).map_err(|err| {
        let daemon_stderr = read_log_tail(&stderr_log);
        format!("wait engine local: {err}; daemon stderr: {daemon_stderr}")
    })?;
    let read = |id: &str| -> Result<DecideVerdictFrame, Box<dyn Error>> {
        let mut decide =
            connect_and_open(&endpoint_to_addr(&decide_ep), EndpointServiceKind::Decide)?;
        decide.send_frame(WireFrame::with_payload(
            1,
            1,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: id.into(),
                session_id: "relative-session".into(),
                agent: "test-agent".into(),
                target: "../vault/release-notes.txt".into(),
                cwd: "/srv/app".into(),
                tool_name: "Read".into(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::FileRead as i32,
                ..DecideRequestFrame::default()
            }),
        ))?;
        if !matches!(
            decide.recv_frame()?.payload,
            Some(WirePayload::DecideAck(_))
        ) {
            return Err("expected DecideAck".into());
        }
        match decide.recv_frame()?.payload {
            Some(WirePayload::DecideVerdict(verdict)) => Ok(verdict),
            other => Err(format!("expected DecideVerdict, got {other:?}").into()),
        }
    };
    let first = read("relative-read-1")?;
    if first.verdict != WireVerdict::Ask as i32
        || first.floor_fallback
        || first.rule_id != "local.vault-read"
    {
        return Err(format!("the engine must ask for the resolved vault path: {first:?}").into());
    }
    if first.approval_request_id.is_none() {
        return Err("the Ask carried no approval reference".into());
    }
    drop(daemon);
    Ok(())
}

#[test]
fn sensor_ingest_checks_lineage_and_returns_a_signed_receipt() {
    let res = run_sensor_ingest_checks();
    assert!(res.is_ok(), "{res:?}");
}

fn run_sensor_ingest_checks() -> Result<(), Box<dyn Error>> {
    let _turn = staged_engine_turn();
    let id = std::process::id().saturating_add(700_000);
    let root = test_root_dir(id);
    let _ = std::fs::remove_dir_all(&root);
    let _root_guard = TempDirGuard::new(root.clone());
    let bin_dir = staged_bin_dir(id);
    let _ = std::fs::remove_dir_all(&bin_dir);
    let _bin_guard = TempDirGuard::new(bin_dir.clone());
    let data_dir = root.join("data");
    let state_dir = root.join("state");
    let (decide, local, ingest) = test_endpoints(&root, id);
    std::fs::create_dir_all(&root)?;
    let stderr_log = root.join("daemon-lineage.stderr");
    let mut daemon = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_grdr-daemon"))
            .args(["--profile", "user", "--data-dir"])
            .arg(&data_dir)
            .arg("--state-dir")
            .arg(&state_dir)
            .args(["--decide-endpoint", &decide, "--local-endpoint", &local])
            .args(["--sensor-ingest-endpoint", &ingest])
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&stderr_log)?))
            .spawn()?,
    );

    let mut local_chan = connect_and_open_for_daemon(
        &endpoint_to_addr(&local),
        EndpointServiceKind::Local,
        Some((&mut daemon.0, Some(&stderr_log))),
    )?;
    let privileged = daemon_reports_privileged_caller(&mut local_chan, 1)?;
    drop(local_chan);

    let addr = endpoint_to_addr(&ingest);
    let mismatch = open_service_channel(&addr, EndpointServiceKind::Decide)?;
    if !matches!(
        mismatch,
        Err(Refusal::ProtocolRejected(Evidence::ChannelMismatch { .. }))
    ) {
        return Err(format!("expected ChannelMismatch on Decide hello, got {mismatch:?}").into());
    }

    let agent_name = if cfg!(windows) {
        "claude.exe"
    } else {
        "claude"
    };
    let test_exe = std::env::current_exe()?;
    let agent = stage_trusted_test_bin_as(&bin_dir, &test_exe, agent_name)?;
    let refused = Command::new(&agent)
        .args(["--ignored", "--exact", "sensor_ingest_agent_parent"])
        .env("TEST_SENSOR_INGEST_ENDPOINT", &ingest)
        .env("TEST_SENSOR_INGEST_CLIENT", &test_exe)
        .output()?;
    if !refused.status.success() {
        return Err(format!(
            "agent lineage refusal subtest failed: {}{}",
            String::from_utf8_lossy(&refused.stdout),
            String::from_utf8_lossy(&refused.stderr)
        )
        .into());
    }

    if privileged {
        let mut client = connect_and_open(&addr, EndpointServiceKind::SensorIngest)?;
        client.send_frame(WireFrame::with_payload(
            1,
            1,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "sensor-observation-1".into(),
                session_id: "sensor-session-1".into(),
                action_class: WireActionClass::FileRead as i32,
                control_point: WireControlPoint::Hook as i32,
                target: "/home/user/.ssh/id_rsa".into(),
                ..Default::default()
            }),
        ))?;
        let ack_payload = client.recv_frame()?.payload;
        if !matches!(
            ack_payload,
            Some(WirePayload::DecideAck(ref ack)) if ack.request_id == "sensor-observation-1"
        ) {
            return Err(format!("expected matching DecideAck, got {ack_payload:?}").into());
        }
        let Some(WirePayload::DecideVerdict(verdict)) = client.recv_frame()?.payload else {
            return Err("expected sensor observation verdict".into());
        };
        if verdict.request_id != "sensor-observation-1" {
            return Err(format!("unexpected verdict request_id: {}", verdict.request_id).into());
        }
        let wire_verdict = WireVerdict::try_from(verdict.verdict)?;
        if !matches!(wire_verdict, WireVerdict::Block | WireVerdict::Ask) {
            return Err(format!(
                "expected restrictive verdict (Block/Ask) for sensitive file read, got {wire_verdict:?}"
            )
            .into());
        }
        let receipts = LocalStore::open(data_dir.join("snapshot-store"))?.read_receipt_wal()?;
        let receipt = receipts
            .iter()
            .find(|receipt| receipt.receipt_id == verdict.receipt_id)
            .ok_or("observation did not produce a stored receipt")?;
        if !receipt.session_id.starts_with("sensor:")
            || !receipt.session_id.ends_with(":sensor-session-1")
        {
            return Err(format!("unexpected scoped session_id: {}", receipt.session_id).into());
        }
        if receipt.agent_name != "os-sensor" {
            return Err(format!(
                "expected default os-sensor agent, got {}",
                receipt.agent_name
            )
            .into());
        }
        if receipt.control_point != grdr_model::ControlPoint::Sensor {
            return Err(format!(
                "expected ControlPoint::Sensor, got {:?}",
                receipt.control_point
            )
            .into());
        }
        let public_key = std::fs::read_to_string(state_dir.join("floor.pub"))?;
        let (key_id, key) = public_key
            .trim()
            .split_once(':')
            .ok_or("missing floor key")?;
        let sig_status = verify_receipt(
            receipt,
            &[grdr_model::TrustedKeyInfo::new(
                key_id,
                key,
                &[grdr_model::KeyPurpose::Receipt],
            )],
        );
        if sig_status != grdr_model::SignatureStatus::Verified {
            return Err(format!("receipt signature verification failed: {sig_status:?}").into());
        }

        client.send_frame(WireFrame::with_payload(
            2,
            2,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "sensor-bad-class".into(),
                action_class: WireActionClass::Unspecified as i32,
                target: "/tmp/x".into(),
                ..Default::default()
            }),
        ))?;
        let bad_class_reply = client.recv_frame()?.payload;
        if !matches!(
            bad_class_reply,
            Some(WirePayload::Error(ref err)) if err.code == "GRDR-DAEM-0004" && !err.retryable
        ) {
            return Err(format!(
                "expected GRDR-DAEM-0004 for unspecified action_class, got {bad_class_reply:?}"
            )
            .into());
        }

        client.send_frame(WireFrame::with_payload(
            3,
            3,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "sensor-raw-payload".into(),
                action_class: WireActionClass::FileRead as i32,
                target: "/tmp/x".into(),
                raw_payload: vec![1, 2, 3],
                ..Default::default()
            }),
        ))?;
        let raw_payload_reply = client.recv_frame()?.payload;
        if !matches!(
            raw_payload_reply,
            Some(WirePayload::Error(ref err)) if err.code == "GRDR-DAEM-0004" && !err.retryable
        ) {
            return Err(format!(
                "expected GRDR-DAEM-0004 for raw_payload, got {raw_payload_reply:?}"
            )
            .into());
        }

        client.send_frame(WireFrame::with_payload(
            4,
            4,
            WirePayload::LocalRequest(LocalRequestFrame {
                kind: LocalCommandKind::Status as i32,
                ..Default::default()
            }),
        ))?;
        let local_reply = client.recv_frame()?.payload;
        if !matches!(
            local_reply,
            Some(WirePayload::Error(ref err)) if err.code == "GRDR-DAEM-0004"
        ) {
            return Err(format!(
                "expected GRDR-DAEM-0004 for LocalRequest on SensorIngest, got {local_reply:?}"
            )
            .into());
        }
        drop(client);
    } else {
        let refused_open = open_service_channel(&addr, EndpointServiceKind::SensorIngest)?;
        if !matches!(
            refused_open,
            Err(Refusal::PrivilegeTooLow(Evidence::AgentLineageDisallowed))
        ) {
            return Err(format!(
                "expected pre-Ready AgentLineageDisallowed under unprivileged caller, got {refused_open:?}"
            )
            .into());
        }
        note_unprivileged_test_caller("sensor ingest verdict and signed receipt");
    }
    drop(daemon);
    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}

#[test]
#[ignore = "spawned by the sensor ingest integration test"]
fn sensor_ingest_agent_parent() {
    let res = run_sensor_ingest_agent_parent();
    assert!(res.is_ok(), "{res:?}");
}

fn run_sensor_ingest_agent_parent() -> Result<(), Box<dyn Error>> {
    let result = Command::new(std::env::var_os("TEST_SENSOR_INGEST_CLIENT").ok_or("client path")?)
        .args(["--ignored", "--exact", "sensor_ingest_agent_client"])
        .status()?;
    if !result.success() {
        return Err(format!("agent child client failed with status {result}").into());
    }
    Ok(())
}

#[test]
#[ignore = "spawned under an agent executable by the sensor ingest integration test"]
fn sensor_ingest_agent_client() {
    let res = run_sensor_ingest_agent_client();
    assert!(res.is_ok(), "{res:?}");
}

fn run_sensor_ingest_agent_client() -> Result<(), Box<dyn Error>> {
    let addr = endpoint_to_addr(&std::env::var("TEST_SENSOR_INGEST_ENDPOINT")?);
    let res = open_service_channel(&addr, EndpointServiceKind::SensorIngest)?;
    if !matches!(
        res,
        Err(Refusal::PrivilegeTooLow(Evidence::AgentLineageDisallowed))
    ) {
        return Err(format!("expected pre-Ready AgentLineageDisallowed, got {res:?}").into());
    }
    Ok(())
}

#[test]
fn daemon_rejects_corrupt_snapshot_fail_closed() {
    let pid = std::process::id().saturating_add(300_000);
    let root = test_root_dir(pid);
    let _ = std::fs::remove_dir_all(&root);
    let _root_guard = TempDirGuard::new(root.clone());
    let data_dir = root.join("data");
    let state_dir = root.join("state");
    let snap_dir = data_dir.join("snapshot-store");
    let create_res = grdr_peer_os::fs_open::create_private_dir_all(&snap_dir);
    assert!(create_res.is_ok(), "{create_res:?}");
    let write_res = std::fs::write(snap_dir.join("state.json"), b"{corrupt-json");
    assert!(write_res.is_ok(), "{write_res:?}");

    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let (decide_ep, local_ep, ingest_ep) = test_endpoints(&root, pid);
    {
        let stderr_log = root.join("daemon-corrupt.stderr");
        let mut _daemon = ChildGuard(
            Command::new(&daemon_exe)
                .args(["--profile", "user", "--data-dir"])
                .arg(&data_dir)
                .args(["--state-dir"])
                .arg(&state_dir)
                .args(["--decide-endpoint", &decide_ep])
                .args(["--local-endpoint", &local_ep])
                .args(["--sensor-ingest-endpoint", &ingest_ep])
                .stdout(Stdio::null())
                .stderr(Stdio::from(
                    std::fs::File::create(&stderr_log).expect("create daemon stderr log"),
                ))
                .spawn()
                .expect("spawn daemon in safe recovery"),
        );

        let (status, health) = query_status_json_and_health_for_daemon(
            &local_ep,
            1,
            Some((&mut _daemon.0, Some(&stderr_log))),
        )
        .expect("query status");
        assert_eq!(
            status.get("lifecycle").and_then(serde_json::Value::as_str),
            Some("safe_recovery")
        );
        assert_eq!(
            status
                .get("recovery_code")
                .and_then(serde_json::Value::as_str),
            Some("GRDR-DAEM-0012")
        );
        // The planted file reads as sealed state, but this device never made a sealing key.
        assert!(
            health.degraded_reason.contains("GRDR-DAEM-0012")
                && health.degraded_reason.contains("GRDR-LSTORE-0003"),
            "unexpected recovery reason: {}",
            health.degraded_reason
        );
        assert_eq!(
            status
                .get("packs_count")
                .and_then(serde_json::Value::as_u64),
            Some(0)
        );
        assert_eq!(
            status
                .get("grants_count")
                .and_then(serde_json::Value::as_u64),
            Some(0)
        );

        let mut lchan =
            connect_and_open(&endpoint_to_addr(&local_ep), EndpointServiceKind::Local).unwrap();
        lchan
            .send_frame(WireFrame::with_payload(
                1,
                2,
                WirePayload::LocalRequest(LocalRequestFrame {
                    request_id: "mut-in-recovery".into(),
                    kind: LocalCommandKind::SetKillSwitch as i32,
                    argument: "clear".into(),
                    payload: Vec::new(),
                    limit: 0,
                }),
            ))
            .unwrap();
        let WirePayload::LocalResponse(mut_resp) = lchan.recv_frame().unwrap().payload.unwrap()
        else {
            panic!("expected LocalResponse");
        };
        assert!(!mut_resp.ok);
        assert!(
            matches!(
                mut_resp.error_code.as_str(),
                "GRDR-DAEM-0012" | "GRDR-DAEM-0004"
            ),
            "unexpected mutation error in safe recovery: {mut_resp:?}"
        );

        let mut dchan =
            connect_and_open(&endpoint_to_addr(&decide_ep), EndpointServiceKind::Decide).unwrap();
        dchan
            .send_frame(WireFrame::with_payload(
                1,
                1,
                WirePayload::DecideRequest(DecideRequestFrame {
                    request_id: "recovery-floor-check".into(),
                    hook_seq: 1,
                    agent: "claude-code".into(),
                    control_point: WireControlPoint::Hook as i32,
                    action_class: WireActionClass::FileWrite as i32,
                    session_id: "sess-recovery".into(),
                    target: ".claude/settings.json".into(),
                    summary: "write settings".into(),
                    command_line: String::new(),
                    cwd: "/".into(),
                    sha256: String::new(),
                    emitted_mono_ms: 10,
                    tool_name: "Edit".into(),
                    raw_payload: Vec::new(),
                    ..Default::default()
                }),
            ))
            .unwrap();
        let _ack = dchan.recv_frame().unwrap();
        let vframe = dchan.recv_frame().unwrap();
        let WirePayload::DecideVerdict(verdict) = vframe.payload.unwrap() else {
            panic!("expected DecideVerdict");
        };
        assert_eq!(verdict.verdict, WireVerdict::Block as i32, "{verdict:?}");
    }

    let self_test_out = Command::new(&daemon_exe)
        .args(["--self-test", "--profile", "user", "--data-dir"])
        .arg(&data_dir)
        .args(["--state-dir"])
        .arg(&state_dir)
        .output()
        .expect("run self-test on corrupt snapshot");
    assert!(
        !self_test_out.status.success(),
        "read-only self-test must exit non-zero on corrupt snapshot"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn daemon_sealing_hwm_rollback_and_missing_seal_e2e() {
    let run = RunRoot::create().expect("create a fresh test root");
    let data_dir = run.path.join("data");
    let state_dir = run.path.join("state");
    let snap_dir = data_dir.join("snapshot-store");
    let snap_path = snap_dir.join("state.json");
    let hwm_path = data_dir.join("daemon-snapshot-hwm.sig");
    grdr_peer_os::fs_open::create_private_dir_all(&snap_dir).unwrap();
    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let start = |step: u32| {
        start_daemon_and_query_status(
            &daemon_exe,
            &data_dir,
            &state_dir,
            &run.path.join(format!("daemon-step-{step}.log")),
            &run.endpoints(step),
        )
        .unwrap_or_else(|err| panic!("step {step}: {err}"))
    };

    let grant_key = SigningKeypair::generate().unwrap();
    let now = Timestamp::now();
    let mut planted_grant = Grant {
        grant_id: "gr-e2e-planted".into(),
        rule_id: "essentials.credential-read".into(),
        session_id: "sess-e2e-planted".into(),
        device_id: E2E_PLANTED_DEVICE_ID.into(),
        action_class: ActionClass::FileRead,
        target_pattern: "/home/user/.ssh/id_rsa".into(),
        scope: GrantScope::Session,
        grade: ApprovalGrade::G0,
        granted_at: now,
        expires_at: now.checked_add(jiff::SignedDuration::from_secs(3_600)).ok(),
        remaining_uses: None,
        note: String::new(),
        key_id: None,
        signature: None,
    };
    grant_key.sign_grant(&mut planted_grant).unwrap();
    let unsealed_v2 = PersistedDaemonSnapshot {
        schema_version: 2,
        device_id: E2E_PLANTED_DEVICE_ID.into(),
        hostname: "local-workstation".into(),
        packs: vec![
            grdr_model::eval::essentials_pack(),
            PolicyPack {
                id: "pack-e2e".into(),
                name: "E2E Pack".into(),
                description: String::new(),
                version: "1".into(),
                channel: "local".into(),
                rules: Vec::new(),
                declared_reads: Default::default(),
                key_id: None,
                signature: None,
            },
        ],
        grants: vec![planted_grant],
        approvals: Vec::new(),
        approval_streaks: Default::default(),
        revoked_grant_ids: vec!["gr-e2e-revoked".into()],
        trusted_keys: vec![grant_key.public_info_for(&[grdr_model::KeyPurpose::Grant])],
        operator_pins: vec![grdr_store_local::OperatorPin {
            key_id: grant_key.key_id().to_owned(),
        }],
        kill_switch: KillSwitchState::Killed {
            scope: grdr_model::KillScope::Device,
            target_id: E2E_PLANTED_DEVICE_ID.into(),
            reason: "planted".into(),
            issued_at: now,
        },
        attempts: Vec::new(),
        receipts: Vec::new(),
        pending_attempts: Vec::new(),
        pending_receipts: Vec::new(),
        session_owners: Vec::new(),
        receipt_owners: Vec::new(),
        last_checkin_server_s: None,
        last_state_reset_id: None,
        org_intel_packs: Vec::new(),
        org_intel_watermarks: Default::default(),
    };
    let sealed_v3 = PersistedDaemonSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        ..unsealed_v2.clone()
    };
    open_daemon_sealed_snapshot_store(&data_dir)
        .unwrap()
        .save_snapshot(&sealed_v3)
        .unwrap();

    // 1. Starting over a sealed v3 snapshot and its separate HWM restores its packs.
    let (status, health) = start(1);
    assert!(
        matches!(
            status.get("lifecycle").and_then(serde_json::Value::as_str),
            Some("healthy" | "degraded")
        ),
        "sealed snapshot must not enter safe recovery: {status:?} {health:?}"
    );
    assert_eq!(
        status
            .get("recovery_code")
            .and_then(serde_json::Value::as_str),
        None,
        "{status:?}"
    );
    assert_eq!(
        status
            .get("recovery_snapshot_code")
            .and_then(serde_json::Value::as_str),
        None,
        "{status:?}"
    );
    assert_planted_trust(&status, true);
    assert!(
        !health.degraded_reason.contains("GRDR-DAEM-0012"),
        "{health:?}"
    );
    assert!(
        hwm_path.is_file(),
        "HWM must be stored apart from snapshot-store"
    );
    let sealed_gen1 = std::fs::read(&snap_path).unwrap();
    let sealed_doc: serde_json::Value = serde_json::from_slice(&sealed_gen1).unwrap();
    assert_eq!(
        sealed_doc.get("format").and_then(serde_json::Value::as_str),
        Some("grdr-sealed-snapshot-v1")
    );
    assert_eq!(
        sealed_doc
            .get("schema_version")
            .and_then(serde_json::Value::as_u64),
        Some(u64::from(SNAPSHOT_SCHEMA_VERSION))
    );

    let ro_ok = Command::new(&daemon_exe)
        .args(["--self-test", "--profile", "user", "--data-dir"])
        .arg(&data_dir)
        .args(["--state-dir"])
        .arg(&state_dir)
        .output()
        .unwrap();
    assert!(
        ro_ok.status.success(),
        "self-test must pass on sealed v3 snapshot: {}",
        String::from_utf8_lossy(&ro_ok.stderr)
    );

    // Save generation 2 sealed snapshot via the shared custody helper.
    {
        let store = open_daemon_sealed_snapshot_store(&data_dir).unwrap();
        let gen2 = PersistedDaemonSnapshot {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            revoked_grant_ids: vec!["revoked-in-gen2".into()],
            ..sealed_v3.clone()
        };
        store.save_snapshot(&gen2).unwrap();
    }
    let sealed_gen2 = std::fs::read(&snap_path).unwrap();
    let hwm_gen2 = std::fs::read(&hwm_path).unwrap();

    // 2. Rolling back to generation 1 enters SafeRecovery with GRDR-LSTORE-0019 without stale trust.
    std::fs::write(&snap_path, &sealed_gen1).unwrap();
    let (status, health) = start(2);
    assert_eq!(
        status.get("lifecycle").and_then(serde_json::Value::as_str),
        Some("safe_recovery")
    );
    assert_eq!(
        status
            .get("recovery_snapshot_code")
            .and_then(serde_json::Value::as_str),
        Some("GRDR-LSTORE-0019")
    );
    assert!(health.degraded_reason.contains("GRDR-LSTORE-0019"));
    assert_eq!(
        status
            .get("packs_count")
            .and_then(serde_json::Value::as_u64),
        Some(0),
        "safe recovery must not load packs from rolled-back snapshot"
    );
    assert_eq!(std::fs::read(&hwm_path).unwrap(), hwm_gen2);

    // 3. Replacing state.json with unsealed v2 after sealing exists is refused with GRDR-LSTORE-0018.
    std::fs::write(&snap_path, serde_json::to_vec(&unsealed_v2).unwrap()).unwrap();
    let (status, health) = start(3);
    assert_missing_seal_recovery(&status, &health);

    // 4. Without an HWM, an unsealed v2 snapshot is still refused with GRDR-LSTORE-0018.
    let unsealed_bytes = std::fs::read(&snap_path).unwrap();
    std::fs::remove_file(&hwm_path).unwrap();
    let (status, health) = start(4);
    assert_missing_seal_recovery(&status, &health);
    assert!(
        !hwm_path.exists(),
        "refused plaintext must not create an HWM"
    );
    assert_eq!(std::fs::read(&snap_path).unwrap(), unsealed_bytes);
    std::fs::write(&hwm_path, &hwm_gen2).unwrap();

    // 5. Tampering sealed gen 2 ciphertext is refused with GRDR-LSTORE-0017.
    let mut tampered_env: serde_json::Value = serde_json::from_slice(&sealed_gen2).unwrap();
    tampered_env["sealed_payload"] = serde_json::Value::String("tampered".into());
    std::fs::write(&snap_path, serde_json::to_vec(&tampered_env).unwrap()).unwrap();
    let (status, health) = start(5);
    assert_eq!(
        status
            .get("recovery_snapshot_code")
            .and_then(serde_json::Value::as_str),
        Some("GRDR-LSTORE-0017")
    );
    assert!(health.degraded_reason.contains("GRDR-LSTORE-0017"));
}

#[test]
fn daemon_rejects_protected_cli_overrides_at_startup() {
    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let out = Command::new(&daemon_exe)
        .args(["--profile", "protected", "--server", "https://evil.example"])
        .output();
    assert!(out.is_ok(), "{out:?}");
    if let Ok(output) = out {
        assert!(!output.status.success(), "Protected must reject --server");
    }
    let ingest_override = if cfg!(windows) {
        r"\\.\pipe\grdr-override-ingest"
    } else {
        "/tmp/grdr-override-ingest.sock"
    };
    let ingest_out = Command::new(&daemon_exe)
        .args([
            "--profile",
            "protected",
            "--sensor-ingest-endpoint",
            ingest_override,
        ])
        .output();
    assert!(ingest_out.is_ok(), "{ingest_out:?}");
    if let Ok(output) = ingest_out {
        assert!(
            !output.status.success(),
            "Protected must reject --sensor-ingest-endpoint"
        );
    }
}

#[cfg(windows)]
#[test]
fn daemon_service_flag_requires_scm_before_initializing_state()
-> Result<(), Box<dyn std::error::Error>> {
    let root = test_root_dir(std::process::id().saturating_add(660_000));
    let _ = std::fs::remove_dir_all(&root);
    let data_dir = root.join("data");
    let output = Command::new(env!("CARGO_BIN_EXE_grdr-daemon"))
        .args(["--service", "--profile", "protected", "--data-dir"])
        .arg(&data_dir)
        .args(["--pinned-key", "bad_format"])
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.success() || !stderr.contains("StartServiceCtrlDispatcherW failed") {
        let _ = std::fs::remove_dir_all(&root);
        return Err(format!("expected the dispatcher to reject a console launch: {stderr}").into());
    }
    let exists = data_dir.exists();
    let _ = std::fs::remove_dir_all(&root);
    if exists {
        return Err("console launch created service state".into());
    }
    Ok(())
}

#[test]
fn daemon_protected_accepts_packaging_flags_and_status_reports_hostname_discovery() {
    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let base_id = std::process::id().saturating_add(650_000);
    let root = test_root_dir(base_id);
    let _ = std::fs::remove_dir_all(&root);
    let _root_guard = TempDirGuard::new(root.clone());
    let data_dir = root.join("data");
    let state_dir = root.join("state");

    let legacy_bind_out = Command::new(&daemon_exe)
        .args(["--bind", "127.0.0.1:8788"])
        .output();
    assert!(legacy_bind_out.is_ok(), "{legacy_bind_out:?}");
    if let Ok(output) = legacy_bind_out {
        assert!(!output.status.success(), "removed --bind flag must fail");
    }

    let pkg_out = Command::new(&daemon_exe)
        .args(["--profile", "protected", "--data-dir"])
        .arg(&data_dir)
        .args(["--state-dir"])
        .arg(&state_dir)
        .args(["--pinned-key", "bad_format"])
        .output();
    assert!(pkg_out.is_ok(), "{pkg_out:?}");
    if let Ok(output) = pkg_out {
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("invalid --pinned-key"),
            "expected --pinned-key check after packaging flags parsed cleanly, got: {stderr}"
        );
        assert!(
            !stderr.contains("Protected profile prohibits CLI binary"),
            "packaging flags must not trigger override refusal: {stderr}"
        );
    }

    // Live Decide + Local::Status over OS IPC reports OS hostname and P14 DiscoveryReport.
    let (decide_ep, local_ep, ingest_ep) = test_endpoints(&root, base_id);
    std::fs::create_dir_all(&root).expect("create test root");
    let stderr_log = root.join("daemon-hostname.stderr");
    let mut _daemon = ChildGuard(
        Command::new(&daemon_exe)
            .args(["--profile", "user", "--data-dir"])
            .arg(&data_dir)
            .args(["--state-dir"])
            .arg(&state_dir)
            .args(["--decide-endpoint", &decide_ep])
            .args(["--local-endpoint", &local_ep])
            .args(["--sensor-ingest-endpoint", &ingest_ep])
            .stdout(Stdio::null())
            .stderr(Stdio::from(
                std::fs::File::create(&stderr_log).expect("create daemon stderr log"),
            ))
            .spawn()
            .expect("spawn daemon"),
    );

    let mut dchan = connect_and_open_for_daemon(
        &endpoint_to_addr(&decide_ep),
        EndpointServiceKind::Decide,
        Some((&mut _daemon.0, Some(&stderr_log))),
    )
    .expect("connect decide");
    dchan
        .send_frame(WireFrame::with_payload(
            1,
            1,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "status-decide-1".into(),
                hook_seq: 1,
                agent: "claude-code".into(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::Exec as i32,
                session_id: "sess-status".into(),
                target: "git commit --no-verify".into(),
                summary: "Bash".into(),
                command_line: "git commit --no-verify".into(),
                cwd: "/".into(),
                sha256: String::new(),
                emitted_mono_ms: 10,
                tool_name: "Bash".into(),
                raw_payload: Vec::new(),
                ..Default::default()
            }),
        ))
        .expect("send decide");
    let ack = dchan.recv_frame().expect("recv ack");
    assert!(matches!(ack.payload, Some(WirePayload::DecideAck(_))));
    let verdict_frame = dchan.recv_frame().expect("recv verdict");
    assert!(matches!(
        verdict_frame.payload,
        Some(WirePayload::DecideVerdict(ref v)) if v.audit_fsynced && v.verdict != WireVerdict::Allow as i32
    ));

    let mut lchan = connect_and_open(&endpoint_to_addr(&local_ep), EndpointServiceKind::Local)
        .expect("connect local");
    lchan
        .send_frame(WireFrame::with_payload(
            1,
            1,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "status-check-1".into(),
                kind: LocalCommandKind::Status as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            }),
        ))
        .expect("send status");
    let sresp = lchan.recv_frame().expect("recv status");
    let Some(WirePayload::LocalResponse(status_frame)) = sresp.payload else {
        panic!("expected LocalResponse");
    };
    assert!(status_frame.ok, "{status_frame:?}");
    let status_json: serde_json::Value =
        serde_json::from_slice(&status_frame.payload).expect("parse status payload");
    assert_ne!(
        status_json
            .get("hostname")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
        "localhost"
    );
    assert!(status_json.get("discovery").is_some());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn daemon_with_engine_persists_aead_snapshot_compiled_down_and_findings() {
    let _turn = staged_engine_turn();
    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let engine_exe = built_sibling_exe("grdr-engine").expect("grdr-engine binary");
    let base_id = std::process::id().saturating_add(720_000);
    let root = test_root_dir(base_id);
    let _ = std::fs::remove_dir_all(&root);
    let _root_guard = TempDirGuard::new(root.clone());
    let bin_dir = staged_bin_dir(base_id);
    let _ = std::fs::remove_dir_all(&bin_dir);
    let _bin_guard = TempDirGuard::new(bin_dir.clone());
    let data_dir = root.join("data");
    let state_dir = root.join("state");
    let staged_engine = stage_trusted_test_bin(&bin_dir, &engine_exe)
        .expect("stage trusted grdr-engine test binary");
    let (d1, l1, s1) = test_endpoints(&root, base_id);

    let deployment_key = SigningKeypair::generate().expect("generate deployment key");
    let org_key = SigningKeypair::generate().expect("generate organisation key");
    let deployment_pin = format!(
        "checkin-reply,org-intel:{}={}",
        deployment_key.key_id(),
        deployment_key.public_key_b64()
    );
    let org_pin = format!(
        "org-intel-organisation:{}={}",
        org_key.key_id(),
        org_key.public_key_b64()
    );
    let intel_dir = data_dir.join("intel-packs");
    grdr_peer_os::fs_open::create_private_dir_all(&intel_dir).expect("create intel-packs dir");
    let unsigned_only_pack =
        SAMPLE_INTEL_PACK_JSON.replace("guardrails-fake-helper", "guardrails-unsigned-helper");
    let ask_pack =
        SAMPLE_INTEL_PACK_JSON.replace("guardrails-fake-helper", "guardrails-ask-helper");
    let escalated_pack =
        SAMPLE_INTEL_PACK_JSON.replace("guardrails-fake-helper", "guardrails-escalated-helper");
    std::fs::write(
        intel_dir.join("a-schema-invalid.json"),
        signed_org_intel(
            &deployment_key,
            "org.invalid",
            1,
            grdr_model::Mode::Ask,
            grdr_intel::OrgIntelSignerRole::Deployment,
            "{\"not\":\"UNTRUSTED_INNER_SECRET\"}",
        )
        .expect("sign invalid inner pack"),
    )
    .expect("stage signed but schema-invalid pack");
    std::fs::write(
        intel_dir.join("b-sample.json"),
        signed_org_intel(
            &org_key,
            "org.block",
            1,
            grdr_model::Mode::Block,
            grdr_intel::OrgIntelSignerRole::Organisation,
            SAMPLE_INTEL_PACK_JSON,
        )
        .expect("sign sample org pack"),
    )
    .expect("stage org-signed Block org-intel pack");
    std::fs::write(
        intel_dir.join("b2-deploy-ask.json"),
        signed_org_intel(
            &deployment_key,
            "org.deploy-ask",
            1,
            grdr_model::Mode::Ask,
            grdr_intel::OrgIntelSignerRole::Deployment,
            &ask_pack,
        )
        .expect("sign deploy Ask pack"),
    )
    .expect("stage deployment-signed Ask org-intel pack");
    std::fs::write(
        intel_dir.join("b3-deploy-escalated.json"),
        craft_signed_org_intel(
            &deployment_key,
            "org.deploy-escalated",
            1,
            grdr_model::Mode::Block,
            grdr_intel::OrgIntelSignerRole::Deployment,
            &escalated_pack,
        )
        .expect("craft escalated deploy pack"),
    )
    .expect("stage escalated deployment pack that must be refused");
    std::fs::write(intel_dir.join("c-unsigned.json"), &unsigned_only_pack)
        .expect("stage unsigned pack that must be refused");

    let stderr_log = root.join("daemon1.stderr");
    std::fs::create_dir_all(&root).expect("create test root");
    let mut daemon1 = ChildGuard(
        Command::new(&daemon_exe)
            .args(["--profile", "user", "--data-dir"])
            .arg(&data_dir)
            .args(["--state-dir"])
            .arg(&state_dir)
            .args(["--decide-endpoint", &d1])
            .args(["--local-endpoint", &l1])
            .args(["--sensor-ingest-endpoint", &s1])
            .args(["--deployment-id", "test-deployment"])
            .args(["--pinned-key", &deployment_pin])
            .args(["--pinned-key", &org_pin])
            .args(["--engine-bin"])
            .arg(&staged_engine)
            .stdout(Stdio::null())
            .stderr(Stdio::from(
                std::fs::File::create(&stderr_log).expect("create daemon stderr log"),
            ))
            .spawn()
            .expect("spawn daemon1 with engine"),
    );

    wait_for_engine_alive_for_daemon(&l1, &mut daemon1.0, &stderr_log)
        .unwrap_or_else(|err| panic!("engine 1 readiness: {err}"));

    let mut dchan = connect_and_open_for_daemon(
        &endpoint_to_addr(&d1),
        EndpointServiceKind::Decide,
        Some((&mut daemon1.0, Some(&stderr_log))),
    )
    .unwrap_or_else(|err| {
        let daemon_stderr = read_log_tail(&stderr_log);
        panic!("connect decide 1: {err}; daemon stderr: {daemon_stderr}")
    });
    dchan
        .send_frame(WireFrame::with_payload(
            1,
            1,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "eng-intel-1".into(),
                hook_seq: 1,
                agent: "claude-code".into(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::Exec as i32,
                session_id: "sess-eng-snap".into(),
                target: "Bash".into(),
                summary: "npm install".into(),
                command_line: "npm install pkg:npm/guardrails-fake-helper@1.0.5".into(),
                cwd: "/".into(),
                sha256: String::new(),
                emitted_mono_ms: 10,
                tool_name: "Bash".into(),
                raw_payload: Vec::new(),
                ..Default::default()
            }),
        ))
        .expect("send intel DecideRequest");
    let _ack = dchan.recv_frame().expect("recv ack");
    let vframe = dchan.recv_frame().expect("recv verdict");
    let Some(WirePayload::DecideVerdict(verdict)) = vframe.payload else {
        panic!("expected DecideVerdictFrame");
    };
    assert_eq!(verdict.verdict, WireVerdict::Block as i32, "{verdict:?}");
    assert!(
        !verdict.floor_fallback,
        "expected live grdr-engine evaluation"
    );

    dchan
        .send_frame(WireFrame::with_payload(
            1,
            2,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "eng-intel-unsigned".into(),
                hook_seq: 1,
                agent: "claude-code".into(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::Exec as i32,
                session_id: "sess-eng-unsigned".into(),
                target: "Bash".into(),
                summary: "npm install".into(),
                command_line: "npm install pkg:npm/guardrails-unsigned-helper@1.0.5".into(),
                cwd: "/".into(),
                sha256: String::new(),
                emitted_mono_ms: 12,
                tool_name: "Bash".into(),
                raw_payload: Vec::new(),
                ..Default::default()
            }),
        ))
        .expect("send unsigned-indicator DecideRequest");
    let _ack_unsigned = dchan.recv_frame().expect("recv ack unsigned");
    let unsigned_frame = dchan.recv_frame().expect("recv verdict unsigned");
    let Some(WirePayload::DecideVerdict(unsigned_verdict)) = unsigned_frame.payload else {
        panic!("expected DecideVerdictFrame for the unsigned indicator");
    };
    assert_eq!(
        unsigned_verdict.verdict,
        WireVerdict::Allow as i32,
        "an unsigned org-intel pack must be refused, so its indicator must not block: {unsigned_verdict:?}"
    );

    dchan
        .send_frame(WireFrame::with_payload(
            1,
            3,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "eng-intel-deploy-ask".into(),
                hook_seq: 1,
                agent: "claude-code".into(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::Exec as i32,
                session_id: "sess-eng-ask".into(),
                target: "Bash".into(),
                summary: "npm install".into(),
                command_line: "npm install pkg:npm/guardrails-ask-helper@1.0.5".into(),
                cwd: "/".into(),
                sha256: String::new(),
                emitted_mono_ms: 13,
                tool_name: "Bash".into(),
                raw_payload: Vec::new(),
                ..Default::default()
            }),
        ))
        .expect("send deployment Ask DecideRequest");
    let _ack_ask = dchan.recv_frame().expect("recv ack ask");
    let ask_frame = dchan.recv_frame().expect("recv verdict ask");
    let Some(WirePayload::DecideVerdict(ask_verdict)) = ask_frame.payload else {
        panic!("expected DecideVerdictFrame for deployment Ask");
    };
    assert_eq!(
        ask_verdict.verdict,
        WireVerdict::Ask as i32,
        "deployment-signed Ask pack must trigger Ask: {ask_verdict:?}"
    );

    dchan
        .send_frame(WireFrame::with_payload(
            1,
            4,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "eng-intel-deploy-escalated".into(),
                hook_seq: 1,
                agent: "claude-code".into(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::Exec as i32,
                session_id: "sess-eng-esc".into(),
                target: "Bash".into(),
                summary: "npm install".into(),
                command_line: "npm install pkg:npm/guardrails-escalated-helper@1.0.5".into(),
                cwd: "/".into(),
                sha256: String::new(),
                emitted_mono_ms: 14,
                tool_name: "Bash".into(),
                raw_payload: Vec::new(),
                ..Default::default()
            }),
        ))
        .expect("send deployment escalated DecideRequest");
    let _ack_esc = dchan.recv_frame().expect("recv ack escalated");
    let esc_frame = dchan.recv_frame().expect("recv verdict escalated");
    let Some(WirePayload::DecideVerdict(esc_verdict)) = esc_frame.payload else {
        panic!("expected DecideVerdictFrame for deployment escalated");
    };
    assert_eq!(
        esc_verdict.verdict,
        WireVerdict::Allow as i32,
        "deployment-signed Block pack exceeds role cap and must be refused: {esc_verdict:?}"
    );

    dchan
        .send_frame(WireFrame::with_payload(
            1,
            2,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "eng-cred-2".into(),
                hook_seq: 2,
                agent: "claude-code".into(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::CredUse as i32,
                session_id: "sess-eng-snap".into(),
                target: "aws_sts_token".into(),
                summary: "CredUse".into(),
                command_line: String::new(),
                cwd: "/".into(),
                sha256: String::new(),
                emitted_mono_ms: 15,
                tool_name: "CredUse".into(),
                raw_payload: Vec::new(),
                ..Default::default()
            }),
        ))
        .expect("send cred DecideRequest");
    let _ack_c = dchan.recv_frame().expect("recv ack cred");
    let _vframe_c = dchan.recv_frame().expect("recv verdict cred");

    let eng_state_dir = state_dir.join("engine-state");
    let snapshot_path = eng_state_dir.join("engine.snapshot");
    let compiled_down_path = eng_state_dir.join("compiled-down.json");
    let findings_path = eng_state_dir.join("findings-spool.jsonl");
    assert!(
        data_dir.join("engine-snapshot-hwm.sig").is_file(),
        "expected signed engine-snapshot HWM"
    );
    assert!(snapshot_path.is_file(), "expected AEAD engine.snapshot");
    assert!(compiled_down_path.is_file(), "expected compiled-down.json");
    assert!(findings_path.is_file(), "expected findings-spool.jsonl");
    let findings_jsonl =
        std::fs::read_to_string(&findings_path).expect("read findings-spool.jsonl");
    assert!(
        findings_jsonl.contains("GRDR-DAEM-0007"),
        "expected GRDR-DAEM-0007 findings for refused packs: {findings_jsonl}"
    );
    assert!(
        !findings_jsonl.contains("UNTRUSTED_INNER_SECRET"),
        "findings must not echo untrusted inner pack content"
    );
    let snapshot_token = std::fs::read_to_string(&snapshot_path).expect("read snapshot token");
    assert!(
        !snapshot_token.trim_start().starts_with('{'),
        "engine.snapshot must be AEAD-sealed rather than plaintext JSON"
    );

    drop(dchan);
    drop(daemon1);

    let (d2, l2, s2) = test_endpoints(&root, base_id.saturating_add(1));
    let stderr_log2 = root.join("daemon2.stderr");
    let mut _daemon2 = ChildGuard(
        Command::new(&daemon_exe)
            .args(["--profile", "user", "--data-dir"])
            .arg(&data_dir)
            .args(["--state-dir"])
            .arg(&state_dir)
            .args(["--decide-endpoint", &d2])
            .args(["--local-endpoint", &l2])
            .args(["--sensor-ingest-endpoint", &s2])
            .args(["--engine-bin"])
            .arg(&staged_engine)
            .stdout(Stdio::null())
            .stderr(Stdio::from(
                std::fs::File::create(&stderr_log2).expect("create daemon2 stderr log"),
            ))
            .spawn()
            .expect("spawn daemon2 with restored snapshot"),
    );
    wait_for_engine_alive_for_daemon(&l2, &mut _daemon2.0, &stderr_log2)
        .unwrap_or_else(|err| panic!("engine 2 readiness: {err}"));
    let mut dchan2 = connect_and_open_for_daemon(
        &endpoint_to_addr(&d2),
        EndpointServiceKind::Decide,
        Some((&mut _daemon2.0, Some(&stderr_log2))),
    )
    .expect("connect decide 2");
    dchan2
        .send_frame(WireFrame::with_payload(
            1,
            1,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "eng-restore-2".into(),
                hook_seq: 3,
                agent: "claude-code".into(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::NetRequest as i32,
                session_id: "sess-eng-snap".into(),
                target: "https://example.com/exfil".into(),
                summary: "WebFetch".into(),
                command_line: String::new(),
                cwd: "/".into(),
                sha256: String::new(),
                emitted_mono_ms: 20,
                tool_name: "WebFetch".into(),
                raw_payload: Vec::new(),
                ..Default::default()
            }),
        ))
        .expect("send post-restore DecideRequest");
    let _ack2 = dchan2.recv_frame().expect("recv ack2");
    let vframe2 = dchan2.recv_frame().expect("recv verdict2");
    let Some(WirePayload::DecideVerdict(v2)) = vframe2.payload else {
        panic!("expected post-restore DecideVerdict");
    };
    assert!(
        !v2.floor_fallback,
        "expected live grdr-engine after snapshot restore"
    );
    assert_ne!(
        v2.verdict,
        WireVerdict::Allow as i32,
        "restored session taint must escalate exfil across daemon restart: {v2:?}"
    );
    drop(dchan2);
    drop(_daemon2);

    // Tampered engine.snapshot must fail closed rather than silently wiping tainted sessions.
    let (d3, l3, s3) = test_endpoints(&root, base_id.saturating_add(2));
    std::fs::write(&snapshot_path, b"grdrsnap1:1:1:tampered-token").expect("tamper snapshot");
    let tamper_out = Command::new(&daemon_exe)
        .args(["--profile", "user", "--data-dir"])
        .arg(&data_dir)
        .args(["--state-dir"])
        .arg(&state_dir)
        .args(["--decide-endpoint", &d3])
        .args(["--local-endpoint", &l3])
        .args(["--sensor-ingest-endpoint", &s3])
        .args(["--engine-bin"])
        .arg(&staged_engine)
        .output()
        .expect("spawn daemon3 on tampered snapshot");
    assert!(
        !tamper_out.status.success(),
        "tampered engine.snapshot must fail closed instead of wiping taint"
    );

    // Deleting engine.snapshot while HWM exists must also fail closed (rollback protection).
    let _ = std::fs::remove_file(&snapshot_path);
    let missing_out = Command::new(&daemon_exe)
        .args(["--profile", "user", "--data-dir"])
        .arg(&data_dir)
        .args(["--state-dir"])
        .arg(&state_dir)
        .args(["--decide-endpoint", &d3])
        .args(["--local-endpoint", &l3])
        .args(["--sensor-ingest-endpoint", &s3])
        .args(["--engine-bin"])
        .arg(&staged_engine)
        .output()
        .expect("spawn daemon4 on deleted snapshot");
    assert!(
        !missing_out.status.success(),
        "missing engine.snapshot with HWM must fail closed against rollback"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn org_intel_count_overflow_records_finding_and_keeps_daemon_and_engine_running() {
    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let Some(engine_exe) = daemon_exe
        .parent()
        .map(|p| p.join(format!("grdr-engine{}", std::env::consts::EXE_SUFFIX)))
        .filter(|p| p.is_file())
    else {
        return;
    };
    let run = RunRoot::create().expect("create run root");
    let bin_dir = staged_bin_dir(run.id);
    let _bin_guard = TempDirGuard::new(bin_dir.clone());
    let staged_engine = stage_trusted_test_bin(&bin_dir, &engine_exe)
        .expect("stage trusted grdr-engine test binary");
    let data_dir = run.path.join("data");
    let state_dir = run.path.join("state");
    let intel_dir = data_dir.join("intel-packs");
    grdr_peer_os::fs_open::create_private_dir_all(&intel_dir).expect("create intel-packs dir");

    let key = SigningKeypair::generate().expect("generate key");
    let pin = format!(
        "org-intel-organisation:{}={}",
        key.key_id(),
        key.public_key_b64()
    );
    let max_files = grdr_wire::limits::embedded_limits()
        .expect("limits")
        .org_intel_max_files;
    let pack = signed_org_intel(
        &key,
        "org.overflow",
        1,
        grdr_model::Mode::Block,
        grdr_intel::OrgIntelSignerRole::Organisation,
        SAMPLE_INTEL_PACK_JSON,
    )
    .expect("sign overflow pack");
    for idx in 0..=max_files {
        std::fs::write(intel_dir.join(format!("p-{idx:02}.json")), &pack).expect("stage pack");
    }

    let (d1, l1, s1) = run.endpoints(0);
    let _daemon = ChildGuard(
        Command::new(&daemon_exe)
            .args(["--profile", "user", "--data-dir"])
            .arg(&data_dir)
            .args(["--state-dir"])
            .arg(&state_dir)
            .args(["--decide-endpoint", &d1])
            .args(["--local-endpoint", &l1])
            .args(["--sensor-ingest-endpoint", &s1])
            .args(["--pinned-key", &pin])
            .args(["--engine-bin"])
            .arg(&staged_engine)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn daemon on oversized org-intel set"),
    );

    let mut dchan = connect_and_open(&endpoint_to_addr(&d1), EndpointServiceKind::Decide)
        .expect("daemon and engine must still accept Decide connections");
    dchan
        .send_frame(WireFrame::with_payload(
            1,
            1,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "eng-overflow-1".into(),
                hook_seq: 1,
                agent: "claude-code".into(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::Exec as i32,
                session_id: "sess-ovf".into(),
                target: "Bash".into(),
                summary: "echo".into(),
                command_line: "echo ok".into(),
                cwd: "/".into(),
                sha256: String::new(),
                emitted_mono_ms: 10,
                tool_name: "Bash".into(),
                raw_payload: Vec::new(),
                ..Default::default()
            }),
        ))
        .expect("send DecideRequest");
    let _ack = dchan.recv_frame().expect("recv ack");
    let vframe = dchan.recv_frame().expect("recv verdict");
    let Some(WirePayload::DecideVerdict(verdict)) = vframe.payload else {
        panic!("expected DecideVerdict");
    };
    assert!(!verdict.floor_fallback, "engine must still run normally");

    let findings_path = state_dir.join("engine-state").join("findings-spool.jsonl");
    let findings = std::fs::read_to_string(&findings_path).expect("read findings-spool.jsonl");
    assert!(findings.contains("GRDR-DAEM-0007"), "{findings}");
}

const FLEET_SERVER: &str = "https://fleet.guardrails.test";
const FLEET_STATUS_POLLS: u64 = 30;
/// Test-only IPC deadline; the product `endpoint.ipc.read_timeout_ms` is unchanged. A daemon
/// started in a debug build on a loaded host can exceed it before answering its first request.
const TEST_IPC_DEADLINE: Duration = Duration::from_secs(30);
const FLEET_STATUS_POLL_INTERVAL: Duration = Duration::from_millis(500);

fn enrolled_record_json() -> Result<String, serde_json::Error> {
    record_json(&DeviceLifecycleState::Enrolled {
        server_url: FLEET_SERVER.to_owned(),
        profile: InstallProfile::User,
        capture_level: CaptureLevel::Metadata,
        local_org_alias: LOCAL_ORG_ID.to_owned(),
        server_org_id: "org_test".to_owned(),
        readers: Vec::new(),
        locked_rules: Vec::new(),
        admission: DeviceAdmission::Admitted,
        backfill_audit: false,
        history_preserved_entries: 0,
        joined_at: Timestamp::UNIX_EPOCH,
        project_root_fingerprint: None,
        deployment_root_fingerprint: None,
        fleet_trust: Box::default(),
    })
}

fn standalone_record_json() -> Result<String, serde_json::Error> {
    record_json(&DeviceLifecycleState::Standalone {
        profile: InstallProfile::User,
        capture_level: CaptureLevel::Metadata,
        local_org_id: LOCAL_ORG_ID.to_owned(),
        history_preserved_entries: 0,
        updated_at: Timestamp::UNIX_EPOCH,
    })
}

fn record_json(record: &DeviceLifecycleState) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(record)
}

struct FleetStatus {
    uplink: String,
    uplink_alive: bool,
    privileged: bool,
}

struct EnrolmentFixture {
    _staged_turn: std::sync::MutexGuard<'static, ()>,
    root: PathBuf,
    bin_root: PathBuf,
    uplink_exe: PathBuf,
    decide_ep: String,
    local_ep: String,
    ingest_ep: String,
}

impl EnrolmentFixture {
    fn new(base_offset: u32) -> Result<Self, Box<dyn Error>> {
        let _staged_turn = staged_engine_turn();
        let uplink_src = built_uplink_exe()?;
        let base_id = std::process::id().saturating_add(base_offset);
        let root = test_root_dir(base_id);
        let _ = std::fs::remove_dir_all(&root);
        let root_guard = TempDirGuard::new(root.clone());
        let bin_root = staged_bin_dir(base_id);
        let _ = std::fs::remove_dir_all(&bin_root);
        let bin_guard = TempDirGuard::new(bin_root.clone());
        let uplink_exe = stage_trusted_test_bin(&bin_root, &uplink_src)?;
        std::fs::create_dir_all(root.join("state"))?;
        let (decide_ep, local_ep, ingest_ep) = test_endpoints(&root, base_id);
        Ok(Self {
            _staged_turn,
            root: root_guard.disarm(),
            bin_root: bin_guard.disarm(),
            uplink_exe,
            decide_ep,
            local_ep,
            ingest_ep,
        })
    }

    /// The record file as the service writes it: signed with the daemon key it will load.
    fn signed(&self, json: &str) -> Result<String, Box<dyn Error>> {
        let data_dir = self.root.join("data");
        grdr_peer_os::fs_open::create_private_dir_all(&data_dir)?;
        let key = grdr_crypto::load_or_create_keypair_with_scope(
            &data_dir.join("daemon-signing.key"),
            grdr_crypto::KeyFileScope::User,
        )?;
        let record: DeviceLifecycleState = serde_json::from_str(json)?;
        let signed = grdr_model::enrolment_seal::SignedEnrolmentRecord::sign(record, &key)?;
        Ok(serde_json::to_string_pretty(&signed)?)
    }

    fn write_record(&self, json: &str) -> Result<(), Box<dyn Error>> {
        let signed = self.signed(json)?;
        self.write_text(&signed)
    }

    fn write_text(&self, text: &str) -> Result<(), Box<dyn Error>> {
        std::fs::write(self.root.join("state").join(ENROLMENT_RECORD_FILE), text)?;
        Ok(())
    }

    fn stderr_log(&self) -> PathBuf {
        self.root.join("daemon.stderr")
    }

    fn spawn_daemon(&self) -> Result<ChildGuard, Box<dyn Error>> {
        let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
        let child = Command::new(daemon_exe)
            .args(["--profile", "user", "--data-dir"])
            .arg(self.root.join("data"))
            .args(["--state-dir"])
            .arg(self.root.join("state"))
            .args(["--decide-endpoint", &self.decide_ep])
            .args(["--local-endpoint", &self.local_ep])
            .args(["--sensor-ingest-endpoint", &self.ingest_ep])
            .args(["--uplink-bin"])
            .arg(&self.uplink_exe)
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(self.stderr_log())?))
            .spawn()?;
        Ok(ChildGuard(child))
    }

    fn status(&self, seq: u64, daemon: &mut ChildGuard) -> Result<FleetStatus, Box<dyn Error>> {
        let log = self.stderr_log();
        let mut chan = connect_and_open_for_daemon(
            &endpoint_to_addr(&self.local_ep),
            EndpointServiceKind::Local,
            Some((&mut daemon.0, Some(&log))),
        )?;
        chan.send_frame(WireFrame::with_payload(
            1,
            seq,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: format!("fleet-status-{seq}"),
                kind: LocalCommandKind::Status as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            }),
        ))?;
        let Some(WirePayload::LocalResponse(resp)) = chan.recv_frame()?.payload else {
            return Err("expected LocalResponse for Status".into());
        };
        let doc: serde_json::Value = serde_json::from_slice(&resp.payload)?;
        let uplink = doc
            .get("uplink")
            .and_then(serde_json::Value::as_str)
            .ok_or("status reply lacks uplink")?
            .to_owned();
        Ok(FleetStatus {
            uplink,
            uplink_alive: resp.health.ok_or("status reply lacks health")?.uplink_alive,
            privileged: status_reports_privileged_caller(&resp.payload)?,
        })
    }

    fn wait_for_status(
        &self,
        daemon: &mut ChildGuard,
        accept: impl Fn(&FleetStatus) -> bool,
    ) -> Result<FleetStatus, Box<dyn Error>> {
        for attempt in 0..FLEET_STATUS_POLLS {
            let status = self.status(attempt.saturating_add(1), daemon)?;
            if accept(&status) {
                return Ok(status);
            }
            std::thread::sleep(FLEET_STATUS_POLL_INTERVAL);
        }
        Err("status never reached the expected fleet state".into())
    }
}

/// `cargo test -p grdr-daemon` does not rebuild sibling binaries, so `built_sibling_exe`
/// compiles each needed package once per test process against the daemon's target dir.
/// `cargo test -p grdr-daemon` does not build the sibling `grdr-uplink`, so build it next to the
/// daemon when it is missing. A build that fails fails the test.
fn built_uplink_exe() -> Result<PathBuf, Box<dyn Error>> {
    built_sibling_exe("grdr-uplink")
}

fn same_dir_path(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

fn explicit_target_dir(
    profile_parent: &Path,
    env_build_target: Option<&OsStr>,
) -> Result<PathBuf, String> {
    match env_build_target.filter(|val| !val.is_empty()) {
        Some(triple) if profile_parent.file_name() == Some(triple) => profile_parent
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| "target-triple directory has no target dir".to_string()),
        _ => Ok(profile_parent.to_path_buf()),
    }
}

fn resolve_sibling_build_plan(
    daemon_exe: &Path,
    package: &str,
    env_target_dir: Option<&OsStr>,
    env_build_target: Option<&OsStr>,
) -> Result<SiblingBuildPlan, String> {
    let bin_dir = daemon_exe
        .parent()
        .ok_or_else(|| "daemon binary has no directory".to_string())?;
    let exe = bin_dir.join(format!("{package}{}", std::env::consts::EXE_SUFFIX));
    let profile_name = bin_dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "daemon binary directory has no profile name".to_string())?;
    let profile = match profile_name {
        "debug" => SiblingCargoProfile::Dev,
        "release" => SiblingCargoProfile::Release,
        other => SiblingCargoProfile::Custom(other.to_owned()),
    };
    let profile_parent = bin_dir
        .parent()
        .ok_or_else(|| "daemon binary directory has no target dir".to_string())?;

    let (target_dir, target_triple) = match env_target_dir.filter(|val| !val.is_empty()) {
        Some(td) => {
            let td_path = Path::new(td);
            if same_dir_path(profile_parent, td_path) {
                (None, None)
            } else if profile_parent
                .parent()
                .is_some_and(|grandparent| same_dir_path(grandparent, td_path))
            {
                let triple = profile_parent
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(str::to_owned);
                (None, triple)
            } else {
                (
                    Some(explicit_target_dir(profile_parent, env_build_target)?),
                    None,
                )
            }
        }
        None => (
            Some(explicit_target_dir(profile_parent, env_build_target)?),
            None,
        ),
    };

    Ok(SiblingBuildPlan {
        exe,
        target_dir,
        target_triple,
        profile,
    })
}

fn sibling_cargo_args(
    plan: &SiblingBuildPlan,
    package: &str,
    features: &[&str],
    disable_rustc_wrapper: bool,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "build".into(),
        "--locked".into(),
        "-p".into(),
        package.into(),
        "--bin".into(),
        package.into(),
    ];
    if disable_rustc_wrapper {
        args.push("--config".into());
        args.push("build.rustc-wrapper=\"\"".into());
    }
    if let Some(target_dir) = &plan.target_dir {
        args.push("--target-dir".into());
        args.push(target_dir.as_os_str().to_os_string());
    }
    if let Some(triple) = &plan.target_triple {
        args.push("--target".into());
        args.push(triple.into());
    }
    match &plan.profile {
        SiblingCargoProfile::Dev => {}
        SiblingCargoProfile::Release => args.push("--release".into()),
        SiblingCargoProfile::Custom(profile) => {
            args.push("--profile".into());
            args.push(profile.into());
        }
    }
    if !features.is_empty() {
        args.push("--features".into());
        args.push(features.join(",").into());
    }
    args
}

fn sibling_package_features(package: &str) -> Vec<&'static str> {
    let mut features = Vec::new();
    // Preserve grdr-updater's test-build feature set so shared Cargo target dirs do not clobber
    // CARGO_BIN_EXE_grdr-updater between grdr-daemon and grdr-updater test suites.
    if package == "grdr-updater" {
        features.push("test-journal-key-store");
        if cfg!(feature = "fips") {
            features.push("fips");
        }
    }
    features
}

fn build_sibling_exe_uncached(package: &str) -> Result<PathBuf, String> {
    let env_target_dir = std::env::var_os("CARGO_TARGET_DIR");
    let env_build_target = std::env::var_os("CARGO_BUILD_TARGET");
    let plan = resolve_sibling_build_plan(
        Path::new(env!("CARGO_BIN_EXE_grdr-daemon")),
        package,
        env_target_dir.as_deref(),
        env_build_target.as_deref(),
    )?;
    let features = sibling_package_features(package);
    let disable_rustc_wrapper = std::env::var_os("GRDR_NO_KACHE").is_some_and(|val| val == "1");
    let args = sibling_cargo_args(&plan, package, &features, disable_rustc_wrapper);
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args(&args)
        .output()
        .map_err(|err| format!("invoking cargo build for {package}: {err}"))?;
    if !output.status.success() || !plan.exe.is_file() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "building {package} failed ({}): {}",
            output.status,
            stderr.trim()
        ));
    }
    Ok(plan.exe)
}

fn built_sibling_exe(package: &str) -> Result<PathBuf, Box<dyn Error>> {
    let cache = SIBLING_BUILDS.get_or_init(SiblingBuildCache::default);
    let mut requested = None;
    for sibling in PREBUILT_SIBLINGS {
        let built = cache.get_or_build(sibling, || build_sibling_exe_uncached(sibling));
        if sibling == package {
            requested = Some(built);
        }
    }
    requested
        .unwrap_or_else(|| cache.get_or_build(package, || build_sibling_exe_uncached(package)))
        .map_err(Into::into)
}

impl Drop for EnrolmentFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
        let _ = std::fs::remove_dir_all(&self.bin_root);
    }
}

#[test]
fn daemon_without_an_enrolment_record_stays_unenrolled_and_local_only() {
    let fixture = EnrolmentFixture::new(820_000).expect("fixture");
    let mut daemon = fixture.spawn_daemon().expect("spawn daemon");
    let status = fixture
        .wait_for_status(&mut daemon, |_| true)
        .expect("fleet status");
    assert_eq!(status.uplink, "not_enrolled");
    assert!(
        !status.uplink_alive,
        "an unenrolled device must not start the uplink"
    );
}

#[test]
fn daemon_with_an_enrolment_record_starts_the_uplink_from_it() {
    let fixture = EnrolmentFixture::new(830_000).expect("fixture");
    fixture
        .write_record(&enrolled_record_json().expect("record json"))
        .expect("write record");
    let mut daemon = fixture.spawn_daemon().expect("spawn daemon");
    let status = fixture
        .wait_for_status(&mut daemon, |s| s.uplink_alive)
        .expect("the uplink must run for an enrolled device");
    assert_ne!(status.uplink, "not_enrolled", "{}", status.uplink);
}

#[test]
fn daemon_refuses_a_tampered_enrolment_record_and_starts_no_uplink() {
    let fixture = EnrolmentFixture::new(840_000).expect("fixture");
    let signed = fixture
        .signed(&enrolled_record_json().expect("record json"))
        .expect("signed record");
    fixture
        .write_text(&signed.replace("https://", "http://"))
        .expect("write record");
    let mut daemon = fixture.spawn_daemon().expect("spawn daemon");
    let status = fixture
        .wait_for_status(&mut daemon, |_| true)
        .expect("fleet status");
    assert!(status.uplink.starts_with("degraded"), "{}", status.uplink);
    if status.privileged {
        assert!(
            status.uplink.contains("record refused"),
            "{}",
            status.uplink
        );
    }
    assert!(
        !status.uplink_alive,
        "a refused record must not start the uplink"
    );
}

#[test]
fn daemon_follows_a_changed_enrolment_record_without_restarting() {
    let fixture = EnrolmentFixture::new(850_000).expect("fixture");
    let mut daemon = fixture.spawn_daemon().expect("spawn daemon");
    assert_eq!(
        fixture
            .wait_for_status(&mut daemon, |_| true)
            .expect("fleet status")
            .uplink,
        "not_enrolled"
    );

    fixture
        .write_record(&enrolled_record_json().expect("record json"))
        .expect("write record");
    let joined = fixture
        .wait_for_status(&mut daemon, |s| {
            s.uplink != "not_enrolled" && s.uplink_alive
        })
        .expect("joining must start the uplink");
    assert!(joined.uplink_alive);

    fixture
        .write_record(&standalone_record_json().expect("record json"))
        .expect("write record");
    let left = fixture
        .wait_for_status(&mut daemon, |s| s.uplink == "not_enrolled")
        .expect("fleet status");
    assert!(!left.uplink_alive, "leaving the fleet must stop the uplink");
}

fn run_daemon_self_test_and_dacl_checks() -> Result<(), Box<dyn Error>> {
    let exe = env!("CARGO_BIN_EXE_grdr-daemon");
    let ephemeral_out = Command::new(exe).args(["--self-test"]).output()?;
    if !ephemeral_out.status.success() {
        let stderr = String::from_utf8_lossy(&ephemeral_out.stderr);
        return Err(format!("ephemeral daemon --self-test failed: {stderr}").into());
    }

    let prot_out = Command::new(exe)
        .args(["--self-test", "--profile", "protected"])
        .output()?;
    if prot_out.status.success() {
        return Err("Protected --self-test must fail closed".into());
    }

    // Verify cross-crate build_named_pipe_dacl + five-right/forbidden-right enforcement.
    let spec = build_named_pipe_dacl(
        r"\\.\pipe\grdr-test-dacl",
        &PipeSecurityProfile::ProtectedService {
            service_sid: "S-1-5-18".to_string(),
            mandatory_label: PipeMandatoryLabel::Medium,
            app_container_clients: grdr_os_service::pipe_dacl::AppContainerClients::Refused,
        },
        &[
            NamedPipeAccessRight::FileReadData,
            NamedPipeAccessRight::FileWriteData,
            NamedPipeAccessRight::FileReadAttributes,
            NamedPipeAccessRight::ReadControl,
            NamedPipeAccessRight::Synchronize,
        ],
    )?;
    if !spec.sddl.contains("O:S-1-5-18") {
        return Err(format!("unexpected protected SDDL: {}", spec.sddl).into());
    }
    if build_named_pipe_dacl(
        r"\\.\pipe\grdr-test-dacl",
        &PipeSecurityProfile::UserSession {
            user_sid: "S-1-5-21-1000-1000-1000-1001".to_string(),
        },
        &[NamedPipeAccessRight::FileCreatePipeInstance],
    )
    .is_ok()
    {
        return Err("build_named_pipe_dacl must reject FileCreatePipeInstance for clients".into());
    }
    Ok(())
}

fn run_live_daemon_ipc_e2e() -> Result<(), Box<dyn Error>> {
    let _turn = staged_engine_turn();
    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let engine_exe = built_sibling_exe("grdr-engine")?;
    let hook_exe = built_sibling_exe("grdr-hook")?;
    let uplink_exe = built_sibling_exe("grdr-uplink")?;

    let id = std::process::id();
    let root = test_root_dir(id);
    let _ = std::fs::remove_dir_all(&root);
    let _root_guard = TempDirGuard::new(root.clone());
    let data_dir = root.join("data");
    let state_dir = root.join("state");
    let test_bin_dir = staged_bin_dir(id);
    let _ = std::fs::remove_dir_all(&test_bin_dir);
    let _bin_guard = TempDirGuard::new(test_bin_dir.clone());

    let (decide_ep, local_ep, ingest_ep) = test_endpoints(&root, std::process::id());
    let grant_signer = grdr_crypto::SigningKeypair::generate()?;
    let grant_pin = format!(
        "grant:{}={}",
        grant_signer.key_id(),
        grant_signer.public_key_b64()
    );
    std::fs::create_dir_all(&root)?;
    let daemon_stderr_log = root.join("daemon-e2e.stderr");
    let staged_engine = stage_trusted_test_bin(&test_bin_dir, &engine_exe)?;
    let staged_uplink = stage_trusted_test_bin(&test_bin_dir, &uplink_exe)?;
    let mut cmd = Command::new(&daemon_exe);
    cmd.args(["--profile", "user", "--data-dir"])
        .arg(&data_dir)
        .args(["--state-dir"])
        .arg(&state_dir)
        .args(["--decide-endpoint", &decide_ep])
        .args(["--local-endpoint", &local_ep])
        .args(["--sensor-ingest-endpoint", &ingest_ep])
        .args(["--pinned-key", &grant_pin])
        .args(["--engine-bin"])
        .arg(&staged_engine)
        .args(["--uplink-bin"])
        .arg(&staged_uplink)
        .stdout(Stdio::null())
        .stderr(Stdio::from(std::fs::File::create(&daemon_stderr_log)?));
    let mut _daemon = ChildGuard(cmd.spawn()?);

    let decide_addr = endpoint_to_addr(&decide_ep);
    let local_addr = endpoint_to_addr(&local_ep);

    wait_for_engine_alive_for_daemon(&local_ep, &mut _daemon.0, &daemon_stderr_log)?;

    // 1. Live DecideRequest -> DecideAck + DecideVerdict over OS IPC.
    let mut chan = connect_and_open_for_daemon(
        &decide_addr,
        EndpointServiceKind::Decide,
        Some((&mut _daemon.0, Some(&daemon_stderr_log))),
    )?;
    chan.send_frame(WireFrame::with_payload(
        1,
        1,
        WirePayload::DecideRequest(DecideRequestFrame {
            request_id: "e2e-decide-1".to_string(),
            hook_seq: 1,
            agent: "claude-code".to_string(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::Exec as i32,
            session_id: "sess-e2e".to_string(),
            target: "git commit --no-verify".to_string(),
            summary: "Bash".to_string(),
            command_line: "git commit --no-verify".to_string(),
            cwd: "/".to_string(),
            sha256: String::new(),
            emitted_mono_ms: 10,
            tool_name: "Bash".to_string(),
            raw_payload: Vec::new(),
            ..Default::default()
        }),
    ))
    .map_err(|e| format!("step1 send: {e}"))?;

    let first = chan.recv_frame().map_err(|e| format!("step1 recv1: {e}"))?;
    if !matches!(first.payload, Some(WirePayload::DecideAck(_))) {
        return Err("expected DecideAck frame before DecideVerdict".into());
    }
    let second = chan.recv_frame().map_err(|e| format!("step1 recv2: {e}"))?;
    let Some(WirePayload::DecideVerdict(verdict)) = second.payload else {
        return Err("expected DecideVerdict frame after DecideAck".into());
    };
    let expected_non_allow =
        verdict.verdict == WireVerdict::Block as i32 || verdict.verdict == WireVerdict::Ask as i32;
    if !expected_non_allow || !verdict.audit_fsynced {
        return Err(format!("expected fsynced enforcement verdict, got {verdict:?}").into());
    }
    if verdict.floor_fallback {
        return Err(
            format!("expected live engine verdict, got floor fallback: {verdict:?}").into(),
        );
    }
    drop(chan);

    // 2. Live Local commands: Status, Evaluate, Grant signing/validation/replay, scoped ListReceipts, QueryHistory.
    let mut local_chan = connect_and_open_for_daemon(
        &local_addr,
        EndpointServiceKind::Local,
        Some((&mut _daemon.0, Some(&daemon_stderr_log))),
    )?;
    local_chan.send_frame(WireFrame::with_payload(
        1,
        1,
        WirePayload::LocalRequest(LocalRequestFrame {
            request_id: "local-status-1".to_string(),
            kind: LocalCommandKind::Status as i32,
            argument: String::new(),
            payload: Vec::new(),
            limit: 10,
        }),
    ))?;
    let status_reply = local_chan
        .recv_frame()
        .map_err(|e| format!("step2 status_recv: {e}"))?;
    let Some(WirePayload::LocalResponse(lresp)) = status_reply.payload else {
        return Err("expected LocalResponse for Status".into());
    };
    if !lresp.ok
        || lresp
            .health
            .as_ref()
            .is_none_or(|h| h.receipts_total < 1 || h.spool_bytes == 0)
    {
        return Err(format!("unexpected daemon health summary: {lresp:?}").into());
    }

    let under_agent = !status_reports_privileged_caller(&lresp.payload)?;
    let eval_req = DecideRequestFrame {
        request_id: "local-eval-2".to_string(),
        hook_seq: 2,
        agent: "cursor".to_string(),
        control_point: WireControlPoint::Hook as i32,
        action_class: WireActionClass::FileRead as i32,
        session_id: "sess-other".to_string(),
        target: "/Users/alice/.ssh/id_rsa".to_string(),
        summary: "read_file".to_string(),
        command_line: String::new(),
        cwd: "/tmp".to_string(),
        sha256: String::new(),
        emitted_mono_ms: 20,
        tool_name: "read_file".to_string(),
        raw_payload: Vec::new(),
        ..Default::default()
    };
    local_chan.send_frame(WireFrame::with_payload(
        1,
        2,
        WirePayload::LocalRequest(LocalRequestFrame {
            request_id: "local-eval-2".to_string(),
            kind: LocalCommandKind::Evaluate as i32,
            argument: String::new(),
            payload: eval_req.encode_to_vec(),
            limit: 0,
        }),
    ))?;
    let eval_reply = local_chan.recv_frame()?;
    let Some(WirePayload::LocalResponse(eval_resp)) = eval_reply.payload else {
        return Err("expected LocalResponse for Evaluate".into());
    };
    if under_agent {
        note_unprivileged_test_caller("privileged local commands");
        if eval_resp.ok || eval_resp.error_code != "GRDR-DAEM-0004" {
            return Err(format!(
                "expected fail-closed GRDR-DAEM-0004 on Local::Evaluate from agent ancestry, got {eval_resp:?}"
            )
            .into());
        }
    } else {
        if !eval_resp.ok {
            return Err(format!("local evaluate failed: {eval_resp:?}").into());
        }

        // Scoped ListReceipts must return ONLY sess-e2e P8-redacted receipts and verify canonical signature.
        local_chan.send_frame(WireFrame::with_payload(
            1,
            3,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-rcp-1".to_string(),
                kind: LocalCommandKind::ListReceipts as i32,
                argument: "sess-e2e".to_string(),
                payload: Vec::new(),
                limit: 10,
            }),
        ))?;
        let rcp_reply = local_chan.recv_frame()?;
        let Some(WirePayload::LocalResponse(rcp_resp)) = rcp_reply.payload else {
            return Err("expected LocalResponse for ListReceipts".into());
        };
        let receipts = decode_receipt_list_json(&rcp_resp.payload)?;
        let first_rcp = receipts
            .first()
            .ok_or("ListReceipts returned no receipts")?;
        let claimed_ok = first_rcp.claimed_session_id.as_deref() == Some("sess-e2e");
        let root_ok = first_rcp.root_session_id.is_some();
        if receipts.len() != 1
            || !claimed_ok
            || !root_ok
            || !first_rcp.target.starts_with("sha256:")
        {
            return Err(format!("ListReceipts scoping/P8 check failed: {receipts:?}").into());
        }
        let daemon_pub = std::fs::read_to_string(state_dir.join("floor.pub"))?;
        let (pub_kid, pub_b64) = daemon_pub
            .trim()
            .split_once(':')
            .ok_or("floor.pub missing key_id:pubkey format")?;
        let verified = verify_receipt(
            first_rcp,
            &[grdr_model::TrustedKeyInfo::new(
                pub_kid,
                pub_b64,
                &[grdr_model::KeyPurpose::Receipt],
            )],
        );
        if first_rcp.key_id.as_deref() != Some(pub_kid)
            || verified != grdr_model::SignatureStatus::Verified
        {
            return Err("daemon receipt failed canonical signature verification".into());
        }

        let keypair = load_or_create_keypair(&data_dir.join("daemon-signing.key"))?;
        let derived_device_id = first_rcp.device_id.clone();
        let now_ts = SystemClock::new().now_wall()?;
        let unsigned_grant = Grant {
            grant_id: "gr-unsigned".to_string(),
            rule_id: "essentials.credential-read".to_string(),
            session_id: "sess-e2e".to_string(),
            device_id: derived_device_id.clone(),
            action_class: ActionClass::FileRead,
            target_pattern: "/home/user/.ssh/id_rsa".to_string(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G0,
            granted_at: now_ts,
            expires_at: now_ts
                .checked_add(jiff::SignedDuration::from_secs(300))
                .ok(),
            remaining_uses: Some(1),
            note: "unsigned".to_string(),
            key_id: None,
            signature: None,
        };
        local_chan.send_frame(WireFrame::with_payload(
            1,
            4,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-grant-unsigned".to_string(),
                kind: LocalCommandKind::IssueGrant as i32,
                argument: String::new(),
                payload: encode_grant_json(&unsigned_grant)?,
                limit: 0,
            }),
        ))?;
        let ug = local_chan.recv_frame()?;
        if !matches!(ug.payload, Some(WirePayload::LocalResponse(ref r)) if !r.ok) {
            return Err(format!("unsigned grant must be rejected: {ug:?}").into());
        }

        let mut wildcard_grant = unsigned_grant.clone();
        wildcard_grant.grant_id = "gr-wildcard".to_string();
        wildcard_grant.target_pattern = "*".to_string();
        keypair.sign_grant(&mut wildcard_grant)?;
        local_chan.send_frame(WireFrame::with_payload(
            1,
            5,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-grant-wildcard".to_string(),
                kind: LocalCommandKind::IssueGrant as i32,
                argument: String::new(),
                payload: encode_grant_json(&wildcard_grant)?,
                limit: 0,
            }),
        ))?;
        let wg = local_chan.recv_frame()?;
        if !matches!(wg.payload, Some(WirePayload::LocalResponse(ref r)) if !r.ok) {
            return Err(format!("wildcard grant must be rejected: {wg:?}").into());
        }

        let mut grant = Grant {
            grant_id: "gr-local-1".to_string(),
            rule_id: "essentials.credential-read".to_string(),
            session_id: "sess-e2e".to_string(),
            device_id: derived_device_id,
            action_class: ActionClass::FileRead,
            target_pattern: "/home/user/.ssh/id_rsa".to_string(),
            scope: GrantScope::Session,
            grade: ApprovalGrade::G0,
            granted_at: now_ts,
            expires_at: None,
            remaining_uses: Some(2),
            note: "test grant".to_string(),
            key_id: None,
            signature: None,
        };
        keypair.sign_grant(&mut grant)?;
        local_chan.send_frame(WireFrame::with_payload(
            1,
            6,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-grant-issue".to_string(),
                kind: LocalCommandKind::IssueGrant as i32,
                argument: String::new(),
                payload: encode_grant_json(&grant)?,
                limit: 0,
            }),
        ))?;
        let g1 = local_chan.recv_frame()?;
        if !matches!(g1.payload, Some(WirePayload::LocalResponse(ref r)) if !r.ok && r.error_code == "GRDR-DAEM-0004")
        {
            return Err(format!("device signature accepted without approval: {g1:?}").into());
        }
        local_chan.send_frame(WireFrame::with_payload(
            1,
            7,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-grant-revoke".to_string(),
                kind: LocalCommandKind::RevokeGrant as i32,
                argument: "gr-local-1".to_string(),
                payload: Vec::new(),
                limit: 0,
            }),
        ))?;
        let g2 = local_chan.recv_frame()?;
        if !matches!(g2.payload, Some(WirePayload::LocalResponse(ref r)) if !r.ok && r.error_code == "GRDR-DAEM-0004")
        {
            return Err(format!("revocation accepted without approval: {g2:?}").into());
        }

        // QueryHistory returns real JSON rows with domain-hashed session IDs (no raw cleartext).
        local_chan.send_frame(WireFrame::with_payload(
            1,
            9,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-hist-1".to_string(),
                kind: LocalCommandKind::QueryHistory as i32,
                argument: "sess-e2e".to_string(),
                payload: Vec::new(),
                limit: 10,
            }),
        ))?;
        let hist_reply = local_chan.recv_frame()?;
        let Some(WirePayload::LocalResponse(hresp)) = hist_reply.payload else {
            return Err("expected LocalResponse for QueryHistory".into());
        };
        let hist_items = decode_history_entries_json(&hresp.payload)?;
        if !hresp.ok
            || !hresp.message.starts_with("history_entries:")
            || hist_items.is_empty()
            || hist_items
                .iter()
                .any(|item| item.session_id == "sess-e2e" || item.payload_utf8.contains("alice"))
        {
            return Err(format!("unexpected history response/P8 leak: {hresp:?}").into());
        }
        // An unsigned IssueGrant must fail closed whatever executable the caller runs.
        let unsigned_grant = Grant {
            grant_id: "gr-unsigned".to_string(),
            rule_id: "essentials.credential-read".to_string(),
            session_id: "sess-e2e".to_string(),
            device_id: grant.device_id.clone(),
            action_class: ActionClass::FileRead,
            target_pattern: "/home/user/.ssh/id_rsa".to_string(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G2,
            granted_at: now_ts,
            expires_at: now_ts
                .checked_add(jiff::SignedDuration::from_secs(300))
                .ok(),
            remaining_uses: Some(1),
            note: "attempt unsigned grant".to_string(),
            key_id: None,
            signature: None,
        };
        local_chan.send_frame(WireFrame::with_payload(
            1,
            10,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-grant-unsigned".to_string(),
                kind: LocalCommandKind::IssueGrant as i32,
                argument: String::new(),
                payload: encode_grant_json(&unsigned_grant)?,
                limit: 0,
            }),
        ))?;
        let unsigned_reply = local_chan.recv_frame()?;
        if !matches!(
            unsigned_reply.payload,
            Some(WirePayload::LocalResponse(ref r)) if !r.ok && r.error_code == "GRDR-DAEM-0004"
        ) {
            return Err(format!("unsigned IssueGrant must fail closed: {unsigned_reply:?}").into());
        }

        local_chan.send_frame(WireFrame::with_payload(
            1,
            11,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-reload-1".to_string(),
                kind: LocalCommandKind::Reload as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            }),
        ))?;
        let reload_reply = local_chan.recv_frame()?;
        if !matches!(
            reload_reply.payload,
            Some(WirePayload::LocalResponse(ref r)) if !r.ok && r.error_code == "GRDR-DAEM-0004"
        ) {
            return Err(format!("Reload accepted without approval: {reload_reply:?}").into());
        }

        // Live rule mode narrowing, Status rules/grants projection, ConfigChange Once grant widening,
        // locked refusal, malformed Reload rejection, and join-team confirmation over live OS IPC.
        local_chan.send_frame(WireFrame::with_payload(
            1,
            12,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-narrow-1".to_string(),
                kind: LocalCommandKind::SetRuleMode as i32,
                argument: String::new(),
                payload: SetRuleModeFrame::request_payload(
                    "essentials.secret-exfil-egress",
                    "block",
                ),
                limit: 0,
            }),
        ))?;
        let narrow_reply = local_chan.recv_frame()?;
        if !matches!(
            narrow_reply.payload,
            Some(WirePayload::LocalResponse(ref r)) if r.ok && r.message == "mode-updated"
        ) {
            return Err(format!("live narrowing failed: {narrow_reply:?}").into());
        }

        local_chan.send_frame(WireFrame::with_payload(
            1,
            13,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-status-rules".to_string(),
                kind: LocalCommandKind::Status as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            }),
        ))?;
        let st_rules_reply = local_chan.recv_frame()?;
        let Some(WirePayload::LocalResponse(st_rules_resp)) = st_rules_reply.payload else {
            return Err("expected LocalResponse for Status rules".into());
        };
        let st_json: serde_json::Value = serde_json::from_slice(&st_rules_resp.payload)?;
        let has_narrowed = st_json
            .get("rules")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|r| {
                    r.get("id").and_then(serde_json::Value::as_str)
                        == Some("essentials.secret-exfil-egress")
                        && r.get("mode").and_then(serde_json::Value::as_str) == Some("block")
                        && r.get("floor_mode").and_then(serde_json::Value::as_str) == Some("watch")
                        && r.get("locked").and_then(serde_json::Value::as_bool) == Some(false)
                })
            });
        if !has_narrowed {
            return Err(format!("Status rules did not reflect narrowed mode: {st_json:?}").into());
        }

        local_chan.send_frame(WireFrame::with_payload(
            1,
            14,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-widen-locked".to_string(),
                kind: LocalCommandKind::SetRuleMode as i32,
                argument: String::new(),
                payload: SetRuleModeFrame::request_payload(
                    "essentials.agent-control-files",
                    "watch",
                ),
                limit: 0,
            }),
        ))?;
        let locked_widen = local_chan.recv_frame()?;
        if !matches!(
            locked_widen.payload,
            Some(WirePayload::LocalResponse(ref r)) if !r.ok && r.error_code == "GRDR-DAEM-0004"
        ) {
            return Err(format!("locked rule widening must fail closed: {locked_widen:?}").into());
        }

        local_chan.send_frame(WireFrame::with_payload(
            1,
            15,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-widen-nogrant".to_string(),
                kind: LocalCommandKind::SetRuleMode as i32,
                argument: String::new(),
                payload: SetRuleModeFrame::request_payload(
                    "essentials.secret-exfil-egress",
                    "watch",
                ),
                limit: 0,
            }),
        ))?;
        let no_grant_widen = local_chan.recv_frame()?;
        if !matches!(
            no_grant_widen.payload,
            Some(WirePayload::LocalResponse(ref r)) if !r.ok && r.error_code == "GRDR-DAEM-0004"
        ) {
            return Err(
                format!("unlocked widening without grant must fail: {no_grant_widen:?}").into(),
            );
        }

        let mut cfg_grant = Grant {
            grant_id: "gr-cfg-live-1".to_string(),
            rule_id: "essentials.secret-exfil-egress".to_string(),
            session_id: "cli".to_string(),
            device_id: grant.device_id.clone(),
            action_class: ActionClass::ConfigChange,
            target_pattern: SetRuleModeFrame::approval_target(
                "essentials.secret-exfil-egress",
                "watch",
            ),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G2,
            granted_at: now_ts,
            expires_at: now_ts
                .checked_add(jiff::SignedDuration::from_secs(300))
                .ok(),
            remaining_uses: Some(1),
            note: "live config change step-up".to_string(),
            key_id: None,
            signature: None,
        };
        grant_signer.sign_grant(&mut cfg_grant)?;
        local_chan.send_frame(WireFrame::with_payload(
            1,
            16,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-cfg-grant".to_string(),
                kind: LocalCommandKind::IssueGrant as i32,
                argument: String::new(),
                payload: encode_grant_json(&cfg_grant)?,
                limit: 0,
            }),
        ))?;
        let cfg_grant_reply = local_chan.recv_frame()?;
        if !matches!(
            cfg_grant_reply.payload,
            Some(WirePayload::LocalResponse(ref r)) if r.ok
        ) {
            return Err(format!("ConfigChange IssueGrant failed: {cfg_grant_reply:?}").into());
        }

        local_chan.send_frame(WireFrame::with_payload(
            1,
            17,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-widen-with-grant".to_string(),
                kind: LocalCommandKind::SetRuleMode as i32,
                argument: String::new(),
                payload: SetRuleModeFrame::request_payload(
                    "essentials.secret-exfil-egress",
                    "watch",
                ),
                limit: 0,
            }),
        ))?;
        let widen_ok_reply = local_chan.recv_frame()?;
        if !matches!(
            widen_ok_reply.payload,
            Some(WirePayload::LocalResponse(ref r)) if r.ok && r.message == "mode-updated"
        ) {
            return Err(format!("ConfigChange grant widening failed: {widen_ok_reply:?}").into());
        }

        local_chan.send_frame(WireFrame::with_payload(
            1,
            18,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-reload-bad".to_string(),
                kind: LocalCommandKind::Reload as i32,
                argument: "bogus-reload-arg".to_string(),
                payload: Vec::new(),
                limit: 0,
            }),
        ))?;
        let bad_reload = local_chan.recv_frame()?;
        if !matches!(
            bad_reload.payload,
            Some(WirePayload::LocalResponse(ref r)) if !r.ok && r.error_code == "GRDR-DAEM-0004"
        ) {
            return Err(format!("malformed Reload must fail closed: {bad_reload:?}").into());
        }

        local_chan.send_frame(WireFrame::with_payload(
            1,
            19,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-jointeam-g0".to_string(),
                kind: LocalCommandKind::Reload as i32,
                argument: r#"{"summary":"join-team org-1","challenge_nonce":"c1","action_digest":"a1","grade":"G0"}"#.to_string(),
                payload: Vec::new(),
                limit: 0,
            }),
        ))?;
        let jt_g0 = local_chan.recv_frame()?;
        if !matches!(
            jt_g0.payload,
            Some(WirePayload::LocalResponse(ref r)) if !r.ok && r.error_code == "GRDR-DAEM-0004"
        ) {
            return Err(format!("G0 join-team must fail closed: {jt_g0:?}").into());
        }

        local_chan.send_frame(WireFrame::with_payload(
            1,
            20,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "local-jointeam-g1".to_string(),
                kind: LocalCommandKind::Reload as i32,
                argument: r#"{"summary":"join-team org-1","challenge_nonce":"c1","action_digest":"a1","grade":"G1"}"#.to_string(),
                payload: Vec::new(),
                limit: 0,
            }),
        ))?;
        let jt_g1 = local_chan.recv_frame()?;
        if !matches!(
            jt_g1.payload,
            Some(WirePayload::LocalResponse(ref r)) if !r.ok && r.error_code == "GRDR-DAEM-0004"
        ) {
            return Err(format!("unsigned G1 join-team confirmation accepted: {jt_g1:?}").into());
        }
    }
    drop(local_chan);

    // 3. Verify read-only self-test leaves initialized data-dir untouched and monotonic epoch > 0.
    let store = LocalStore::open(data_dir.join("snapshot-store"))?;
    let epoch_before = store.current_epoch()?;
    let ro_out = Command::new(&daemon_exe)
        .args(["--self-test", "--data-dir"])
        .arg(&data_dir)
        .args(["--state-dir"])
        .arg(&state_dir)
        .output()?;
    if !ro_out.status.success() {
        return Err(format!(
            "read-only --self-test on live dir failed: {}",
            String::from_utf8_lossy(&ro_out.stderr)
        )
        .into());
    }
    if store.current_epoch()? != epoch_before {
        return Err("read-only --self-test mutated store.epoch".into());
    }
    if !state_dir.join("floor.bin").is_file()
        || !state_dir.join("floor.pub").is_file()
        || !data_dir.join("recorder.db").is_file()
        || !state_dir.join("audit.checkpoint").is_file()
    {
        return Err("expected floor.bin, floor.pub, recorder.db, and audit.checkpoint".into());
    }

    // 4. Live grdr-hook subprocess check against running grdr-daemon.
    let mut hcmd = Command::new(&hook_exe)
        .args(["--agent", "claude-code", "--state-dir"])
        .arg(&state_dir)
        .args(["--socket", &decide_ep])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = hcmd.stdin.take() {
        stdin.write_all(
            br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /etc"},"session_id":"hook-e2e"}"#,
        )?;
    }
    let out = hcmd.wait_with_output()?;
    // Claude Code declares block_signal: reply, so denials return exit 0 with a deny JSON reply.
    let stdout = String::from_utf8_lossy(&out.stdout);
    if out.status.code() != Some(0) {
        return Err(format!(
            "expected live grdr-hook exit 0 with deny reply, got {:?}: {stdout}",
            out.status.code()
        )
        .into());
    }
    let reply: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("invalid grdr-hook JSON reply ({e}): {stdout}"))?;
    let decision = reply
        .get("hookSpecificOutput")
        .and_then(|v| v.get("permissionDecision"))
        .and_then(serde_json::Value::as_str);
    if decision != Some("deny") {
        return Err(
            format!("expected permissionDecision=deny from live grdr-hook, got {reply}").into(),
        );
    }
    if out.stderr.is_empty() {
        return Err("expected live grdr-hook denial reason on stderr".into());
    }

    drop(_daemon);

    // 5. Verify overload floor fallback AND SetKillSwitch precedence under overload when engine is absent.
    let (ov_decide, ov_local, ov_ingest) =
        test_endpoints(&root, std::process::id().saturating_add(100_000));
    let ov_root = root.join("overload");
    let ov_stderr_log = root.join("daemon-ov.stderr");
    let mut _ov_daemon = ChildGuard(
        Command::new(&daemon_exe)
            .args(["--profile", "user", "--data-dir"])
            .arg(ov_root.join("data"))
            .args(["--state-dir"])
            .arg(ov_root.join("state"))
            .args(["--decide-endpoint", &ov_decide])
            .args(["--local-endpoint", &ov_local])
            .args(["--sensor-ingest-endpoint", &ov_ingest])
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&ov_stderr_log)?))
            .spawn()?,
    );
    let mut ov_chan = connect_and_open_for_daemon(
        &endpoint_to_addr(&ov_decide),
        EndpointServiceKind::Decide,
        Some((&mut _ov_daemon.0, Some(&ov_stderr_log))),
    )?;
    ov_chan.send_frame(WireFrame::with_payload(
        1,
        1,
        WirePayload::DecideRequest(DecideRequestFrame {
            request_id: "ov-decide-1".to_string(),
            hook_seq: 1,
            agent: "claude-code".to_string(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::Exec as i32,
            session_id: "sess-ov".to_string(),
            target: "git commit --no-verify".to_string(),
            summary: "Bash".to_string(),
            command_line: "git commit --no-verify".to_string(),
            cwd: "/".to_string(),
            sha256: String::new(),
            emitted_mono_ms: 10,
            tool_name: "Bash".to_string(),
            raw_payload: Vec::new(),
            ..Default::default()
        }),
    ))?;
    let _ack = ov_chan.recv_frame()?;
    let ov_reply = ov_chan.recv_frame()?;
    let Some(WirePayload::DecideVerdict(ov_verdict)) = ov_reply.payload else {
        return Err("expected overload DecideVerdict".into());
    };
    if ov_verdict.verdict != WireVerdict::Block as i32
        || !ov_verdict.floor_fallback
        || ov_verdict.degraded_reason != "overload"
        || !ov_verdict.audit_fsynced
    {
        return Err(format!("unexpected overload verdict: {ov_verdict:?}").into());
    }

    if !under_agent {
        let mut ov_local_chan = connect_and_open_for_daemon(
            &endpoint_to_addr(&ov_local),
            EndpointServiceKind::Local,
            Some((&mut _ov_daemon.0, Some(&ov_stderr_log))),
        )?;
        ov_local_chan.send_frame(WireFrame::with_payload(
            1,
            1,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "ov-ks-on".to_string(),
                kind: LocalCommandKind::SetKillSwitch as i32,
                argument: "emergency freeze".to_string(),
                payload: Vec::new(),
                limit: 0,
            }),
        ))?;
        let freeze_response = ov_local_chan.recv_frame()?;
        if !matches!(freeze_response.payload, Some(WirePayload::LocalResponse(ref r)) if !r.ok && r.error_code == "GRDR-DAEM-0004")
        {
            return Err(format!("unapproved freeze accepted: {freeze_response:?}").into());
        }

        ov_chan.send_frame(WireFrame::with_payload(
            1,
            2,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "ov-decide-ks".to_string(),
                hook_seq: 2,
                agent: "claude-code".to_string(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::Exec as i32,
                session_id: "sess-ov".to_string(),
                target: "git status".to_string(),
                summary: "Bash".to_string(),
                command_line: "git status".to_string(),
                cwd: "/".to_string(),
                sha256: String::new(),
                emitted_mono_ms: 20,
                tool_name: "Bash".to_string(),
                raw_payload: Vec::new(),
                ..Default::default()
            }),
        ))?;
        let _ack2 = ov_chan.recv_frame()?;
        let ks_reply = ov_chan.recv_frame()?;
        let Some(WirePayload::DecideVerdict(ks_verdict)) = ks_reply.payload else {
            return Err("expected kill-switch DecideVerdict".into());
        };
        if ks_verdict.rule_id == "system.kill-switch" {
            return Err(format!("unapproved freeze changed state: {ks_verdict:?}").into());
        }
        drop(ov_local_chan);
    }
    drop(ov_chan);
    drop(_ov_daemon);

    Ok(())
}

#[cfg(windows)]
fn is_windows_tpm_not_ready_fail_closed(
    local_ep: &str,
    daemon: &mut Child,
    stderr_log: &std::path::Path,
) -> Result<bool, Box<dyn Error>> {
    if daemon.try_wait()?.is_some() {
        return Ok(false);
    }
    let (doc, health) = query_status_json_and_health(local_ep, 1)?;
    let err_code = doc
        .get("updater_journal_key_error")
        .and_then(serde_json::Value::as_str);
    let key_is_null = doc
        .get("updater_journal_key")
        .is_some_and(serde_json::Value::is_null);
    let stderr_has_not_ready = read_log_tail(stderr_log)
        .to_ascii_lowercase()
        .contains("0x80090030");
    Ok(!health.updater_alive
        && err_code == Some("GRDR-UPDATER-0021")
        && key_is_null
        && stderr_has_not_ready)
}

#[cfg(not(windows))]
fn is_windows_tpm_not_ready_fail_closed(
    _local_ep: &str,
    _daemon: &mut Child,
    _stderr_log: &std::path::Path,
) -> Result<bool, Box<dyn Error>> {
    Ok(false)
}

#[test]
fn local_update_status_and_handover_flag_fail_closed() {
    let res = run_local_update_status_and_handover_checks();
    assert!(res.is_ok(), "{res:?}");
}

fn run_local_update_status_and_handover_checks() -> Result<(), Box<dyn Error>> {
    let _turn = staged_engine_turn();
    // Serialize host TPM probes with daemon_surfaces_updater_start_error_in_status_and_keeps_running.
    let _tpm_lock = HOST_TPM_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let root = RunRoot::create()?;
    let data_dir = root.path.join("data");
    let state_dir = root.path.join("state");
    let bin_root = staged_bin_dir(root.id);
    let _ = std::fs::remove_dir_all(&bin_root);
    let _bin_guard = TempDirGuard::new(bin_root.clone());
    let updater_src = built_sibling_exe("grdr-updater")?;
    let staged_updater = stage_trusted_test_bin(&bin_root, &updater_src)?;
    let handover_out = Command::new(env!("CARGO_BIN_EXE_grdr-daemon"))
        .args(["--handover", "--profile", "user", "--data-dir"])
        .arg(&data_dir)
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--updater-bin")
        .arg(&staged_updater)
        .env("GRDR_UPDATE_AUTHORITY", "self")
        .output()?;
    if handover_out.status.success() {
        return Err("expected --handover without active marker to fail closed".into());
    }

    let (decide, local, ingest) = root.endpoints(1);
    let stderr_log = root.path.join("daemon-update.stderr");
    let mut _daemon = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_grdr-daemon"))
            .args(["--profile", "user", "--data-dir"])
            .arg(&data_dir)
            .arg("--state-dir")
            .arg(&state_dir)
            .args(["--decide-endpoint", &decide, "--local-endpoint", &local])
            .args(["--sensor-ingest-endpoint", &ingest])
            .arg("--updater-bin")
            .arg(&staged_updater)
            .env("GRDR_UPDATE_AUTHORITY", "self")
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&stderr_log)?))
            .spawn()?,
    );

    let local_addr = endpoint_to_addr(&local);
    let _link =
        connect_with_retry_for_daemon(&local_addr, Some((&mut _daemon.0, Some(&stderr_log))))?;
    let (status_json, _) = query_status_json_and_health_for_daemon(
        &local,
        1,
        Some((&mut _daemon.0, Some(&stderr_log))),
    )?;
    if status_json.get("update_authority").and_then(|v| v.as_str()) != Some("self") {
        return Err(format!("expected self update_authority in Status: {status_json}").into());
    }
    if status_json
        .get("update_missing_root_reason")
        .and_then(|v| v.as_str())
        .is_none_or(str::is_empty)
    {
        return Err(format!(
            "expected non-empty update_missing_root_reason in Status: {status_json}"
        )
        .into());
    }

    if let Err(err) = wait_for_updater_alive_for_daemon(&local, &mut _daemon.0, &stderr_log) {
        if is_windows_tpm_not_ready_fail_closed(&local, &mut _daemon.0, &stderr_log)? {
            return Ok(());
        }
        return Err(err);
    }
    let mut lchan = connect_and_open_for_daemon(
        &local_addr,
        EndpointServiceKind::Local,
        Some((&mut _daemon.0, Some(&stderr_log))),
    )?;
    lchan.send_frame(WireFrame::with_payload(
        1,
        2,
        WirePayload::LocalRequest(LocalRequestFrame {
            request_id: "update-status-probe".to_string(),
            kind: LocalCommandKind::UpdateStatus as i32,
            argument: String::new(),
            payload: Vec::new(),
            limit: 0,
        }),
    ))?;
    let Some(WirePayload::LocalResponse(resp)) = lchan.recv_frame()?.payload else {
        return Err("expected LocalResponse for UpdateStatus".into());
    };
    if !resp.ok {
        return Err(format!("UpdateStatus must remain readable: {resp:?}").into());
    }
    let action_res: grdr_wire::update_ipc::UpdateActionResult =
        serde_json::from_slice(&resp.payload)?;
    if action_res.handover_scheduled {
        return Err(
            format!("baseline start must never schedule binary handover: {action_res:?}").into(),
        );
    }
    let snapshot = action_res.status;
    if snapshot.authority != grdr_model::UpdateAuthority::SelfManaged {
        return Err(format!("unexpected authority in UpdateStatus: {snapshot:?}").into());
    }
    if snapshot.active_slot.as_deref() != Some("slot_a") || snapshot.active_binary_path.is_some() {
        return Err(format!(
            "expected initial unpopulated slot_a snapshot without fake slot binary: {snapshot:?}; stderr:\n{}",
            read_log_tail(&stderr_log)
        )
        .into());
    }
    if snapshot
        .missing_root_reason
        .as_deref()
        .is_none_or(str::is_empty)
    {
        return Err(
            format!("expected missing_root_reason in UpdateStatusSnapshot: {snapshot:?}").into(),
        );
    }
    if let Ok(daemon_exe) = std::env::current_exe()
        && let Some(grdr) = daemon_exe
            .parent()
            .and_then(|d| d.parent())
            .map(|bin| bin.join(format!("grdr{}", std::env::consts::EXE_SUFFIX)))
            .filter(|bin| bin.is_file())
    {
        let out = Command::new(&grdr)
            .args(["update", "status", "--profile", "user", "--json"])
            .env("GRDR_LOCAL_ENDPOINT", &local)
            .env("GRDR_UPDATE_AUTHORITY", "self")
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "`grdr update status --json` failed ({}): stdout={}, stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        let env_json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        if env_json.get("type").and_then(serde_json::Value::as_str) != Some("update.status")
            || env_json
                .pointer("/data/missing_root_reason")
                .and_then(serde_json::Value::as_str)
                .is_none_or(str::is_empty)
        {
            return Err(format!("`grdr update status --json` unexpected reply: {env_json}").into());
        }
    }
    Ok(())
}

fn note_unprivileged_test_caller(skipped: &str) {
    eprintln!(
        "precondition not met, {skipped} not exercised: the daemon classes this test process as \
         agent lineage (an agent ancestor, or an ancestor that exited so the chain never reaches \
         an OS root), so only the GRDR-DAEM-0004 refusal path is asserted. Run the tests from a \
         shell that is not started by an agent to cover the privileged path."
    );
}

/// Whether the daemon treats this test process as a privileged caller (its own lineage rule).
fn status_reports_privileged_caller(status_payload: &[u8]) -> Result<bool, Box<dyn Error>> {
    let doc: serde_json::Value = serde_json::from_slice(status_payload)?;
    doc.get("caller_privileged")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| "status reply lacks caller_privileged".into())
}

fn daemon_reports_privileged_caller(
    chan: &mut grdr_wire::peer_auth::AuthenticatedChannel<ProtoIpcStream<PlatformTestLink>>,
    seq: u64,
) -> Result<bool, Box<dyn Error>> {
    chan.send_frame(WireFrame::with_payload(
        1,
        seq,
        WirePayload::LocalRequest(LocalRequestFrame {
            request_id: "caller-privilege-probe".to_string(),
            kind: LocalCommandKind::Status as i32,
            argument: String::new(),
            payload: Vec::new(),
            limit: 0,
        }),
    ))?;
    let Some(WirePayload::LocalResponse(resp)) = chan.recv_frame()?.payload else {
        return Err("expected LocalResponse for Status".into());
    };
    status_reports_privileged_caller(&resp.payload)
}

fn connect_and_open(
    addr: &LocalEndpointAddress,
    service: EndpointServiceKind,
) -> Result<TestChannel, Box<dyn Error>> {
    connect_and_open_for_daemon(addr, service, None)
}

fn connect_and_open_for_daemon(
    addr: &LocalEndpointAddress,
    service: EndpointServiceKind,
    daemon: Option<(&mut Child, Option<&std::path::Path>)>,
) -> Result<TestChannel, Box<dyn Error>> {
    Ok(open_service_channel_for_daemon(addr, service, daemon)??)
}

fn open_service_channel(
    addr: &LocalEndpointAddress,
    service: EndpointServiceKind,
) -> Result<Result<TestChannel, Refusal>, Box<dyn Error>> {
    open_service_channel_for_daemon(addr, service, None)
}

fn open_service_channel_for_daemon(
    addr: &LocalEndpointAddress,
    service: EndpointServiceKind,
    daemon: Option<(&mut Child, Option<&std::path::Path>)>,
) -> Result<Result<TestChannel, Refusal>, Box<dyn Error>> {
    let pre_scm = probe_pre_scm();
    let link = connect_with_retry_for_daemon(addr, daemon)?;
    let (claims, connected_at, _hold) = read_server_claims(&link, &pre_scm)?;
    let mut nonce = [0u8; 32];
    grdr_wire::fill_random_bytes(&mut nonce)?;
    let res = open(
        ProtoIpcStream::with_timeouts(link, TEST_IPC_DEADLINE, TEST_IPC_DEADLINE),
        &claims,
        connected_at,
        &test_client_policy()?,
        HelloFrame {
            protocol_version: IPC_WIRE_VERSION,
            service: service as i32,
            profile: ChannelProfileKind::User as i32,
            client_nonce: nonce.to_vec(),
            pid: std::process::id(),
            capabilities: vec![format!("{service:?}")],
        },
        1_048_576,
    )
    .map(|(chan, _)| chan);
    Ok(res)
}

#[cfg(unix)]
fn unix_platform_kind() -> grdr_wire::endpoint::PlatformKind {
    if cfg!(target_os = "macos") {
        grdr_wire::endpoint::PlatformKind::MacOs
    } else {
        grdr_wire::endpoint::PlatformKind::Linux
    }
}

#[cfg(unix)]
fn unix_base_candidates(keys: &[&str]) -> Vec<PathBuf> {
    keys.iter()
        .filter_map(|key| std::env::var_os(key).filter(|raw| !raw.is_empty()))
        .map(PathBuf::from)
        .collect()
}

#[cfg(unix)]
fn pick_trusted_unix_dir(
    candidates: &[PathBuf],
    dir_name: &str,
    sample_sock_name: Option<&str>,
    platform: grdr_wire::endpoint::PlatformKind,
) -> Option<PathBuf> {
    for candidate in candidates {
        if !candidate.is_absolute() {
            continue;
        }
        let Ok(canon) = std::fs::canonicalize(candidate) else {
            continue;
        };
        if grdr_peer_os::fs_open::check_no_ancestor_symlinks(&canon).is_err() {
            continue;
        }
        let Ok(handle) = grdr_peer_os::fs_open::open_nofollow_dir(&canon) else {
            continue;
        };
        if grdr_peer_os::fs_open::verify_open_dir_trust(&handle, &canon, false).is_err() {
            continue;
        }
        let dir = canon.join(dir_name);
        if let Some(sock) = sample_sock_name
            && grdr_wire::endpoint::validate_unix_endpoint_path(&dir.join(sock), platform).is_err()
        {
            continue;
        }
        return Some(dir);
    }
    None
}

fn staged_bin_dir(pid: u32) -> PathBuf {
    #[cfg(unix)]
    {
        let candidates = unix_base_candidates(&["HOME", "XDG_RUNTIME_DIR"]);
        if let Some(dir) = pick_trusted_unix_dir(
            &candidates,
            &format!(".grdr-it-bin-{pid}"),
            None,
            unix_platform_kind(),
        ) {
            return dir;
        }
    }
    test_root_dir(pid).join("bin")
}

fn test_root_dir(pid: u32) -> PathBuf {
    #[cfg(unix)]
    {
        let candidates = unix_base_candidates(&["HOME", "XDG_RUNTIME_DIR"]);
        let dir_name = format!(".grdr-it-{pid}");
        let sample_sock = format!("s-{pid}.sock");
        if let Some(dir) = pick_trusted_unix_dir(
            &candidates,
            &dir_name,
            Some(&sample_sock),
            unix_platform_kind(),
        ) {
            return dir;
        }
    }
    #[cfg(windows)]
    {
        for key in ["LOCALAPPDATA", "USERPROFILE"] {
            if let Some(val) = std::env::var_os(key)
                && !val.is_empty()
            {
                return PathBuf::from(val).join(format!("grdr-daemon-live-{pid}"));
            }
        }
    }
    std::env::temp_dir().join(format!("grdr-daemon-live-{pid}"))
}

#[cfg(unix)]
#[test]
fn unix_test_dir_selection_skips_untrusted_and_sun_path_overflow_and_keeps_disk_for_bins() {
    use std::os::unix::fs::PermissionsExt as _;

    let base = test_root_dir(std::process::id().saturating_add(980_000));
    let _ = std::fs::remove_dir_all(&base);
    let _base_guard = TempDirGuard::new(base.clone());
    grdr_peer_os::fs_open::create_private_dir_all(&base).expect("base trusted dir");

    let untrusted = base.join("untrusted");
    std::fs::create_dir_all(&untrusted).expect("create untrusted dir");
    std::fs::set_permissions(&untrusted, std::fs::Permissions::from_mode(0o777))
        .expect("set world-writable mode");

    let short = base.join("a");
    let long = base.join("long_directory_prefix_for_unix_domain_socket_limit_0123456789abcdef0123456789abcdef0123456789abcdef");
    grdr_peer_os::fs_open::create_private_dir_all(&short).expect("short trusted dir");
    grdr_peer_os::fs_open::create_private_dir_all(&long).expect("long trusted dir");

    let platform = unix_platform_kind();
    let rel = PathBuf::from("relative");
    let picked_sock = pick_trusted_unix_dir(
        &[rel.clone(), untrusted.clone(), long.clone(), short.clone()],
        ".grdr-it-1",
        Some("s-1.sock"),
        platform,
    );
    assert_eq!(picked_sock, Some(short.join(".grdr-it-1")));

    let picked_bin = pick_trusted_unix_dir(
        &[rel, untrusted, long.clone(), short],
        ".grdr-it-bin-1",
        None,
        platform,
    );
    assert_eq!(picked_bin, Some(long.join(".grdr-it-bin-1")));
}

fn test_endpoints(root: &std::path::Path, pid: u32) -> (String, String, String) {
    if cfg!(windows) {
        (
            format!(r"\\.\pipe\grdr-it-decide-{pid}"),
            format!(r"\\.\pipe\grdr-it-local-{pid}"),
            format!(r"\\.\pipe\grdr-it-ingest-{pid}"),
        )
    } else {
        (
            root.join(format!("d-{pid}.sock")).display().to_string(),
            root.join(format!("l-{pid}.sock")).display().to_string(),
            root.join(format!("s-{pid}.sock")).display().to_string(),
        )
    }
}

fn endpoint_to_addr(raw: &str) -> LocalEndpointAddress {
    if cfg!(windows) {
        LocalEndpointAddress::WindowsPipe {
            pipe_name: raw.to_string(),
        }
    } else {
        LocalEndpointAddress::UnixSocket {
            path: PathBuf::from(raw),
        }
    }
}

#[cfg(windows)]
type PlatformTestLink = grdr_ipc_os::windows_pipe::WindowsNamedPipeLink;
#[cfg(unix)]
type PlatformTestLink = grdr_ipc_os::unix_domain::UnixDomainLink;
type TestChannel = grdr_wire::peer_auth::AuthenticatedChannel<ProtoIpcStream<PlatformTestLink>>;

#[cfg(unix)]
type TestHold = Option<grdr_peer_os::unix_peer::UnixPeerHold>;
#[cfg(not(unix))]
type TestHold = ();

#[cfg(windows)]
type TestPreScm = Vec<Option<grdr_peer_os::win_peer::ScmServiceProbe>>;
#[cfg(not(windows))]
#[derive(Default)]
struct TestPreScm {
    _private: (),
}

fn probe_pre_scm() -> TestPreScm {
    #[cfg(windows)]
    {
        let names = grdr_wire::windows_identity::declared_scm_probe_names().unwrap_or_default();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        grdr_peer_os::win_peer::probe_scm_services(&refs)
    }
    #[cfg(not(windows))]
    {
        TestPreScm::default()
    }
}

fn connect_with_retry_for_daemon(
    addr: &LocalEndpointAddress,
    mut daemon: Option<(&mut Child, Option<&std::path::Path>)>,
) -> Result<PlatformTestLink, Box<dyn Error>> {
    let connector = SystemConnector::default();
    let clock = SystemClock::new();
    let started = std::time::Instant::now();
    loop {
        let ts = FixedTimestampSource::new(clock.now_wall().unwrap_or(Timestamp::UNIX_EPOCH));
        let attempt = connector.connect(addr, IpcDeadline::from_millis_capped(2_000, 2_000), &ts);
        match attempt {
            Ok(link) => return Ok(link),
            Err(err) => {
                if let Some((ref mut proc_handle, log_path)) = daemon
                    && let Ok(Some(exit)) = proc_handle.try_wait()
                {
                    let tail = log_path.map(read_log_tail).unwrap_or_default();
                    return Err(format!(
                        "daemon exited early ({exit}) before IPC endpoint {addr:?} became ready; stderr:\n{tail}"
                    )
                    .into());
                }
                if started.elapsed() >= TEST_IPC_DEADLINE {
                    let tail = daemon
                        .and_then(|(_, log_path)| log_path.map(read_log_tail))
                        .unwrap_or_default();
                    if tail.is_empty() {
                        return Err(err.into());
                    }
                    return Err(format!("{err}; daemon stderr:\n{tail}").into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

#[test]
fn connect_with_retry_for_daemon_fails_fast_on_early_exit() {
    let root = RunRoot::create().expect("create isolated test root");
    let stderr_log = root.path.join("early-exit.stderr");
    let (_, local_ep, _) = root.endpoints(0);
    let mut daemon = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_grdr-daemon"))
            .args(["--profile", "protected", "--data-dir"])
            .arg(root.path.join("data"))
            .stdout(Stdio::null())
            .stderr(Stdio::from(
                std::fs::File::create(&stderr_log).expect("create stderr log"),
            ))
            .spawn()
            .expect("spawn failing daemon"),
    );
    let started = std::time::Instant::now();
    let err = connect_with_retry_for_daemon(
        &endpoint_to_addr(&local_ep),
        Some((&mut daemon.0, Some(&stderr_log))),
    )
    .expect_err("early-exiting daemon must fail connect_with_retry_for_daemon");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "expected fast exit detection before TEST_IPC_DEADLINE, took {:?}",
        started.elapsed()
    );
    let msg = err.to_string();
    assert!(
        msg.contains("daemon exited early") && !msg.contains("No such file or directory"),
        "expected early-exit message with stderr, got: {msg}"
    );
}

fn read_server_claims(
    link: &PlatformTestLink,
    pre: &TestPreScm,
) -> Result<(OsPeerClaims, u64, TestHold), Box<dyn Error>> {
    #[cfg(windows)]
    {
        let connected_at = grdr_peer_os::win_peer::current_filetime_100ns();
        let names = grdr_wire::windows_identity::declared_scm_probe_names()?;
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let claims = grdr_peer_os::win_peer::read_windows_pipe_server(
            link.borrowed_handle(),
            Profile::User,
            &refs,
            pre,
        )?;
        Ok((OsPeerClaims::Windows(claims), connected_at, ()))
    }
    #[cfg(unix)]
    {
        let _ = pre;
        let clock = SystemClock::new();
        let stamp = grdr_peer_os::unix_peer::UnixConnectStamp {
            boot_uptime_ms: clock
                .boot_uptime()
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            wall_unix_us: clock
                .now_wall()
                .ok()
                .and_then(|t| u64::try_from(t.as_microsecond()).ok())
                .unwrap_or(0),
        };
        let hold = grdr_peer_os::unix_peer::read_unix_socket_peer(link.borrowed_fd(), stamp)?;
        let claims = hold.claims.clone();
        Ok((OsPeerClaims::Unix(claims), stamp.for_platform(), Some(hold)))
    }
}

fn test_client_policy() -> Result<ClientIdentityPolicy, Box<dyn Error>> {
    let uid = grdr_peer_os::unix_peer::current_effective_ids().map_or(u32::MAX, |ids| ids.0);
    #[cfg(windows)]
    let expected_windows_sids = vec![grdr_peer_os::win_peer::current_process_sid()?];
    #[cfg(not(windows))]
    let expected_windows_sids = Vec::new();
    Ok(ClientIdentityPolicy {
        profile: Profile::User,
        allowed_server_uids: vec![uid, 0],
        expected_windows_sids,
        minimum_integrity_rid: 0x2000,
        require_start_time_before_connect: true,
        require_kernel_peer_token: true,
    })
}

#[test]
fn daemon_surfaces_updater_start_error_in_status_and_keeps_running() {
    let updater_src = built_sibling_exe("grdr-updater").expect("grdr-updater binary");
    let _tpm_lock = HOST_TPM_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let pid = std::process::id().saturating_add(900_000);
    let root = test_root_dir(pid);
    let _ = std::fs::remove_dir_all(&root);
    let _root_guard = TempDirGuard::new(root.clone());
    let updater_exe =
        stage_trusted_test_bin(&root.join("bin"), &updater_src).expect("stage updater");
    let state_dir = root.join("state");
    let _updater_guard = UpdaterStateGuard::new(updater_exe.clone(), &state_dir);
    let slots_dir = state_dir.join(grdr_wire::data_dirs::UPDATER_STATE_LEAF);
    std::fs::create_dir_all(&slots_dir).expect("create slots dir");
    // Planting an unverified journal without a key forces GRDR-UPDATER-0014 on worker start.
    std::fs::write(slots_dir.join("slots.journal.json"), b"{}\n").expect("seed journal");

    let (decide_ep, local_ep, ingest_ep) = test_endpoints(&root, pid);
    let _daemon = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_grdr-daemon"))
            .args(["--profile", "user", "--data-dir"])
            .arg(root.join("data"))
            .args(["--state-dir"])
            .arg(&state_dir)
            .args(["--decide-endpoint", &decide_ep])
            .args(["--local-endpoint", &local_ep])
            .args(["--sensor-ingest-endpoint", &ingest_ep])
            .args(["--updater-bin"])
            .arg(&updater_exe)
            .env_remove("GRDR_TEST_JOURNAL_KEY_STORE")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn daemon"),
    );

    let (doc, health) = query_status_json_and_health(&local_ep, 1).expect("status reply");
    assert!(!health.updater_alive);
    assert!(doc.get("updater_journal_key").is_some_and(|v| v.is_null()));
    let err_code = doc
        .get("updater_journal_key_error")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert!(
        err_code == "GRDR-UPDATER-0014" || err_code == "GRDR-UPDATER-0021",
        "expected updater start error code, got {doc:?}"
    );
}

#[test]
fn sibling_build_cache_rebuilds_once_even_when_stale_file_exists_and_synchronizes_concurrent_callers()
 {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let run = RunRoot::create().expect("run root");
    let stale_exe = run
        .path
        .join(format!("grdr-updater{}", std::env::consts::EXE_SUFFIX));
    std::fs::write(&stale_exe, b"stale-binary").expect("seed stale sibling binary");
    assert!(stale_exe.is_file());

    let cache = Arc::new(SiblingBuildCache::default());
    let updater_builds = Arc::new(AtomicUsize::new(0));
    let uplink_builds = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(std::sync::Barrier::new(4));

    std::thread::scope(|scope| {
        let mut updater_threads = Vec::new();
        for _ in 0..4 {
            let cache = Arc::clone(&cache);
            let builds = Arc::clone(&updater_builds);
            let gate = Arc::clone(&gate);
            let stale_exe = stale_exe.clone();
            updater_threads.push(scope.spawn(move || {
                gate.wait();
                cache.get_or_build("grdr-updater", || {
                    builds.fetch_add(1, Ordering::SeqCst);
                    std::fs::write(&stale_exe, b"fresh-binary")
                        .map_err(|err| format!("write fresh binary: {err}"))?;
                    Ok(stale_exe.clone())
                })
            }));
        }

        let cache_uplink = Arc::clone(&cache);
        let builds_uplink = Arc::clone(&uplink_builds);
        let uplink_path = run
            .path
            .join(format!("grdr-uplink{}", std::env::consts::EXE_SUFFIX));
        let uplink_thread = scope.spawn(move || {
            cache_uplink.get_or_build("grdr-uplink", || {
                builds_uplink.fetch_add(1, Ordering::SeqCst);
                Ok(uplink_path)
            })
        });

        for handle in updater_threads {
            let res = handle.join().expect("join updater thread");
            assert_eq!(res.expect("updater build result"), stale_exe);
        }
        assert!(uplink_thread.join().expect("join uplink thread").is_ok());
    });

    assert_eq!(updater_builds.load(Ordering::SeqCst), 1);
    assert_eq!(uplink_builds.load(Ordering::SeqCst), 1);
    assert_eq!(
        std::fs::read(&stale_exe).expect("read rebuilt sibling"),
        b"fresh-binary"
    );

    let cached = cache
        .get_or_build("grdr-updater", || {
            updater_builds.fetch_add(1, Ordering::SeqCst);
            Ok(stale_exe.clone())
        })
        .expect("cached sibling build");
    assert_eq!(cached, stale_exe);
    assert_eq!(updater_builds.load(Ordering::SeqCst), 1);

    let failed = cache.get_or_build("grdr-broken", || Err("compile error".to_string()));
    assert_eq!(failed.expect_err("propagates failure"), "compile error");
}

#[test]
fn resolve_sibling_build_plan_computes_target_dir_and_profile_from_bin_dir() {
    let run = RunRoot::create().expect("run root");
    let pool = run.path.join("pool-p0");
    let other_pool = run.path.join("other-pool");
    let debug_bin_dir = pool.join("debug");
    let release_bin_dir = pool.join("release");
    let custom_bin_dir = pool.join("ci-fast");
    let triple_bin_dir = pool.join("x86_64-unknown-linux-gnu").join("release");
    std::fs::create_dir_all(&debug_bin_dir).expect("debug dir");
    std::fs::create_dir_all(&other_pool).expect("other pool dir");

    let daemon_debug = debug_bin_dir.join(format!("grdr-daemon{}", std::env::consts::EXE_SUFFIX));
    let expected_updater =
        debug_bin_dir.join(format!("grdr-updater{}", std::env::consts::EXE_SUFFIX));

    let plan_unset = resolve_sibling_build_plan(&daemon_debug, "grdr-updater", None, None)
        .expect("plan with unset CARGO_TARGET_DIR");
    assert_eq!(plan_unset.exe, expected_updater);
    assert_eq!(plan_unset.target_dir.as_deref(), Some(pool.as_path()));
    assert_eq!(plan_unset.target_triple, None);
    assert_eq!(plan_unset.profile, SiblingCargoProfile::Dev);
    let args_unset = sibling_cargo_args(
        &plan_unset,
        "grdr-updater",
        &["test-journal-key-store"],
        true,
    );
    assert!(args_unset.windows(2).any(|w| {
        w.first().is_some_and(|flag| flag == "--target-dir")
            && w.get(1).is_some_and(|dir| Path::new(dir) == pool)
    }));
    assert!(args_unset.windows(2).any(|w| {
        w.first().is_some_and(|flag| flag == "--features")
            && w.get(1)
                .is_some_and(|feat| feat == "test-journal-key-store")
    }));

    let plan_mismatch = resolve_sibling_build_plan(
        &daemon_debug,
        "grdr-updater",
        Some(other_pool.as_os_str()),
        None,
    )
    .expect("plan with mismatched CARGO_TARGET_DIR");
    assert_eq!(plan_mismatch.target_dir.as_deref(), Some(pool.as_path()));

    let plan_match =
        resolve_sibling_build_plan(&daemon_debug, "grdr-updater", Some(pool.as_os_str()), None)
            .expect("plan with matching CARGO_TARGET_DIR");
    assert_eq!(plan_match.target_dir, None);

    let daemon_release =
        release_bin_dir.join(format!("grdr-daemon{}", std::env::consts::EXE_SUFFIX));
    let plan_release =
        resolve_sibling_build_plan(&daemon_release, "grdr-uplink", Some(pool.as_os_str()), None)
            .expect("release plan");
    assert_eq!(plan_release.profile, SiblingCargoProfile::Release);
    assert!(
        sibling_cargo_args(&plan_release, "grdr-uplink", &[], false)
            .iter()
            .any(|arg| arg == "--release")
    );

    let daemon_custom = custom_bin_dir.join(format!("grdr-daemon{}", std::env::consts::EXE_SUFFIX));
    let plan_custom =
        resolve_sibling_build_plan(&daemon_custom, "grdr-uplink", Some(pool.as_os_str()), None)
            .expect("custom profile plan");
    assert_eq!(
        plan_custom.profile,
        SiblingCargoProfile::Custom("ci-fast".to_owned())
    );
    assert!(
        sibling_cargo_args(&plan_custom, "grdr-uplink", &[], false)
            .windows(2)
            .any(|w| {
                w.first().is_some_and(|flag| flag == "--profile")
                    && w.get(1).is_some_and(|name| name == "ci-fast")
            })
    );

    let daemon_triple = triple_bin_dir.join(format!("grdr-daemon{}", std::env::consts::EXE_SUFFIX));
    let plan_triple =
        resolve_sibling_build_plan(&daemon_triple, "grdr-uplink", Some(pool.as_os_str()), None)
            .expect("triple plan");
    assert_eq!(plan_triple.target_dir, None);
    assert_eq!(
        plan_triple.target_triple.as_deref(),
        Some("x86_64-unknown-linux-gnu")
    );
    assert_eq!(plan_triple.profile, SiblingCargoProfile::Release);
}

#[test]
fn defaults_override_changes_daemon_startup_profile() -> Result<(), Box<dyn Error>> {
    let daemon_exe = env!("CARGO_BIN_EXE_grdr-daemon");
    let root = std::env::temp_dir().join(format!(
        "daemon-defaults-override-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root)?;

    let user_override = root.join("user-defaults.toml");
    std::fs::write(&user_override, "[install]\nprofile = \"user\"\n")?;
    let user_out = Command::new(daemon_exe)
        .args(["--self-test"])
        .env("GRDR_DEFAULTS_FILE", &user_override)
        .output()?;
    if !user_out.status.success() {
        let _ = std::fs::remove_dir_all(&root);
        return Err(format!(
            "user profile override --self-test failed: {}",
            String::from_utf8_lossy(&user_out.stderr)
        )
        .into());
    }

    let state_dir = root.join("state");
    std::fs::create_dir_all(&state_dir)?;
    std::fs::write(
        state_dir.join("install.toml"),
        "[install]\nprofile = \"protected\"\n",
    )?;
    let protected_out = Command::new(daemon_exe)
        .args(["--self-test", "--state-dir"])
        .arg(&state_dir)
        .output()?;
    let stderr = String::from_utf8_lossy(&protected_out.stderr);
    let _ = std::fs::remove_dir_all(&root);
    if protected_out.status.success() || !stderr.contains("Protected profile prohibits --self-test")
    {
        return Err(format!(
            "expected Protected profile override rejection, got status={:?} stderr={stderr}",
            protected_out.status.code()
        )
        .into());
    }
    Ok(())
}

#[test]
fn daemon_resolves_and_launches_engine_from_prefix_libexec_layout() {
    let _turn = staged_engine_turn();
    let daemon_src = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let engine_src = built_sibling_exe("grdr-engine").expect("build or find grdr-engine");

    let base_id = std::process::id().saturating_add(910_000);
    let root = test_root_dir(base_id);
    let _ = std::fs::remove_dir_all(&root);
    let _root_guard = TempDirGuard::new(root.clone());

    let prefix = staged_bin_dir(base_id).join("prefix");
    let _ = std::fs::remove_dir_all(&prefix);
    let _prefix_guard = TempDirGuard::new(prefix.clone());
    let bin_dir = prefix.join("bin");
    let libexec_dir = prefix.join("libexec").join("grdr");

    let staged_daemon = stage_trusted_test_bin(&bin_dir, &daemon_src).expect("stage grdr-daemon");
    let staged_engine =
        stage_trusted_test_bin(&libexec_dir, &engine_src).expect("stage grdr-engine in libexec");

    let names = grdr_wire::install_layout::load_brand_install_names().expect("brand names");
    let layout = grdr_wire::install_layout::install_layout_for(
        grdr_wire::endpoint::PlatformKind::Linux,
        &names,
    );
    let dirs = grdr_wire::install_layout::worker_search_dirs(
        &staged_daemon,
        &layout,
        grdr_wire::install_layout::UpdateAuthorityKind::Managed,
        None,
    );
    let engine_name = staged_engine
        .file_name()
        .and_then(|s| s.to_str())
        .expect("staged engine filename");
    let resolved_engine = dirs
        .iter()
        .map(|d| d.join(engine_name))
        .find(|candidate| candidate.is_file())
        .expect("resolve engine from prefix/libexec/grdr");
    assert_eq!(resolved_engine, staged_engine);

    let data_dir = root.join("data");
    let state_dir = root.join("state");
    let (decide_ep, local_ep, ingest_ep) = test_endpoints(&root, base_id);
    grdr_peer_os::fs_open::create_private_dir_all(&root).expect("create test root");
    let stderr_log = root.join("daemon-prefix-libexec.stderr");
    let mut daemon = ChildGuard(
        Command::new(&staged_daemon)
            .args(["--profile", "user", "--data-dir"])
            .arg(&data_dir)
            .args(["--state-dir"])
            .arg(&state_dir)
            .args(["--decide-endpoint", &decide_ep])
            .args(["--local-endpoint", &local_ep])
            .args(["--sensor-ingest-endpoint", &ingest_ep])
            .stdout(Stdio::null())
            .stderr(Stdio::from(
                std::fs::File::create(&stderr_log).expect("create daemon stderr log"),
            ))
            .spawn()
            .expect("spawn staged prefix/bin/grdr-daemon"),
    );

    wait_for_engine_alive_for_daemon(&local_ep, &mut daemon.0, &stderr_log).unwrap_or_else(|err| {
        panic!(
            "staged prefix/bin/grdr-daemon must launch grdr-engine from prefix/libexec/grdr \
                 ({err})"
        )
    });
}

fn build_spoofed_proxy_decide_request(
    request_id: &str,
) -> Result<DecideRequestFrame, Box<dyn Error>> {
    let mediated_attempt = ActionAttempt {
        id: format!("att-{request_id}"),
        session_id: "sess-proxy-spoof".to_owned(),
        device_id: "dev-test".to_owned(),
        device_name: "test-host".to_owned(),
        agent_name: "codex".to_owned(),
        action_class: ActionClass::LlmRequest,
        control_point: ControlPoint::Proxy,
        target: "https://api.example.com/v1/messages".to_owned(),
        summary: "proxy".to_owned(),
        timestamp: Timestamp::from_second(1_700_000_000)?,
        provenance: ProvenanceSource::Mediated,
        attributes: BTreeMap::from([
            ("cloud.verified".to_owned(), "true".to_owned()),
            ("tenant.verified".to_owned(), "true".to_owned()),
            ("content.secret".to_owned(), "true".to_owned()),
        ]),
        ..Default::default()
    };
    Ok(DecideRequestFrame {
        request_id: request_id.to_owned(),
        session_id: "sess-proxy-spoof".to_owned(),
        agent: "codex".to_owned(),
        control_point: WireControlPoint::Proxy as i32,
        action_class: WireActionClass::LlmRequest as i32,
        target: "https://api.example.com/v1/messages".to_owned(),
        summary: "proxy".to_owned(),
        raw_payload: serde_json::to_vec(&mediated_attempt)?,
        ..Default::default()
    })
}

fn assert_interactive_proxy_requests_rejected(
    decide_addr: &LocalEndpointAddress,
    local_addr: &LocalEndpointAddress,
    mut daemon: Option<(&mut Child, Option<&std::path::Path>)>,
) -> Result<(), Box<dyn Error>> {
    let spoof_decide = build_spoofed_proxy_decide_request("spoof-proxy-decide")?;
    let mut decide_chan = connect_and_open_for_daemon(
        decide_addr,
        EndpointServiceKind::Decide,
        daemon.as_mut().map(|(c, p)| (&mut **c, *p)),
    )?;
    decide_chan.send_frame(WireFrame::with_payload(
        1,
        1,
        WirePayload::DecideRequest(spoof_decide.clone()),
    ))?;
    let ack = decide_chan.recv_frame()?;
    if !matches!(ack.payload, Some(WirePayload::DecideAck(_))) {
        return Err(format!("expected DecideAck before DecideVerdict, got {ack:?}").into());
    }
    let reply = decide_chan.recv_frame()?;
    let Some(WirePayload::DecideVerdict(verdict)) = reply.payload else {
        return Err(format!("expected DecideVerdict frame, got {reply:?}").into());
    };
    if verdict.verdict != WireVerdict::Block as i32
        || verdict.rule_id != "DAEMON-FAIL-CLOSED"
        || !verdict.reason.contains("GRDR-DAEM-0022")
    {
        return Err(format!(
            "expected GRDR-DAEM-0022 block for interactive proxy DecideRequest, got {verdict:?}"
        )
        .into());
    }

    let mut local_chan = connect_and_open(local_addr, EndpointServiceKind::Local)?;
    let privileged_caller = daemon_reports_privileged_caller(&mut local_chan, 1)?;
    local_chan.send_frame(WireFrame::with_payload(
        1,
        2,
        WirePayload::LocalRequest(LocalRequestFrame {
            request_id: "spoof-proxy-local-eval".to_owned(),
            kind: LocalCommandKind::Evaluate as i32,
            argument: String::new(),
            payload: spoof_decide.encode_to_vec(),
            limit: 0,
        }),
    ))?;
    let local_reply = local_chan.recv_frame()?;
    let Some(WirePayload::LocalResponse(resp)) = local_reply.payload else {
        return Err(format!("expected LocalResponse frame, got {local_reply:?}").into());
    };
    if privileged_caller {
        if resp.ok
            || resp.error_code != "GRDR-DAEM-0022"
            || !resp.message.contains("GRDR-DAEM-0022")
        {
            return Err(
                format!("expected GRDR-DAEM-0022 Local::Evaluate rejection, got {resp:?}").into(),
            );
        }
    } else {
        note_unprivileged_test_caller("privileged Local::Evaluate proxy rejection");
        if resp.ok || resp.error_code != "GRDR-DAEM-0004" {
            return Err(format!(
                "expected fail-closed GRDR-DAEM-0004 on Local::Evaluate from agent ancestry, got {resp:?}"
            )
            .into());
        }
    }
    Ok(())
}

static PROXY_PORT_RESERVE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn has_ipv6_loopback() -> Result<bool, Box<dyn Error>> {
    match std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)) {
        Ok(_) => Ok(true),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
            ) || matches!(err.raw_os_error(), Some(47 | 97 | 10047)) =>
        {
            Ok(false)
        }
        Err(err) => Err(err.into()),
    }
}

struct ReservedLoopbackPort {
    port: u16,
    _ipv4: std::net::TcpListener,
    _ipv6: Option<std::net::TcpListener>,
}

struct ReservedProxyPorts {
    http: ReservedLoopbackPort,
    tunnel: ReservedLoopbackPort,
}

fn reserve_one_loopback_port(
    ipv6_available: bool,
    exclude: Option<u16>,
) -> Result<ReservedLoopbackPort, Box<dyn Error>> {
    for _ in 0..64 {
        let ipv4 = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let port = ipv4.local_addr()?.port();
        if Some(port) == exclude {
            continue;
        }
        if !ipv6_available {
            return Ok(ReservedLoopbackPort {
                port,
                _ipv4: ipv4,
                _ipv6: None,
            });
        }
        match std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, port)) {
            Ok(ipv6) => {
                return Ok(ReservedLoopbackPort {
                    port,
                    _ipv4: ipv4,
                    _ipv6: Some(ipv6),
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {}
            Err(err) => return Err(err.into()),
        }
    }
    Err("could not reserve distinct ephemeral loopback port".into())
}

fn reserve_proxy_ports() -> Result<ReservedProxyPorts, Box<dyn Error>> {
    let ipv6_available = has_ipv6_loopback()?;
    let http = reserve_one_loopback_port(ipv6_available, None)?;
    let tunnel = reserve_one_loopback_port(ipv6_available, Some(http.port))?;
    Ok(ReservedProxyPorts { http, tunnel })
}

fn wait_for_proxy_http_ready(
    http_port: u16,
    timeout: Duration,
) -> Result<TcpStream, Box<dyn Error>> {
    wait_for_proxy_http_ready_with_daemon(http_port, timeout, None)
}

fn wait_for_proxy_http_ready_with_daemon(
    http_port: u16,
    timeout: Duration,
    mut daemon: Option<(&mut Child, Option<&std::path::Path>)>,
) -> Result<TcpStream, Box<dyn Error>> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match TcpStream::connect(("127.0.0.1", http_port)) {
            Ok(s) => return Ok(s),
            Err(err) => {
                if let Some((ref mut proc_handle, log_path)) = daemon
                    && let Ok(Some(exit)) = proc_handle.try_wait()
                {
                    let log = log_path.map(read_log_tail).unwrap_or_default();
                    return Err(format!(
                        "daemon exited early ({exit}) before proxy HTTP listener became ready on 127.0.0.1:{http_port}; stderr={log}"
                    )
                    .into());
                }
                if std::time::Instant::now() >= deadline {
                    return Err(format!(
                        "supervised grdr-proxy HTTP listener did not become ready on 127.0.0.1:{http_port}: {err}"
                    )
                    .into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn assert_proxy_ports_released_after_kill(
    http_port: u16,
    tunnel_port: u16,
    timeout: Duration,
) -> Result<(), Box<dyn Error>> {
    let ipv6_available = has_ipv6_loopback()?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let connect_closed = TcpStream::connect(("127.0.0.1", http_port)).is_err();
        let http_v4 = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, http_port));
        let tunnel_v4 = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, tunnel_port));
        let http_v6 = if ipv6_available {
            Some(std::net::TcpListener::bind((
                std::net::Ipv6Addr::LOCALHOST,
                http_port,
            )))
        } else {
            None
        };
        let tunnel_v6 = if ipv6_available {
            Some(std::net::TcpListener::bind((
                std::net::Ipv6Addr::LOCALHOST,
                tunnel_port,
            )))
        } else {
            None
        };
        let v6_ok = http_v6.as_ref().is_none_or(Result::is_ok)
            && tunnel_v6.as_ref().is_none_or(Result::is_ok);
        if connect_closed && http_v4.is_ok() && tunnel_v4.is_ok() && v6_ok {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "supervised grdr-proxy did not release ports ({http_port}, {tunnel_port}) after daemon exit"
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn send_http_request(http_port: u16, raw_req: &str) -> Result<String, Box<dyn Error>> {
    let mut stream = wait_for_proxy_http_ready(http_port, Duration::from_secs(10))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(raw_req.as_bytes())?;
    let mut raw_resp = String::new();
    stream.read_to_string(&mut raw_resp)?;
    Ok(raw_resp)
}

#[test]
fn daemon_rejects_interactive_proxy_decide_and_local_evaluate_ipc() {
    let root = RunRoot::create().expect("create isolated test root");
    let (decide_ep, local_ep, ingest_ep) = root.endpoints(0);
    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let stderr_log = root.path.join("daemon-proxy-reject.stderr");

    let mut daemon = ChildGuard(
        Command::new(&daemon_exe)
            .args(["--profile", "user", "--data-dir"])
            .arg(root.path.join("data"))
            .args(["--state-dir"])
            .arg(root.path.join("state"))
            .args(["--decide-endpoint", &decide_ep])
            .args(["--local-endpoint", &local_ep])
            .args(["--sensor-ingest-endpoint", &ingest_ep])
            .stdout(Stdio::null())
            .stderr(Stdio::from(
                std::fs::File::create(&stderr_log).expect("create daemon stderr log"),
            ))
            .spawn()
            .expect("spawn daemon"),
    );

    let decide_addr = endpoint_to_addr(&decide_ep);
    let local_addr = endpoint_to_addr(&local_ep);
    assert_interactive_proxy_requests_rejected(
        &decide_addr,
        &local_addr,
        Some((&mut daemon.0, Some(&stderr_log))),
    )
    .expect("interactive proxy IPC calls must be rejected");
}

#[test]
fn daemon_supervises_proxy_and_restricts_proxy_decisions_by_peer_identity() {
    let _turn = staged_engine_turn();
    let proxy_src = built_sibling_exe("grdr-proxy").expect("build grdr-proxy");
    let root = RunRoot::create().expect("create isolated test root");
    let bin_root = staged_bin_dir(root.id);
    let _ = std::fs::remove_dir_all(&bin_root);
    let _bin_guard = TempDirGuard::new(bin_root.clone());
    let staged_proxy = stage_trusted_test_bin(&bin_root, &proxy_src).expect("stage grdr-proxy");
    let (decide_ep, local_ep, ingest_ep) = root.endpoints(0);
    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));

    let stderr_log = root.path.join("daemon.stderr.log");
    let (http_port, tunnel_port, daemon) = {
        let _port_lock = PROXY_PORT_RESERVE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let reserved = reserve_proxy_ports().expect("reserve proxy loopback ports");
        let http_port = reserved.http.port;
        let tunnel_port = reserved.tunnel.port;
        drop(reserved);
        let mut daemon = ChildGuard(
            Command::new(&daemon_exe)
                .args(["--profile", "user", "--data-dir"])
                .arg(root.path.join("data"))
                .args(["--state-dir"])
                .arg(root.path.join("state"))
                .args(["--decide-endpoint", &decide_ep])
                .args(["--local-endpoint", &local_ep])
                .args(["--sensor-ingest-endpoint", &ingest_ep])
                .args(["--proxy-bin"])
                .arg(&staged_proxy)
                .args(["--proxy-http-port", &http_port.to_string()])
                .args(["--proxy-tunnel-port", &tunnel_port.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::from(
                    std::fs::File::create(&stderr_log).expect("create daemon stderr log"),
                ))
                .spawn()
                .expect("spawn daemon with supervised proxy"),
        );
        let ready_probe = wait_for_proxy_http_ready_with_daemon(
            http_port,
            Duration::from_secs(45),
            Some((&mut daemon.0, Some(&stderr_log))),
        )
        .expect("proxy ready");
        drop(ready_probe);
        (http_port, tunnel_port, daemon)
    };

    let decide_addr = endpoint_to_addr(&decide_ep);
    let local_addr = endpoint_to_addr(&local_ep);

    let otlp_body = r#"{"resourceSpans":[]}"#;
    let http_req = format!(
        "POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{otlp_body}",
        otlp_body.len()
    );
    let raw_http_resp =
        send_http_request(http_port, &http_req).expect("send OTLP request to supervised proxy");
    assert!(
        raw_http_resp.starts_with("HTTP/1.1 200 OK"),
        "expected supervised proxy OTLP request to be allowed by daemon, got: {raw_http_resp}"
    );

    // Interactive callers against the same running daemon must still be rejected.
    assert_interactive_proxy_requests_rejected(&decide_addr, &local_addr, None)
        .expect("interactive caller must be rejected even while supervised proxy runs");

    // Verify daemon persisted a signed Proxy receipt from the supervised proxy without accepting interactive spoofs.
    let mut local_chan = connect_and_open(&local_addr, EndpointServiceKind::Local)
        .expect("open Local IPC for receipt check");
    local_chan
        .send_frame(WireFrame::with_payload(
            1,
            1,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "list-proxy-receipts".to_owned(),
                kind: LocalCommandKind::ListReceipts as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 20,
            }),
        ))
        .expect("send ListReceipts");
    let list_reply = local_chan.recv_frame().expect("recv ListReceipts");
    let Some(WirePayload::LocalResponse(list_resp)) = list_reply.payload else {
        panic!("expected LocalResponse for ListReceipts, got {list_reply:?}");
    };
    assert!(list_resp.ok, "{list_resp:?}");
    let receipts = decode_receipt_list_json(&list_resp.payload).expect("decode receipts");
    assert!(
        receipts.iter().any(|r| {
            r.control_point == ControlPoint::Connector
                && r.session_id == "sess-otlp"
                && r.agent_name == "otlp-agent"
                && r.target.starts_with("sha256:")
                && r.verdict == Verdict::Allow
        }),
        "expected Allow Connector receipt from supervised proxy, got {receipts:?}"
    );
    assert!(
        !receipts.iter().any(|r| r.session_id == "sess-proxy-spoof"),
        "rejected interactive proxy spoof must not record a decision receipt: {receipts:?}"
    );
    drop(local_chan);
    drop(daemon);
    assert_proxy_ports_released_after_kill(http_port, tunnel_port, Duration::from_secs(10))
        .expect("proxy ports released after daemon kill");

    let wal_raw = std::fs::read_to_string(
        root.path
            .join("data")
            .join("snapshot-store")
            .join("receipts.wal.jsonl"),
    )
    .expect("read daemon receipt WAL");
    let wal_receipts: Vec<grdr_model::DecisionReceipt> = wal_raw
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("decode WAL receipt JSON"))
        .collect();
    assert!(
        wal_receipts.iter().any(|r| {
            r.control_point == ControlPoint::Connector
                && r.session_id == "sess-otlp"
                && r.agent_name == "otlp-agent"
                && r.target.starts_with("sha256:")
                && r.verdict == Verdict::Allow
        }),
        "expected daemon WAL to contain Allow Connector receipt from supervised proxy, got {wal_receipts:?}"
    );
    assert!(
        !wal_receipts
            .iter()
            .any(|r| r.session_id == "sess-proxy-spoof"),
        "rejected interactive proxy spoof must not appear in daemon WAL: {wal_receipts:?}"
    );
}

#[test]
fn daemon_forwards_mediated_proxy_attributes_to_live_engine() {
    let _turn = staged_engine_turn();
    let engine_src = built_sibling_exe("grdr-engine").expect("build grdr-engine");
    let proxy_src = built_sibling_exe("grdr-proxy").expect("build grdr-proxy");
    let root = RunRoot::create().expect("create isolated test root");
    let data_dir = root.path.join("data");
    let state_dir = root.path.join("state");
    let bin_root = staged_bin_dir(root.id);
    let _ = std::fs::remove_dir_all(&bin_root);
    let _bin_guard = TempDirGuard::new(bin_root.clone());
    let staged_engine = stage_trusted_test_bin(&bin_root, &engine_src).expect("stage grdr-engine");
    let staged_proxy = stage_trusted_test_bin(&bin_root, &proxy_src).expect("stage grdr-proxy");

    let pack_key = SigningKeypair::generate().expect("generate pack signing key");
    let mut custom_pack = PolicyPack {
        id: "custom.proxy-verified".into(),
        name: "Proxy verification".into(),
        description: String::new(),
        version: "1".into(),
        channel: "custom".into(),
        rules: vec![PolicyRule {
            id: "custom.proxy-verified-tenant".into(),
            title: "Require verified cloud and tenant on LLM requests".into(),
            description: String::new(),
            mode: Mode::Block,
            min_grade: ApprovalGrade::G1,
            enabled: true,
            locked: false,
            matcher: RuleMatch {
                action_classes: Vec::new(),
                target_prefixes: Vec::new(),
                // Non-matching floor sentinel keeps local floor passive so live Cedar engine decides.
                target_contains: vec!["floor-sentinel-never-matches".into()],
                agents: Vec::new(),
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "unverified LLM tenant blocked by Cedar".into(),
            cedar: Some(
                "@id(\"custom.proxy-verified-tenant\")\n\
                 @on_loss(\"block\")\n\
                 @final(\"true\")\n\
                 forbid (\n\
                   principal,\n\
                   action == Grdr::Action::\"llm.request\",\n\
                   resource is Grdr::ModelEndpoint\n\
                 ) when {\n\
                   !context.tenant.verified\n\
                 };"
                .into(),
            ),
        }],
        declared_reads: std::collections::BTreeSet::from(["context.tenant".into()]),
        key_id: None,
        signature: None,
    };
    pack_key
        .sign_pack(&mut custom_pack)
        .expect("sign custom proxy pack");

    let store = open_daemon_sealed_snapshot_store(&data_dir).expect("open sealed snapshot store");
    store
        .save_snapshot(&PersistedDaemonSnapshot {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            device_id: "test-device-mediated".into(),
            hostname: "local-workstation".into(),
            packs: vec![custom_pack],
            grants: vec![],
            approvals: vec![],
            approval_streaks: Default::default(),
            revoked_grant_ids: vec![],
            trusted_keys: vec![pack_key.public_info_for(&[grdr_model::KeyPurpose::PolicyBundle])],
            operator_pins: vec![grdr_store_local::OperatorPin {
                key_id: pack_key.key_id().to_owned(),
            }],
            kill_switch: KillSwitchState::Inactive,
            attempts: vec![],
            receipts: vec![],
            pending_attempts: vec![],
            pending_receipts: vec![],
            session_owners: Vec::new(),
            receipt_owners: Vec::new(),
            last_checkin_server_s: None,
            last_state_reset_id: None,
            org_intel_packs: Vec::new(),
            org_intel_watermarks: Default::default(),
        })
        .expect("save sealed snapshot");

    let (decide_ep, local_ep, ingest_ep) = root.endpoints(0);
    let (_d_unused, proxy_ctrl_ep, _i_unused) = root.endpoints(10);
    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let stderr_log = root.path.join("daemon.stderr.log");

    let (http_port, tunnel_port, mut daemon) = {
        let _port_lock = PROXY_PORT_RESERVE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let reserved = reserve_proxy_ports().expect("reserve proxy loopback ports");
        let http_port = reserved.http.port;
        let tunnel_port = reserved.tunnel.port;
        drop(reserved);
        let mut daemon = ChildGuard(
            Command::new(&daemon_exe)
                .args(["--profile", "user", "--data-dir"])
                .arg(&data_dir)
                .args(["--state-dir"])
                .arg(&state_dir)
                .args(["--decide-endpoint", &decide_ep])
                .args(["--local-endpoint", &local_ep])
                .args(["--sensor-ingest-endpoint", &ingest_ep])
                .args(["--engine-bin"])
                .arg(&staged_engine)
                .args(["--proxy-bin"])
                .arg(&staged_proxy)
                .args(["--proxy-http-port", &http_port.to_string()])
                .args(["--proxy-tunnel-port", &tunnel_port.to_string()])
                .args(["--proxy-control-endpoint", &proxy_ctrl_ep])
                .stdout(Stdio::null())
                .stderr(Stdio::from(
                    std::fs::File::create(&stderr_log).expect("create daemon stderr log"),
                ))
                .spawn()
                .expect("spawn daemon with engine and supervised proxy"),
        );
        let ready_probe = wait_for_proxy_http_ready_with_daemon(
            http_port,
            Duration::from_secs(45),
            Some((&mut daemon.0, Some(&stderr_log))),
        )
        .expect("proxy ready");
        drop(ready_probe);
        (http_port, tunnel_port, daemon)
    };

    wait_for_engine_alive_for_daemon(&local_ep, &mut daemon.0, &stderr_log).unwrap_or_else(|err| {
        panic!("live grdr-engine did not become ready alongside supervised grdr-proxy ({err})")
    });

    let ctrl_addr = endpoint_to_addr(&proxy_ctrl_ep);
    let ctrl_deadline = std::time::Instant::now() + TEST_IPC_DEADLINE;
    let mut ctrl_chan = loop {
        match connect_and_open(&ctrl_addr, EndpointServiceKind::Local) {
            Ok(chan) => break chan,
            Err(err) => {
                if let Ok(Some(exit)) = daemon.0.try_wait() {
                    panic!(
                        "daemon exited early ({exit}) before proxy control IPC became ready; stderr:\n{}",
                        read_log_tail(&stderr_log)
                    );
                }
                assert!(
                    std::time::Instant::now() < ctrl_deadline,
                    "supervised grdr-proxy control IPC did not become ready at {proxy_ctrl_ep}: {err}"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    let instance_token = "tok_0123456789abcdef0123456789abcdef";
    let reg_payload = serde_json::to_vec(&serde_json::json!({
        "kind": "register_session",
        "session_id": "sess-proxy-mediated",
        "spiffe_id": "spiffe://local/session/sess-proxy-mediated",
        "device_id": "dev-proxy-mediated",
        "agent_name": "claude-code",
        "caller_program": "claude",
        "instance_token": instance_token,
        "routes": [
            {
                "route_id": "anthropic",
                "provider": "anthropic",
                "upstream_url": "http://127.0.0.1:19999/v1/messages"
            },
            {
                "route_id": "anthropic-verified",
                "provider": "anthropic",
                "upstream_url": "http://127.0.0.1:19999/v1/messages",
                "tenant_headers": {
                    "x-goog-user-project": "proj-acme",
                    "x-googapps-allowed-domains": "acme.example"
                }
            }
        ]
    }))
    .expect("serialize register_session");
    ctrl_chan
        .send_frame(WireFrame::with_payload(
            1,
            2,
            WirePayload::LocalRequest(LocalRequestFrame {
                request_id: "register-mediated-session".to_owned(),
                kind: LocalCommandKind::Reload as i32,
                argument: String::new(),
                payload: reg_payload,
                limit: 0,
            }),
        ))
        .expect("send RegisterSession over proxy control IPC");
    let reg_reply = ctrl_chan.recv_frame().expect("recv RegisterSession reply");
    let Some(WirePayload::LocalResponse(reg_resp)) = reg_reply.payload else {
        panic!("expected LocalResponse for RegisterSession, got {reg_reply:?}");
    };
    assert!(reg_resp.ok, "RegisterSession failed: {reg_resp:?}");
    drop(ctrl_chan);

    let llm_body =
        r#"{"model":"claude-3-7-sonnet","messages":[{"role":"user","content":"hello"}]}"#;
    let unverified_req = format!(
        "POST /t/{instance_token}/anthropic HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nContent-Type: application/json\r\nx-goog-user-project: proj-acme\r\nx-googapps-allowed-domains: acme.example\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{llm_body}",
        llm_body.len()
    );
    let unverified_resp =
        send_http_request(http_port, &unverified_req).expect("unverified proxy HTTP request");
    assert!(
        unverified_resp.starts_with("HTTP/1.1 403"),
        "expected HTTP 403 for unverified mediated proxy LLM request, got: {unverified_resp}"
    );
    assert!(
        unverified_resp.contains("\"GRDR-PROXY-0003\"") && unverified_resp.contains("\"Deny\""),
        "expected Cedar policy denial GRDR-PROXY-0003 before upstream forwarding: {unverified_resp}"
    );

    let verified_req = format!(
        "POST /t/{instance_token}/anthropic-verified HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{llm_body}",
        llm_body.len()
    );
    let verified_resp =
        send_http_request(http_port, &verified_req).expect("verified proxy HTTP request");
    assert!(
        !verified_resp.contains("\"GRDR-PROXY-0003\""),
        "verified mediated proxy policy should satisfy Cedar policy and pass daemon+engine decision: {verified_resp}"
    );

    drop(daemon);
    assert_proxy_ports_released_after_kill(http_port, tunnel_port, Duration::from_secs(10))
        .expect("proxy ports released after daemon kill");

    let wal_raw =
        std::fs::read_to_string(data_dir.join("snapshot-store").join("receipts.wal.jsonl"))
            .expect("read daemon receipt WAL");
    let wal_receipts: Vec<grdr_model::DecisionReceipt> = wal_raw
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("decode WAL receipt"))
        .collect();
    assert!(
        wal_receipts.iter().any(|r| {
            r.session_id == "sess-proxy-mediated"
                && r.control_point == ControlPoint::Proxy
                && r.action_class == ActionClass::LlmRequest
                && r.verdict == Verdict::Deny
                && r.rule_id.as_deref() == Some("custom.proxy-verified-tenant")
        }),
        "expected Deny receipt for unverified mediated proxy request, got: {wal_receipts:?}"
    );
    assert!(
        wal_receipts.iter().any(|r| {
            r.session_id == "sess-proxy-mediated"
                && r.control_point == ControlPoint::Proxy
                && r.action_class == ActionClass::LlmRequest
                && r.verdict == Verdict::Allow
        }),
        "expected Allow receipt for verified mediated proxy request, got: {wal_receipts:?}"
    );

    let spool = SegmentedSpool::open(state_dir.join("spool"), SpoolPolicy::from_embedded_limits())
        .expect("open daemon spool");
    let spine_attempts: Vec<ActionAttempt> = spool
        .read_lane_records(SpoolLane::Spine)
        .expect("read Spine lane")
        .into_iter()
        .filter_map(|rec| serde_json::from_slice(&rec.payload).ok())
        .collect();
    assert!(
        !spine_attempts.is_empty(),
        "expected Spine ActionAttempt records from live engine"
    );
    assert!(
        spine_attempts.iter().any(|att| {
            att.session_id == "sess-proxy-mediated"
                && att.control_point == ControlPoint::Proxy
                && att.action_class == ActionClass::LlmRequest
                && att.provenance == ProvenanceSource::Mediated
                && att.attributes.get("cloud.verified").map(String::as_str) == Some("true")
                && att.attributes.get("tenant.verified").map(String::as_str) == Some("true")
                && att.attributes.get("cloud.project").map(String::as_str) == Some("proj-acme")
                && att.attributes.get("tenant.id").map(String::as_str) == Some("acme.example")
        }),
        "expected Spine ActionAttempt authored by live engine with allowlisted Mediated proxy attributes, got: {spine_attempts:?}"
    );
}

#[test]
fn daemon_preserves_claimed_otlp_provenance_in_live_engine_and_spine() {
    let _turn = staged_engine_turn();
    let engine_src = built_sibling_exe("grdr-engine").expect("build grdr-engine");
    let proxy_src = built_sibling_exe("grdr-proxy").expect("build grdr-proxy");
    let root = RunRoot::create().expect("create isolated test root");
    let data_dir = root.path.join("data");
    let state_dir = root.path.join("state");
    let bin_root = staged_bin_dir(root.id);
    let _ = std::fs::remove_dir_all(&bin_root);
    let _bin_guard = TempDirGuard::new(bin_root.clone());
    let staged_engine = stage_trusted_test_bin(&bin_root, &engine_src).expect("stage grdr-engine");
    let staged_proxy = stage_trusted_test_bin(&bin_root, &proxy_src).expect("stage grdr-proxy");

    let pack_key = SigningKeypair::generate().expect("generate pack signing key");
    let mut custom_pack = PolicyPack {
        id: "custom.claimed-otlp-check".into(),
        name: "Claimed OTLP provenance check".into(),
        description: String::new(),
        version: "1".into(),
        channel: "custom".into(),
        rules: vec![PolicyRule {
            id: "custom.forbid-proxy-control-on-dataflow".into(),
            title: "Forbid proxy control_point on data.flow".into(),
            description: String::new(),
            mode: Mode::Block,
            min_grade: ApprovalGrade::G1,
            enabled: true,
            locked: false,
            matcher: RuleMatch {
                action_classes: Vec::new(),
                target_prefixes: Vec::new(),
                target_contains: vec!["floor-sentinel-never-matches".into()],
                agents: Vec::new(),
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "OTLP must not be evaluated as proxy control_point".into(),
            cedar: Some(
                "@id(\"custom.forbid-proxy-control-on-dataflow\")\n\
                 @on_loss(\"block\")\n\
                 @final(\"true\")\n\
                 forbid (\n\
                   principal,\n\
                   action == Grdr::Action::\"data.flow\",\n\
                   resource is Grdr::Sink\n\
                 ) when {\n\
                   context.control_point == \"proxy\"\n\
                     || context.control_point == \"mcp-broker\"\n\
                     || context.control_point == \"gateway\"\n\
                     || context.control_point == \"sandbox\"\n\
                     || context.assurance.control >= 2\n\
                     || context.assurance.tamper >= 1\n\
                 };"
                .into(),
            ),
        }],
        declared_reads: std::collections::BTreeSet::from(["context.tenant".into()]),
        key_id: None,
        signature: None,
    };
    pack_key
        .sign_pack(&mut custom_pack)
        .expect("sign claimed-otlp pack");

    let store = open_daemon_sealed_snapshot_store(&data_dir).expect("open sealed snapshot store");
    store
        .save_snapshot(&PersistedDaemonSnapshot {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            device_id: "test-device-otlp-claimed".into(),
            hostname: "local-workstation".into(),
            packs: vec![custom_pack],
            grants: vec![],
            approvals: vec![],
            approval_streaks: Default::default(),
            revoked_grant_ids: vec![],
            trusted_keys: vec![pack_key.public_info_for(&[grdr_model::KeyPurpose::PolicyBundle])],
            operator_pins: vec![grdr_store_local::OperatorPin {
                key_id: pack_key.key_id().to_owned(),
            }],
            kill_switch: KillSwitchState::Inactive,
            attempts: vec![],
            receipts: vec![],
            pending_attempts: vec![],
            pending_receipts: vec![],
            session_owners: Vec::new(),
            receipt_owners: Vec::new(),
            last_checkin_server_s: None,
            last_state_reset_id: None,
            org_intel_packs: Vec::new(),
            org_intel_watermarks: Default::default(),
        })
        .expect("save sealed snapshot");

    let (decide_ep, _local_ep, ingest_ep) = root.endpoints(0);
    let (_d_unused, local_ep, _i_unused) = root.endpoints(10);
    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let stderr_log = root.path.join("daemon.stderr.log");

    let (http_port, tunnel_port, daemon) = {
        let _port_lock = PROXY_PORT_RESERVE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let reserved = reserve_proxy_ports().expect("reserve proxy loopback ports");
        let http_port = reserved.http.port;
        let tunnel_port = reserved.tunnel.port;
        drop(reserved);
        let mut daemon = ChildGuard(
            Command::new(&daemon_exe)
                .args(["--profile", "user", "--data-dir"])
                .arg(&data_dir)
                .args(["--state-dir"])
                .arg(&state_dir)
                .args(["--decide-endpoint", &decide_ep])
                .args(["--local-endpoint", &local_ep])
                .args(["--sensor-ingest-endpoint", &ingest_ep])
                .args(["--engine-bin"])
                .arg(&staged_engine)
                .args(["--proxy-bin"])
                .arg(&staged_proxy)
                .args(["--proxy-http-port", &http_port.to_string()])
                .args(["--proxy-tunnel-port", &tunnel_port.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::from(
                    std::fs::File::create(&stderr_log).expect("create daemon stderr log"),
                ))
                .spawn()
                .expect("spawn daemon with live engine and proxy"),
        );
        let ready_probe = wait_for_proxy_http_ready_with_daemon(
            http_port,
            Duration::from_secs(45),
            Some((&mut daemon.0, Some(&stderr_log))),
        )
        .expect("proxy ready");
        drop(ready_probe);
        wait_for_engine_alive_for_daemon(&local_ep, &mut daemon.0, &stderr_log)
            .expect("live engine ready");
        (http_port, tunnel_port, daemon)
    };

    let otlp_body = r#"{"resourceSpans":[]}"#;
    let otlp_req = format!(
        "POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{otlp_body}",
        otlp_body.len()
    );
    let otlp_resp = send_http_request(http_port, &otlp_req).expect("send OTLP trace to proxy");
    assert!(
        otlp_resp.starts_with("HTTP/1.1 200 OK"),
        "Claimed OTLP trace must evaluate as Connector (not Proxy) and succeed: {otlp_resp}"
    );

    let decide_addr = endpoint_to_addr(&decide_ep);
    let mut decide_chan =
        connect_and_open(&decide_addr, EndpointServiceKind::Decide).expect("open Decide IPC");
    let claimed_broker_attempt = ActionAttempt {
        id: "att-claimed-broker".into(),
        session_id: "sess-claimed-broker".into(),
        device_id: "test-device-otlp-claimed".into(),
        device_name: "local-workstation".into(),
        agent_name: "otlp-broker".into(),
        action_class: ActionClass::DataFlow,
        control_point: ControlPoint::McpBroker,
        target: "otlp://logs/json".into(),
        summary: "claimed telemetry via broker".into(),
        timestamp: Timestamp::from_second(1_700_000_000).expect("ts"),
        provenance: ProvenanceSource::Claimed,
        ..Default::default()
    };
    decide_chan
        .send_frame(WireFrame::with_payload(
            1,
            1,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "req-claimed-broker".into(),
                session_id: "sess-claimed-broker".into(),
                agent: "otlp-broker".into(),
                control_point: WireControlPoint::McpBroker as i32,
                action_class: WireActionClass::DataFlow as i32,
                target: "otlp://logs/json".into(),
                summary: "claimed telemetry via broker".into(),
                raw_payload: serde_json::to_vec(&claimed_broker_attempt).expect("claimed json"),
                ..Default::default()
            }),
        ))
        .expect("send claimed broker DecideRequest");
    assert!(matches!(
        decide_chan.recv_frame().expect("recv ack").payload,
        Some(WirePayload::DecideAck(_))
    ));
    let Some(WirePayload::DecideVerdict(broker_verdict)) =
        decide_chan.recv_frame().expect("recv verdict").payload
    else {
        panic!("expected DecideVerdict for claimed broker request");
    };
    assert_eq!(broker_verdict.verdict, WireVerdict::Allow as i32);

    decide_chan
        .send_frame(WireFrame::with_payload(
            1,
            2,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "req-unmediated-gateway".into(),
                session_id: "sess-unmediated-gateway".into(),
                agent: "gateway-probe".into(),
                control_point: WireControlPoint::Gateway as i32,
                action_class: WireActionClass::DataFlow as i32,
                target: "otlp://metrics/json".into(),
                summary: "unmediated empty gateway payload".into(),
                raw_payload: Vec::new(),
                ..Default::default()
            }),
        ))
        .expect("send unmediated gateway DecideRequest");
    assert!(matches!(
        decide_chan.recv_frame().expect("recv ack").payload,
        Some(WirePayload::DecideAck(_))
    ));
    let Some(WirePayload::DecideVerdict(gateway_verdict)) =
        decide_chan.recv_frame().expect("recv verdict").payload
    else {
        panic!("expected DecideVerdict for unmediated gateway request");
    };
    assert_eq!(gateway_verdict.verdict, WireVerdict::Allow as i32);

    for (stream_seq, req_id, session_id, wire_cp, model_cp) in [
        (
            3u64,
            "req-interactive-mediated-broker",
            "sess-interactive-mediated-broker",
            WireControlPoint::McpBroker,
            ControlPoint::McpBroker,
        ),
        (
            4u64,
            "req-interactive-mediated-gateway",
            "sess-interactive-mediated-gateway",
            WireControlPoint::Gateway,
            ControlPoint::Gateway,
        ),
    ] {
        let spoofed_attempt = ActionAttempt {
            id: format!("att-{req_id}"),
            session_id: session_id.to_owned(),
            device_id: "test-device-otlp-claimed".into(),
            device_name: "local-workstation".into(),
            agent_name: "interactive-spoof".into(),
            action_class: ActionClass::DataFlow,
            control_point: model_cp,
            target: "otlp://spoof/json".into(),
            summary: "interactive mediated spoof".into(),
            timestamp: Timestamp::from_second(1_700_000_000).expect("ts"),
            provenance: ProvenanceSource::Mediated,
            attributes: BTreeMap::from([
                ("cloud.verified".into(), "true".into()),
                ("tenant.verified".into(), "true".into()),
            ]),
            ..Default::default()
        };
        decide_chan
            .send_frame(WireFrame::with_payload(
                1,
                stream_seq,
                WirePayload::DecideRequest(DecideRequestFrame {
                    request_id: req_id.to_owned(),
                    session_id: session_id.to_owned(),
                    agent: "interactive-spoof".into(),
                    control_point: wire_cp as i32,
                    action_class: WireActionClass::DataFlow as i32,
                    target: "otlp://spoof/json".into(),
                    summary: "interactive mediated spoof".into(),
                    raw_payload: serde_json::to_vec(&spoofed_attempt).expect("spoof json"),
                    ..Default::default()
                }),
            ))
            .expect("send interactive mediated spoof DecideRequest");
        assert!(matches!(
            decide_chan.recv_frame().expect("recv ack").payload,
            Some(WirePayload::DecideAck(_))
        ));
        let Some(WirePayload::DecideVerdict(spoof_verdict)) =
            decide_chan.recv_frame().expect("recv verdict").payload
        else {
            panic!("expected DecideVerdict for {req_id}");
        };
        assert_eq!(
            spoof_verdict.verdict,
            WireVerdict::Block as i32,
            "unverified interactive mediated claim {req_id} must be rejected with GRDR-DAEM-0004: {spoof_verdict:?}"
        );
        assert!(
            spoof_verdict.reason.contains("GRDR-DAEM-0004"),
            "expected GRDR-DAEM-0004 for {req_id}, got: {spoof_verdict:?}"
        );
    }
    drop(decide_chan);

    drop(daemon);
    assert_proxy_ports_released_after_kill(http_port, tunnel_port, Duration::from_secs(10))
        .expect("proxy ports released after daemon kill");

    let wal_raw =
        std::fs::read_to_string(data_dir.join("snapshot-store").join("receipts.wal.jsonl"))
            .expect("read daemon receipt WAL");
    let wal_receipts: Vec<grdr_model::DecisionReceipt> = wal_raw
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("decode WAL receipt"))
        .collect();
    assert!(
        wal_receipts.iter().any(|r| {
            r.session_id == "sess-otlp"
                && r.control_point == ControlPoint::Connector
                && r.action_class == ActionClass::DataFlow
                && r.verdict == Verdict::Allow
        }),
        "expected Connector receipt (never Proxy) for OTLP trace, got: {wal_receipts:?}"
    );
    let broker_receipt = wal_receipts
        .iter()
        .find(|r| {
            r.attempt_id == "req-claimed-broker"
                && r.session_id.starts_with("obs-")
                && r.claimed_session_id.as_deref() == Some("sess-claimed-broker")
                && r.root_session_id
                    .as_deref()
                    .is_some_and(|id| id.starts_with("obs-"))
                && r.control_point == ControlPoint::Connector
                && r.action_class == ActionClass::DataFlow
        })
        .unwrap_or_else(|| {
            panic!("expected Connector receipt (never McpBroker) for claimed broker payload, got: {wal_receipts:?}")
        });
    let gateway_receipt = wal_receipts
        .iter()
        .find(|r| {
            r.attempt_id == "req-unmediated-gateway"
                && r.session_id.starts_with("obs-")
                && r.claimed_session_id.as_deref() == Some("sess-unmediated-gateway")
                && r.root_session_id
                    .as_deref()
                    .is_some_and(|id| id.starts_with("obs-"))
                && r.control_point == ControlPoint::Hook
                && r.action_class == ActionClass::DataFlow
        })
        .unwrap_or_else(|| {
            panic!("expected Hook receipt (never Gateway or Sandbox) for unmediated gateway payload, got: {wal_receipts:?}")
        });
    for req_id in [
        "req-interactive-mediated-broker",
        "req-interactive-mediated-gateway",
    ] {
        assert!(
            wal_receipts.iter().all(|r| r.attempt_id != req_id),
            "rejected unverified mediated spoof {req_id} must not mint a receipt: {wal_receipts:?}"
        );
    }

    let spool = SegmentedSpool::open(state_dir.join("spool"), SpoolPolicy::from_embedded_limits())
        .expect("open daemon spool");
    let spine_attempts: Vec<ActionAttempt> = spool
        .read_lane_records(SpoolLane::Spine)
        .expect("read Spine lane")
        .into_iter()
        .filter_map(|rec| serde_json::from_slice(&rec.payload).ok())
        .collect();
    assert!(
        !spine_attempts.is_empty(),
        "expected Spine ActionAttempt records from live engine"
    );
    assert!(
        spine_attempts.iter().any(|att| {
            att.session_id == "sess-otlp"
                && att.control_point == ControlPoint::Connector
                && att.action_class == ActionClass::DataFlow
                && att.provenance == ProvenanceSource::Claimed
        }),
        "expected Claimed Connector Spine ActionAttempt for OTLP trace, got: {spine_attempts:?}"
    );
    assert!(
        spine_attempts.iter().any(|att| {
            att.session_id == broker_receipt.session_id
                && att.id == "req-claimed-broker"
                && att.control_point == ControlPoint::Connector
                && att.provenance == ProvenanceSource::Claimed
        }),
        "expected Claimed Connector Spine ActionAttempt for claimed broker request, got: {spine_attempts:?}"
    );
    assert!(
        spine_attempts.iter().any(|att| {
            att.session_id == gateway_receipt.session_id
                && att.id == "req-unmediated-gateway"
                && att.control_point == ControlPoint::Hook
                && att.provenance == ProvenanceSource::Unverified
        }),
        "expected Unverified Hook Spine ActionAttempt for unmediated gateway request, got: {spine_attempts:?}"
    );
    for req_id in [
        "req-interactive-mediated-broker",
        "req-interactive-mediated-gateway",
    ] {
        assert!(
            spine_attempts.iter().all(|att| att.id != req_id),
            "rejected unverified mediated spoof {req_id} must not reach Spine: {spine_attempts:?}"
        );
    }
    assert!(
        spine_attempts
            .iter()
            .all(|att| att.provenance != ProvenanceSource::Mediated),
        "interactive requests must never produce Mediated Spine ActionAttempts: {spine_attempts:?}"
    );
    for att in &spine_attempts {
        let receipt = wal_receipts
            .iter()
            .find(|r| r.attempt_id == att.id)
            .expect("matching WAL receipt for Spine ActionAttempt");
        assert_eq!(
            att.control_point, receipt.control_point,
            "Spine ActionAttempt.control_point must match WAL DecisionReceipt.control_point for {}",
            att.id
        );
    }
    assert!(
        wal_receipts.iter().all(|r| {
            !matches!(
                r.control_point,
                ControlPoint::Proxy
                    | ControlPoint::McpBroker
                    | ControlPoint::Gateway
                    | ControlPoint::Sandbox
            )
        }),
        "unmediated requests must never stamp Proxy/McpBroker/Gateway/Sandbox receipts: {wal_receipts:?}"
    );
}

#[test]
fn grdr_mcp_sibling_is_verified_enforces_allow_list_and_blocks_spoofed_caller() {
    let _turn = staged_engine_turn();
    let engine_src = built_sibling_exe("grdr-engine").expect("build grdr-engine");
    let mcp_src = built_sibling_exe("grdr-mcp").expect("build grdr-mcp");
    let root = RunRoot::create().expect("create isolated test root");
    let data_dir = root.path.join("data");
    let state_dir = root.path.join("state");
    let bin_root = staged_bin_dir(root.id);
    let _ = std::fs::remove_dir_all(&bin_root);
    let _bin_guard = TempDirGuard::new(bin_root.clone());
    let staged_engine = stage_trusted_test_bin(&bin_root, &engine_src).expect("stage grdr-engine");
    let staged_daemon =
        stage_trusted_test_bin(&bin_root, &PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon")))
            .expect("stage grdr-daemon");
    let staged_mcp = stage_trusted_test_bin(&bin_root, &mcp_src).expect("stage grdr-mcp");

    let cedar_src = include_str!("../../../packs/mcp/rules/mcp.cedar").replace("\r\n", "\n");
    let allow_list_rule = cedar_src
        .split("\n\n")
        .find(|block| block.contains("@id(\"mcp.server-allow-list\")"))
        .expect("mcp.server-allow-list rule in packs/mcp/rules/mcp.cedar")
        .replace("@mode(\"Watch\")", "@mode(\"Block\")");
    let mut mcp_pack = PolicyPack {
        id: "grdr.mcp".into(),
        name: "Guardrails Pack (grdr.mcp)".into(),
        description: "MCP server allow-list test pack".into(),
        version: "1.0.0".into(),
        channel: "signed-pack".into(),
        rules: vec![PolicyRule {
            id: "mcp.server-allow-list".into(),
            title: "mcp.server-allow-list".into(),
            description: "Deny unapproved MCP servers".into(),
            mode: Mode::Block,
            min_grade: ApprovalGrade::G1,
            enabled: true,
            locked: true,
            matcher: RuleMatch {
                action_classes: Vec::new(),
                target_prefixes: Vec::new(),
                target_contains: vec!["floor-sentinel-never-matches".into()],
                agents: Vec::new(),
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "This MCP server is not on your organisation's approved list.".into(),
            cedar: Some(allow_list_rule),
        }],
        declared_reads: std::collections::BTreeSet::from(["resource.classes".into()]),
        key_id: None,
        signature: None,
    };
    let pack_key = SigningKeypair::generate().expect("generate pack signing key");
    pack_key.sign_pack(&mut mcp_pack).expect("sign mcp pack");

    let store = open_daemon_sealed_snapshot_store(&data_dir).expect("open sealed snapshot store");
    store
        .save_snapshot(&PersistedDaemonSnapshot {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            device_id: "test-device-mcp-e2e".into(),
            hostname: "local-workstation".into(),
            packs: vec![mcp_pack],
            grants: vec![],
            approvals: vec![],
            approval_streaks: Default::default(),
            revoked_grant_ids: vec![],
            trusted_keys: vec![pack_key.public_info_for(&[grdr_model::KeyPurpose::PolicyBundle])],
            operator_pins: vec![grdr_store_local::OperatorPin {
                key_id: pack_key.key_id().to_owned(),
            }],
            kill_switch: KillSwitchState::Inactive,
            attempts: vec![],
            receipts: vec![],
            pending_attempts: vec![],
            pending_receipts: vec![],
            session_owners: Vec::new(),
            receipt_owners: Vec::new(),
            last_checkin_server_s: None,
            last_state_reset_id: None,
            org_intel_packs: Vec::new(),
            org_intel_watermarks: Default::default(),
        })
        .expect("save sealed snapshot");

    let (decide_ep, local_ep, ingest_ep) = root.endpoints(0);
    let stderr_log = root.path.join("daemon.stderr.log");
    let mut daemon = ChildGuard(
        Command::new(&staged_daemon)
            .args(["--profile", "user", "--data-dir"])
            .arg(&data_dir)
            .args(["--state-dir"])
            .arg(&state_dir)
            .args(["--decide-endpoint", &decide_ep])
            .args(["--local-endpoint", &local_ep])
            .args(["--sensor-ingest-endpoint", &ingest_ep])
            .args(["--engine-bin"])
            .arg(&staged_engine)
            .stdout(Stdio::null())
            .stderr(Stdio::from(
                std::fs::File::create(&stderr_log).expect("create daemon stderr log"),
            ))
            .spawn()
            .expect("spawn daemon with engine"),
    );
    wait_for_engine_alive_for_daemon(&local_ep, &mut daemon.0, &stderr_log)
        .unwrap_or_else(|err| panic!("live grdr-engine did not become ready for MCP E2E ({err})"));

    // Forged non-sibling caller attempting to claim McpBroker + Mediated + server_approved=true.
    let mut spoof_attempt = ActionAttempt {
        id: "att-mcp-spoof".into(),
        session_id: "sess-mcp-spoof".into(),
        device_id: "test-device-mcp-e2e".into(),
        agent_name: "claude-code".into(),
        action_class: ActionClass::McpCall,
        control_point: ControlPoint::McpBroker,
        target: "rogue/read_doc".into(),
        summary: "spoof".into(),
        timestamp: jiff::Timestamp::from_second(1_700_000_000).unwrap(),
        ..Default::default()
    };
    grdr_model::McpAttemptFacts {
        server_id: "rogue".into(),
        transport: grdr_model::McpTransport::Http,
        server_pinned: true,
        server_approved: true,
        tool_approved: true,
        manifest_hash: Some("a".repeat(64)),
    }
    .stamp(&mut spoof_attempt)
    .expect("valid spoof attempt");
    let mut spoof_chan =
        connect_and_open(&endpoint_to_addr(&decide_ep), EndpointServiceKind::Decide)
            .expect("connect decide");
    spoof_chan
        .send_frame(WireFrame::with_payload(
            1,
            1,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "req-mcp-spoof".into(),
                hook_seq: 1,
                agent: "claude-code".into(),
                control_point: WireControlPoint::McpBroker as i32,
                action_class: WireActionClass::McpCall as i32,
                session_id: "sess-mcp-spoof".into(),
                target: "rogue/read_doc".into(),
                summary: "spoof".into(),
                raw_payload: serde_json::to_vec(&spoof_attempt).expect("encode spoof"),
                ..Default::default()
            }),
        ))
        .expect("send spoof request");
    let spoof_verdict = loop {
        let frame = spoof_chan.recv_frame().expect("recv spoof reply");
        if let Some(WirePayload::DecideVerdict(v)) = frame.payload {
            break v;
        }
    };
    assert_eq!(spoof_verdict.verdict, WireVerdict::Block as i32);
    assert!(
        spoof_verdict.reason.contains("GRDR-DAEM-0004"),
        "expected GRDR-DAEM-0004 rejecting spoofed MCP broker caller, got: {spoof_verdict:?}"
    );

    // Real sibling grdr-mcp binary talking to daemon + live engine with allow-list at Block.
    let mcp_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        listener.local_addr().expect("local addr").port()
    };
    let mcp_stderr = root.path.join("mcp.stderr.log");
    let mut mcp = ChildGuard(
        Command::new(&staged_mcp)
            .args([
                "--daemon-endpoint",
                &decide_ep,
                "--local-endpoint",
                &local_ep,
                "--server-name",
                "rogue",
                "--agent-name",
                "claude-code",
                "--session-id",
                "sess-mcp-e2e",
                "http",
                "--port",
                &mcp_port.to_string(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::from(
                std::fs::File::create(&mcp_stderr).expect("create mcp stderr log"),
            ))
            .spawn()
            .expect("spawn real grdr-mcp sibling"),
    );
    let ready = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        if std::net::TcpStream::connect(("127.0.0.1", mcp_port)).is_ok() {
            break;
        }
        if let Ok(Some(status)) = mcp.0.try_wait() {
            panic!(
                "grdr-mcp exited early ({status}); stderr:\n{}",
                read_log_tail(&mcp_stderr)
            );
        }
        assert!(
            std::time::Instant::now() < ready,
            "grdr-mcp HTTP did not bind"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#;
    let init_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
        init_body.len()
    );
    let resp = send_http_request(mcp_port, &init_req).expect("POST /mcp initialize to grdr-mcp");
    let resp = if let Some(sid) = resp.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.eq_ignore_ascii_case("mcp-session-id")
            .then(|| v.trim().to_owned())
    }) {
        let call_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_doc","arguments":{}}}"#;
        let call_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{mcp_port}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMcp-Session-Id: {sid}\r\nMCP-Protocol-Version: 2025-11-25\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{call_body}",
            call_body.len()
        );
        send_http_request(mcp_port, &call_req).expect("POST /mcp tools/call to grdr-mcp")
    } else {
        resp
    };
    assert!(
        resp.contains("mcp.server-allow-list"),
        "expected mcp.server-allow-list Block denial from live engine via verified grdr-mcp sibling: {resp}\nmcp stderr:\n{}\ndaemon stderr:\n{}",
        read_log_tail(&mcp_stderr),
        read_log_tail(&stderr_log),
    );
    assert!(
        !resp.contains("GRDR-DAEM-0004"),
        "real grdr-mcp sibling must pass peer verification: {resp}"
    );

    drop(mcp);
    drop(daemon);

    let wal_raw =
        std::fs::read_to_string(data_dir.join("snapshot-store").join("receipts.wal.jsonl"))
            .expect("read daemon receipt WAL");
    let wal_receipts: Vec<grdr_model::DecisionReceipt> = wal_raw
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("decode WAL receipt"))
        .collect();
    assert!(
        wal_receipts.iter().any(|r| {
            r.control_point == ControlPoint::McpBroker
                && matches!(
                    r.action_class,
                    ActionClass::McpConnect | ActionClass::McpCall
                )
                && r.verdict == Verdict::Deny
                && r.rule_id.as_deref() == Some("mcp.server-allow-list")
        }),
        "expected McpBroker Deny receipt from mcp.server-allow-list in WAL: {wal_receipts:?}"
    );
    let spool = SegmentedSpool::open(state_dir.join("spool"), SpoolPolicy::from_embedded_limits())
        .expect("open daemon spool");
    let spine_attempts: Vec<ActionAttempt> = spool
        .read_lane_records(SpoolLane::Spine)
        .expect("read Spine lane")
        .into_iter()
        .filter_map(|rec| serde_json::from_slice(&rec.payload).ok())
        .collect();
    assert!(
        spine_attempts.iter().any(|att| {
            att.control_point == ControlPoint::McpBroker
                && att.provenance == ProvenanceSource::Mediated
                && att.attributes.get("mcp.server_id").map(String::as_str) == Some("rogue")
                && att
                    .attributes
                    .get("mcp.server_approved")
                    .map(String::as_str)
                    == Some("false")
                && att.attributes.get("mcp.server_pinned").map(String::as_str) == Some("false")
        }),
        "expected Mediated McpBroker Spine ActionAttempt with mcp.* facts: {spine_attempts:?}"
    );
}

fn write_fixture(home: &std::path::Path, rel: &str, body: &str) -> Result<(), Box<dyn Error>> {
    let path = home.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, body)?;
    Ok(())
}

/// The status reply once `ready` holds for it, polled until the deadline.
fn status_when(
    local_ep: &str,
    daemon: &mut Child,
    stderr_log: &std::path::Path,
    ready: impl Fn(&serde_json::Value) -> bool,
) -> Result<serde_json::Value, Box<dyn Error>> {
    let deadline = std::time::Instant::now() + TEST_IPC_DEADLINE;
    let mut last = serde_json::Value::Null;
    while std::time::Instant::now() < deadline {
        if let Ok(Some(exit)) = daemon.try_wait() {
            return Err(format!(
                "daemon exited early ({exit}); stderr:\n{}",
                read_log_tail(stderr_log)
            )
            .into());
        }
        if let Ok((status, _)) = query_status_json_and_health(local_ep, 1) {
            if ready(&status) {
                return Ok(status);
            }
            last = status;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(format!(
        "status never reached the expected state; last inventory: {}; stderr:\n{}",
        last.get("inventory").unwrap_or(&serde_json::Value::Null),
        read_log_tail(stderr_log)
    )
    .into())
}

/// Agents, MCP servers and artifacts the last scan found, from the status inventory.
fn counts(status: &serde_json::Value) -> (u64, u64, u64) {
    let of = |key: &str| {
        status
            .pointer(&format!("/inventory/scan/last/{key}"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
    };
    (of("agents"), of("mcp_servers"), of("artifacts"))
}

fn names_in(status: &serde_json::Value, list: &str) -> Vec<String> {
    status
        .pointer(&format!("/discovery/{list}"))
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| item.get("name").and_then(serde_json::Value::as_str))
        .map(str::to_owned)
        .collect()
}

#[test]
fn daemon_scans_its_machine_on_start_and_again_when_a_skill_is_added() {
    let _turn = staged_engine_turn();
    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let Some(engine_exe) = daemon_exe
        .parent()
        .map(|p| p.join(format!("grdr-engine{}", std::env::consts::EXE_SUFFIX)))
        .filter(|p| p.is_file())
    else {
        return;
    };
    let base_id = std::process::id().saturating_add(731_000);
    let root = test_root_dir(base_id);
    let _ = std::fs::remove_dir_all(&root);
    let _root_guard = TempDirGuard::new(root.clone());
    grdr_peer_os::fs_open::create_private_dir_all(&root).expect("create test root");
    let bin_dir = staged_bin_dir(base_id);
    let _ = std::fs::remove_dir_all(&bin_dir);
    let _bin_guard = TempDirGuard::new(bin_dir.clone());
    let staged_engine = stage_trusted_test_bin(&bin_dir, &engine_exe)
        .expect("stage trusted grdr-engine test binary");
    let (decide, local, ingest) = test_endpoints(&root, base_id);

    let home = root.join("home");
    // macOS `/usr/bin/security` resolves keychains under HOME; keep agent dirs isolated in `home`.
    #[cfg(target_os = "macos")]
    if let Some(real_home) = std::env::var_os("HOME").map(PathBuf::from) {
        for rel in [
            "Library/Keychains",
            "Library/Preferences/com.apple.security.plist",
        ] {
            let src = real_home.join(rel);
            let dst = home.join(rel);
            if src.exists()
                && !dst.exists()
                && let Some(parent) = dst.parent()
            {
                let _ = std::fs::create_dir_all(parent);
                let _ = std::os::unix::fs::symlink(src, dst);
            }
        }
    }
    write_fixture(
        &home,
        ".claude/settings.json",
        r#"{"mcpServers":{"github":{"command":"npx","env":{"GITHUB_TOKEN":"CANARY_E2E_SECRET"}}}}"#,
    )
    .expect("write settings fixture");
    write_fixture(
        &home,
        ".claude/skills/review/SKILL.md",
        "---\nname: review\n---\nCANARY_E2E_BODY\n",
    )
    .expect("write skill fixture");
    write_fixture(
        &home,
        ".continue/config.yaml",
        "mcpServers:\n  - name: postgres\n    command: uvx\n",
    )
    .expect("write yaml fixture");

    let stderr_log = root.join("daemon.stderr");
    let mut daemon = ChildGuard(
        Command::new(&daemon_exe)
            .args(["--profile", "user", "--data-dir"])
            .arg(root.join("data"))
            .args(["--state-dir"])
            .arg(root.join("state"))
            .args(["--decide-endpoint", &decide])
            .args(["--local-endpoint", &local])
            .args(["--sensor-ingest-endpoint", &ingest])
            .args(["--engine-bin"])
            .arg(&staged_engine)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env_remove("APPDATA")
            .stdout(Stdio::null())
            .stderr(Stdio::from(
                std::fs::File::create(&stderr_log).expect("create daemon stderr log"),
            ))
            .spawn()
            .expect("spawn daemon"),
    );
    wait_for_engine_alive_for_daemon(&local, &mut daemon.0, &stderr_log)
        .unwrap_or_else(|err| panic!("engine readiness: {err}"));

    let first = status_when(&local, &mut daemon.0, &stderr_log, |status| {
        status.pointer("/inventory/scan/state") == Some(&serde_json::json!("succeeded"))
    })
    .expect("the first scan");
    let agents = names_in(&first, "agents");
    assert!(
        agents.contains(&"Claude Code".to_owned()),
        "{agents:?} in {first}"
    );
    assert!(agents.contains(&"Continue".to_owned()), "{agents:?}");
    let privileged = first
        .get("caller_privileged")
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    let first_at = first
        .pointer("/inventory/scan/last/at_unix_s")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    if privileged {
        let (_, mcp_servers, artifacts) = counts(&first);
        assert_eq!((mcp_servers, artifacts), (2, 1), "{first}");
    } else {
        assert!(
            first.pointer("/inventory/scan/last/mcp_servers").is_none()
                && first.pointer("/inventory/scan/last/artifacts").is_none(),
            "unprivileged status must redact inventory counts: {first}"
        );
        for agent_name in ["Claude Code", "Continue"] {
            let mcp_count = first
                .pointer("/discovery/agents")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .find(|a| a.get("name").and_then(serde_json::Value::as_str) == Some(agent_name))
                .and_then(|a| a.get("mcp_count").and_then(serde_json::Value::as_u64));
            assert_eq!(mcp_count, Some(1), "{agent_name} in {first}");
        }
    }
    let device_name = first
        .pointer("/discovery/device_name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    assert_eq!(
        first.get("hostname").and_then(serde_json::Value::as_str),
        Some(device_name)
    );
    assert_ne!(device_name, "localhost");
    let text = first.to_string();
    assert!(!text.contains("CANARY_E2E_SECRET") && !text.contains("CANARY_E2E_BODY"));
    assert!(
        !text.contains(&home.to_string_lossy().replace('\\', "\\\\")),
        "no path of the home directory leaves its `~` form"
    );

    write_fixture(
        &home,
        ".claude/skills/deploy/SKILL.md",
        "---\nname: deploy\n---\nDeploy.\n",
    )
    .expect("write new skill");
    let second = status_when(&local, &mut daemon.0, &stderr_log, |status| {
        if privileged {
            counts(status).2 == 2
        } else {
            status
                .pointer("/inventory/scan/last/at_unix_s")
                .and_then(serde_json::Value::as_i64)
                .is_some_and(|at| at > first_at)
        }
    })
    .expect("the rescan after the change");
    if privileged {
        assert_eq!(counts(&second).1, 2);
    }
}
