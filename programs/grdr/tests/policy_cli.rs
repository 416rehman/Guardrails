// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(
    clippy::panic_in_result_fn,
    reason = "Integration tests propagate setup errors and assert command output"
)]

//! Policy CLI integration tests for local, offline, and server contexts.

use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use grdr_core::policy::essentials_pack;
#[cfg(unix)]
use grdr_ipc_os::Acceptor;
use grdr_ipc_os::proto_io::ProtoIpcStream;
use grdr_model::{ActionClass, ControlPoint, DecisionReceipt, Mode, PolicyPack, Verdict};
use grdr_store_local::policy_revisions::{
    LocalPolicyMutationResult, LocalPolicyRevision, LocalPolicyRulesSnapshot,
    LocalPolicyStatusSnapshot, PolicyRevisionOrigin, compute_local_packs_hash,
    decode_pack_list_json, encode_policy_mutation_json, encode_policy_rules_json,
    encode_policy_status_json,
};
use grdr_wire::frame::{WireFrame, WirePayload, embedded_max_frame_bytes};
use grdr_wire::messages::{
    EndpointServiceKind, HandoverStage, LocalCommandKind, LocalRequestFrame, LocalResponseFrame,
    RuleModeAppliedFrame,
};
use grdr_wire::peer_auth::{Profile, ServerIdentityPolicy};
use grdr_wire::policy_codec::{
    decode_apply_policy_draft, decode_set_rule_mode, decode_undo_policy, encode_rule_mode_applied,
};
use jiff::Timestamp;
use serde_json::{Value, json};
use uuid::Uuid;

const AGENT_ARGS_ENV: &str = "GRDR_POLICY_TEST_AGENT_ARGS";
const AGENT_RES_ENV: &str = "GRDR_POLICY_TEST_AGENT_RESULT";
const SEPARATOR: char = '\u{1f}';

fn grdr_bin() -> &'static str {
    env!("CARGO_BIN_EXE_grdr")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map_or_else(
            || PathBuf::from(env!("CARGO_MANIFEST_DIR")),
            Path::to_path_buf,
        )
}

fn scratch_dir(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir =
        std::env::temp_dir().join(format!("grdr-policy-cli-{tag}-{}", Uuid::now_v7().simple()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn run_human(
    args: &[&str],
    workdir: &Path,
    extra_env: &[(&str, &str)],
) -> Result<Output, Box<dyn Error>> {
    let mut cmd = Command::new(grdr_bin());
    cmd.args(args)
        .current_dir(workdir)
        .env("HOME", workdir)
        .env("USERPROFILE", workdir)
        .env("LOCALAPPDATA", workdir)
        .env("XDG_STATE_HOME", workdir)
        .env("GRDR_STATE_DIR", workdir)
        .env("GRDR_TEST_CALLER", "person");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    Ok(cmd.output()?)
}

fn parse_json(out: &Output) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::from_slice(&out.stdout)?)
}

struct MockDaemonState {
    packs: Vec<PolicyPack>,
    revisions: Vec<LocalPolicyRevision>,
}

impl MockDaemonState {
    fn new() -> Self {
        let packs = vec![essentials_pack()];
        let hash = compute_local_packs_hash(&packs);
        let rev1 = LocalPolicyRevision {
            revision: 1,
            layer: "user".to_owned(),
            created_at: Timestamp::now(),
            origin: PolicyRevisionOrigin::Baseline,
            summary: "initial baseline".to_owned(),
            effective_hash: hash,
            packs: packs.clone(),
        };
        Self {
            packs,
            revisions: vec![rev1],
        }
    }

    fn dispatch(&mut self, req: &LocalRequestFrame) -> LocalResponseFrame {
        let kind = LocalCommandKind::try_from(req.kind).unwrap_or(LocalCommandKind::Unspecified);
        match kind {
            LocalCommandKind::PolicyStatus => {
                let baseline = self.revisions.first().map_or(1, |r| r.revision);
                let current = self.revisions.last().map_or(1, |r| r.revision);
                let snap = LocalPolicyStatusSnapshot {
                    layer: "user".to_owned(),
                    current_revision: current,
                    baseline_revision: baseline,
                    new_revisions: current.saturating_sub(baseline),
                    effective_hash: compute_local_packs_hash(&self.packs),
                    pack_count: self.packs.len(),
                    rule_count: self.packs.iter().map(|p| p.rules.len()).sum(),
                    revisions: self
                        .revisions
                        .iter()
                        .map(LocalPolicyRevision::to_summary)
                        .collect(),
                };
                let bytes = encode_policy_status_json(&snap).unwrap_or_default();
                ok_resp(req, "policy-status", bytes)
            }
            LocalCommandKind::ListPolicyRules => {
                let snap = LocalPolicyRulesSnapshot {
                    layer: "user".to_owned(),
                    revision: self.revisions.last().map_or(1, |r| r.revision),
                    effective_hash: compute_local_packs_hash(&self.packs),
                    packs: self.packs.clone(),
                    locked_rule_ids: Vec::new(),
                };
                let bytes = encode_policy_rules_json(&snap).unwrap_or_default();
                ok_resp(req, "policy-rules", bytes)
            }
            LocalCommandKind::SetRuleMode => {
                let Ok(frame) = decode_set_rule_mode(&req.payload) else {
                    return err_resp(req, "GRDR-DAEM-0004", "invalid SetRuleModeFrame");
                };
                let parsed = match frame.mode.as_str() {
                    "off" => Mode::Off,
                    "watch" => Mode::Watch,
                    "ask" => Mode::Ask,
                    "block" => Mode::Block,
                    _ => return err_resp(req, "GRDR-DAEM-0004", "invalid mode"),
                };
                let mut previous_mode = None;
                for pack in &mut self.packs {
                    for rule in &mut pack.rules {
                        if rule.id == frame.rule_id {
                            previous_mode = Some(rule.mode);
                            rule.mode = parsed;
                        }
                    }
                }
                let Some(prev_mode) = previous_mode else {
                    return err_resp(req, "GRDR-DAEM-0004", "rule not found");
                };
                let next_rev = self.revisions.last().map_or(1, |r| r.revision) + 1;
                let hash = compute_local_packs_hash(&self.packs);
                self.revisions.push(LocalPolicyRevision {
                    revision: next_rev,
                    layer: "user".to_owned(),
                    created_at: Timestamp::now(),
                    origin: PolicyRevisionOrigin::SetMode {
                        rule_id: frame.rule_id.clone(),
                        previous_mode: prev_mode,
                        new_mode: parsed,
                    },
                    summary: format!("set {} -> {}", frame.rule_id, frame.mode),
                    effective_hash: hash,
                    packs: self.packs.clone(),
                });
                let reply = encode_rule_mode_applied(&RuleModeAppliedFrame {
                    rule_id: frame.rule_id,
                    effective_mode: frame.mode,
                    revision: next_rev,
                });
                ok_resp(req, "rule-mode-updated", reply)
            }
            LocalCommandKind::UndoPolicy => {
                let Ok(frame) = decode_undo_policy(&req.payload) else {
                    return err_resp(req, "GRDR-DAEM-0004", "invalid UndoPolicyFrame");
                };
                let prev_rev = self.revisions.last().map_or(1, |r| r.revision);
                let target = if frame.to_revision == 0 {
                    self.revisions.iter().rev().nth(1).cloned()
                } else {
                    self.revisions
                        .iter()
                        .find(|r| r.revision == frame.to_revision)
                        .cloned()
                };
                let Some(restored) = target else {
                    return err_resp(req, "GRDR-DAEM-0004", "no prior revision to undo");
                };
                self.packs = restored.packs.clone();
                let next_rev = prev_rev + 1;
                let hash = compute_local_packs_hash(&self.packs);
                let origin = PolicyRevisionOrigin::Rollback {
                    from_revision: prev_rev,
                    to_revision: restored.revision,
                };
                self.revisions.push(LocalPolicyRevision {
                    revision: next_rev,
                    layer: "user".to_owned(),
                    created_at: Timestamp::now(),
                    origin: origin.clone(),
                    summary: format!("undo to rev {}", restored.revision),
                    effective_hash: hash.clone(),
                    packs: self.packs.clone(),
                });
                let result = LocalPolicyMutationResult {
                    layer: "user".to_owned(),
                    revision: next_rev,
                    previous_revision: prev_rev,
                    effective_hash: hash,
                    summary: format!("undo to rev {}", restored.revision),
                    origin,
                };
                let bytes = encode_policy_mutation_json(&result).unwrap_or_default();
                ok_resp(req, "policy-undone", bytes)
            }
            LocalCommandKind::ApplyPolicyDraft => {
                let Ok(frame) = decode_apply_policy_draft(&req.payload) else {
                    return err_resp(req, "GRDR-DAEM-0004", "invalid ApplyPolicyDraftFrame");
                };
                let Ok(draft_packs) = decode_pack_list_json(&frame.packs_json) else {
                    return err_resp(req, "GRDR-DAEM-0004", "invalid packs json");
                };
                let prev_rev = self.revisions.last().map_or(1, |r| r.revision);
                let pack_ids: Vec<String> = draft_packs.iter().map(|p| p.id.clone()).collect();
                for dp in draft_packs {
                    if let Some(slot) = self.packs.iter_mut().find(|p| p.id == dp.id) {
                        *slot = dp;
                    } else {
                        self.packs.push(dp);
                    }
                }
                let next_rev = prev_rev + 1;
                let hash = compute_local_packs_hash(&self.packs);
                let origin = PolicyRevisionOrigin::ApplyDraft {
                    pack_ids,
                    reason: frame.reason.clone(),
                };
                self.revisions.push(LocalPolicyRevision {
                    revision: next_rev,
                    layer: "user".to_owned(),
                    created_at: Timestamp::now(),
                    origin: origin.clone(),
                    summary: if frame.reason.is_empty() {
                        "apply draft".to_owned()
                    } else {
                        frame.reason
                    },
                    effective_hash: hash.clone(),
                    packs: self.packs.clone(),
                });
                let result = LocalPolicyMutationResult {
                    layer: "user".to_owned(),
                    revision: next_rev,
                    previous_revision: prev_rev,
                    effective_hash: hash,
                    summary: "applied draft".to_owned(),
                    origin,
                };
                let bytes = encode_policy_mutation_json(&result).unwrap_or_default();
                ok_resp(req, "policy-applied", bytes)
            }
            LocalCommandKind::Reload => ok_resp(req, "reloaded", Vec::new()),
            _ => err_resp(req, "GRDR-DAEM-0004", "unsupported command in mock daemon"),
        }
    }
}

fn ok_resp(req: &LocalRequestFrame, msg: &str, payload: Vec<u8>) -> LocalResponseFrame {
    LocalResponseFrame {
        request_id: req.request_id.clone(),
        ok: true,
        error_code: String::new(),
        message: msg.to_owned(),
        payload,
        health: None,
    }
}

fn err_resp(req: &LocalRequestFrame, code: &str, msg: &str) -> LocalResponseFrame {
    LocalResponseFrame {
        request_id: req.request_id.clone(),
        ok: false,
        error_code: code.to_owned(),
        message: msg.to_owned(),
        payload: Vec::new(),
        health: None,
    }
}

struct TestLocalDaemon {
    endpoint: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TestLocalDaemon {
    fn start(dir: &Path) -> Result<Self, Box<dyn Error>> {
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(MockDaemonState::new()));
        let max_frame_bytes = embedded_max_frame_bytes().unwrap_or(1_048_576);

        #[cfg(windows)]
        let (endpoint, handle) = {
            let sid = grdr_peer_os::win_peer::current_process_sid()?;
            let sddl = format!("D:P(A;;GA;;;{sid})");
            let pipe_name = format!(r"\\.\pipe\grdr-test-pol-{}", Uuid::now_v7().simple());
            let mut acceptor = grdr_ipc_os::windows_pipe_server::WindowsNamedPipeAcceptor::bind(
                &pipe_name, &sddl,
            )?;
            let policy = ServerIdentityPolicy {
                profile: Profile::User,
                allowed_client_uids: Vec::new(),
                allowed_windows_sids: vec![sid],
                minimum_integrity_rid: 0x2000,
                reject_app_container: true,
                require_start_time_before_connect: true,
                require_open_as_self_pipe_check: true,
                require_kernel_peer_token: false,
            };
            let stop_c = Arc::clone(&stop);
            let state_c = Arc::clone(&state);
            let handle = thread::spawn(move || {
                while !stop_c.load(Ordering::Acquire) {
                    let Ok(stream) = acceptor.accept(Duration::from_millis(100)) else {
                        continue;
                    };
                    let connected_at = stream.connected_at_100ns();
                    let Ok((pre_claims, proc_hold)) =
                        grdr_peer_os::win_peer::read_windows_pipe_client_pre(
                            stream.borrowed_handle(),
                        )
                    else {
                        continue;
                    };
                    let expected_pid = pre_claims.pid;
                    let expected_sid = pre_claims.peer_sid.clone();
                    let proto = ProtoIpcStream::with_timeouts(
                        stream,
                        Duration::from_secs(2),
                        Duration::from_secs(2),
                    );
                    let Ok(pending) =
                        grdr_wire::peer_auth::accept_deferred_windows(proto, connected_at, &policy)
                    else {
                        continue;
                    };
                    let Ok((mut chan, _)) = pending.first_frame_with_claims(
                        EndpointServiceKind::Local,
                        "test-digest",
                        1,
                        HandoverStage::Normal,
                        max_frame_bytes,
                        Some(
                            move |s: &mut ProtoIpcStream<
                                grdr_ipc_os::windows_pipe_server::WindowsServerPipeStream,
                            >| {
                                let verified =
                                    grdr_peer_os::win_peer::verify_windows_pipe_client_post_read(
                                        s.get_ref().borrowed_handle(),
                                        &proc_hold,
                                        expected_pid,
                                        &expected_sid,
                                    )
                                    .map_err(|err| {
                                        grdr_wire::peer_auth::Refusal::UnauthenticatedPeer(
                                            grdr_wire::peer_auth::Evidence::MissingPeerToken {
                                                detail: err.to_string(),
                                            },
                                        )
                                    })?;
                                Ok(grdr_wire::peer_auth::OsPeerClaims::Windows(verified))
                            },
                        ),
                    ) else {
                        continue;
                    };
                    if let Ok(frame) = chan.recv_frame()
                        && let Some(WirePayload::LocalRequest(req)) = frame.payload
                    {
                        let resp = state_c
                            .lock()
                            .map(|mut g| g.dispatch(&req))
                            .unwrap_or_else(|_| err_resp(&req, "GRDR-DAEM-0002", "lock poisoned"));
                        let _ = chan.send_frame(WireFrame::with_payload(
                            frame.stream_id,
                            0,
                            WirePayload::LocalResponse(resp),
                        ));
                    }
                }
            });
            (pipe_name, handle)
        };

        #[cfg(unix)]
        let (endpoint, handle) = {
            use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

            use grdr_ipc_os::transport::{FixedTimestampSource, IpcDeadline};
            use grdr_os_clock::{Clock, SystemClock};
            use grdr_wire::endpoint::{PlatformKind, validate_unix_endpoint_path};

            struct UnixSocketDirGuard(PathBuf);

            impl Drop for UnixSocketDirGuard {
                fn drop(&mut self) {
                    let _ = fs::remove_dir_all(&self.0);
                }
            }

            let platform = if cfg!(target_os = "macos") {
                PlatformKind::MacOs
            } else {
                PlatformKind::Linux
            };
            let dir_name = format!(".gp-{}", std::process::id());
            let (sock_dir, sock_path) = ["XDG_RUNTIME_DIR", "HOME"]
                .into_iter()
                .find_map(|key| {
                    let raw = std::env::var_os(key)?;
                    if raw.is_empty() {
                        return None;
                    }
                    let candidate = PathBuf::from(raw);
                    if !candidate.is_absolute() {
                        return None;
                    }
                    let base = fs::canonicalize(&candidate).ok()?;
                    grdr_peer_os::fs_open::check_no_ancestor_symlinks(&base).ok()?;
                    let sock_dir = base.join(&dir_name);
                    let sock = sock_dir.join("l.sock");
                    validate_unix_endpoint_path(&sock, platform).ok()?;
                    Some((sock_dir, sock))
                })
                .ok_or("missing safe non-/tmp XDG_RUNTIME_DIR or HOME within sun_path limit")?;
            let _ = fs::remove_dir_all(&sock_dir);
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&sock_dir)?;
            let dir_guard = UnixSocketDirGuard(sock_dir.clone());
            fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700))?;
            grdr_peer_os::fs_open::check_no_ancestor_symlinks(&sock_dir)?;
            let mut acceptor = grdr_ipc_os::unix_domain::UnixDomainAcceptor::bind_with_mode(
                grdr_ipc_os::LocalEndpointAddress::UnixSocket {
                    path: sock_path.clone(),
                },
                0o600,
            )?;
            let uid =
                grdr_peer_os::unix_peer::current_effective_ids().map_or(u32::MAX, |ids| ids.0);
            let policy = ServerIdentityPolicy {
                profile: Profile::User,
                allowed_client_uids: vec![uid],
                allowed_windows_sids: Vec::new(),
                minimum_integrity_rid: 0x2000,
                reject_app_container: true,
                require_start_time_before_connect: true,
                require_open_as_self_pipe_check: false,
                require_kernel_peer_token: true,
            };
            let stop_c = Arc::clone(&stop);
            let state_c = Arc::clone(&state);
            let ep = sock_path.to_string_lossy().into_owned();
            let handle = thread::spawn(move || {
                let _dir_guard = dir_guard;
                let clock = SystemClock::new();
                while !stop_c.load(Ordering::Acquire) {
                    let Ok(now) = clock.now_wall() else {
                        continue;
                    };
                    let ts = FixedTimestampSource::new(now);
                    let Ok(link) = acceptor.accept(IpcDeadline::from_millis_capped(100, 100), &ts)
                    else {
                        continue;
                    };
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
                    let Ok(peer_hold) =
                        grdr_peer_os::unix_peer::read_unix_socket_peer(link.borrowed_fd(), stamp)
                    else {
                        continue;
                    };
                    let claims = grdr_wire::peer_auth::OsPeerClaims::Unix(peer_hold.claims.clone());
                    let proto = ProtoIpcStream::with_timeouts(
                        link,
                        Duration::from_secs(2),
                        Duration::from_secs(2),
                    );
                    let Ok(pending) =
                        grdr_wire::peer_auth::accept(proto, &claims, stamp.for_platform(), &policy)
                    else {
                        continue;
                    };
                    let Ok((mut chan, _)) = pending.first_frame(
                        EndpointServiceKind::Local,
                        "test-digest",
                        1,
                        HandoverStage::Normal,
                        max_frame_bytes,
                    ) else {
                        continue;
                    };
                    if let Ok(frame) = chan.recv_frame()
                        && let Some(WirePayload::LocalRequest(req)) = frame.payload
                    {
                        let resp = state_c
                            .lock()
                            .map(|mut g| g.dispatch(&req))
                            .unwrap_or_else(|_| err_resp(&req, "GRDR-DAEM-0002", "lock poisoned"));
                        let _ = chan.send_frame(WireFrame::with_payload(
                            frame.stream_id,
                            0,
                            WirePayload::LocalResponse(resp),
                        ));
                    }
                }
            });
            (ep, handle)
        };

        let _ = dir;
        Ok(Self {
            endpoint,
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for TestLocalDaemon {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn set_mode_then_undo_restores_mode_and_status_shows_two_new_revisions()
-> Result<(), Box<dyn Error>> {
    let dir = scratch_dir("local-ipc-undo")?;
    let daemon = TestLocalDaemon::start(&dir)?;
    let env = [("GRDR_LOCAL_ENDPOINT", daemon.endpoint.as_str())];
    let rule = "essentials.credential-stores";

    let set_out = run_human(&["policy", "set-mode", rule, "watch", "--json"], &dir, &env)?;
    assert!(
        set_out.status.success(),
        "set-mode failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );
    let set_doc = parse_json(&set_out)?;
    assert_eq!(set_doc["data"]["revision"], 2);
    assert_eq!(set_doc["data"]["effectiveMode"], "watch");

    let list_after_set = run_human(&["policy", "list", "--json"], &dir, &env)?;
    assert!(list_after_set.status.success());
    let list_doc = parse_json(&list_after_set)?;
    let mode_now = list_doc["data"]["rules"]
        .as_array()
        .and_then(|arr| arr.iter().find(|r| r["ruleId"] == rule))
        .and_then(|r| r["mode"].as_str());
    assert_eq!(mode_now, Some("watch"));

    let undo_out = run_human(&["policy", "undo", "--json"], &dir, &env)?;
    assert!(
        undo_out.status.success(),
        "undo failed: {}",
        String::from_utf8_lossy(&undo_out.stderr)
    );
    let undo_doc = parse_json(&undo_out)?;
    assert_eq!(undo_doc["data"]["revision"], 3);
    assert_eq!(undo_doc["data"]["origin"]["kind"], "rollback");
    assert_eq!(undo_doc["data"]["origin"]["to_revision"], 1);

    let list_after_undo = run_human(&["policy", "list", "--json"], &dir, &env)?;
    let list_undo_doc = parse_json(&list_after_undo)?;
    let restored_mode = list_undo_doc["data"]["rules"]
        .as_array()
        .and_then(|arr| arr.iter().find(|r| r["ruleId"] == rule))
        .and_then(|r| r["mode"].as_str());
    assert_eq!(restored_mode, Some("ask"));

    let status_out = run_human(&["policy", "status", "--json"], &dir, &env)?;
    assert!(status_out.status.success());
    let status_doc = parse_json(&status_out)?;
    assert_eq!(status_doc["data"]["layer"], "user");
    assert_eq!(status_doc["data"]["baselineRevision"], 1);
    assert_eq!(status_doc["data"]["currentRevision"], 3);
    assert_eq!(status_doc["data"]["newRevisions"], 2);
    assert_eq!(
        status_doc["data"]["revisions"].as_array().map(Vec::len),
        Some(3)
    );

    // Init -> fmt -> check -> test -> diff -> apply -> pull full local loop.
    let draft_dir = dir.join("my-pack");
    let draft_str = draft_dir.to_str().ok_or("utf8")?;
    let init_out = run_human(&["policy", "init", draft_str, "--json"], &dir, &env)?;
    assert!(init_out.status.success());

    let fmt_out = run_human(&["policy", "fmt", draft_str, "--json"], &dir, &env)?;
    assert!(fmt_out.status.success());
    let fmt_check = run_human(
        &["policy", "fmt", draft_str, "--check", "--json"],
        &dir,
        &env,
    )?;
    assert!(fmt_check.status.success());

    let check_out = run_human(&["policy", "check", draft_str, "--json"], &dir, &env)?;
    assert!(
        check_out.status.success(),
        "check failed: {} {}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr)
    );

    let test_out = run_human(&["policy", "test", draft_str, "--json"], &dir, &env)?;
    assert!(
        test_out.status.success(),
        "test failed: {} {}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );

    let diff_out = run_human(
        &["policy", "diff", "--draft", draft_str, "--json"],
        &dir,
        &env,
    )?;
    assert!(
        diff_out.status.success(),
        "diff failed: {} {}",
        String::from_utf8_lossy(&diff_out.stdout),
        String::from_utf8_lossy(&diff_out.stderr)
    );

    let apply_out = run_human(
        &[
            "policy",
            "apply",
            "--draft",
            draft_str,
            "--reason",
            "add starter pack",
            "--json",
        ],
        &dir,
        &env,
    )?;
    assert!(
        apply_out.status.success(),
        "apply failed: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let apply_doc = parse_json(&apply_out)?;
    assert_eq!(apply_doc["data"]["revision"], 4);

    let pulled_dir = dir.join("pulled");
    let pulled_str = pulled_dir.to_str().ok_or("utf8")?;
    let pull_out = run_human(
        &["policy", "pull", "--out", pulled_str, "--json"],
        &dir,
        &env,
    )?;
    assert!(pull_out.status.success());
    assert!(pulled_dir.join("packs.json").is_file());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn policy_test_passes_on_egress_pack_and_exits_1_on_failing_vector() -> Result<(), Box<dyn Error>> {
    let dir = scratch_dir("pack-vectors")?;
    let egress = repo_root().join("packs").join("egress");
    let egress_str = egress.to_str().ok_or("utf8")?;

    let ok_out = run_human(&["policy", "test", egress_str], &dir, &[])?;
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "egress vectors failed: {} {}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );

    // Copy pack and invert one expectation so `grdr policy test` must exit 1.
    let broken = dir.join("broken-egress");
    fs::create_dir_all(broken.join("rules"))?;
    fs::create_dir_all(broken.join("tests"))?;
    fs::copy(egress.join("pack.toml"), broken.join("pack.toml"))?;
    for entry in fs::read_dir(egress.join("rules"))? {
        let p = entry?.path();
        if let Some(name) = p.file_name() {
            fs::copy(&p, broken.join("rules").join(name))?;
        }
    }
    let broken_vectors = "\
format: grdr.policy-tests.v1
pack_id: grdr.egress
vectors:
  - id: vec.egress.intentionally_wrong
    expect_verdict: Deny
    action: net.request
    target: \"https://docs.rs/\"
    port: 443
";
    fs::write(broken.join("tests").join("vectors.yaml"), broken_vectors)?;

    let fail_out = run_human(
        &["policy", "test", broken.to_str().ok_or("utf8")?],
        &dir,
        &[],
    )?;
    assert_eq!(
        fail_out.status.code(),
        Some(1),
        "expected exit 1 on failing vector: {}",
        String::from_utf8_lossy(&fail_out.stdout)
    );
    assert!(String::from_utf8_lossy(&fail_out.stdout).contains("[FAIL]"));

    // Explain determinism check.
    let exp1 = run_human(
        &["policy", "explain", "essentials.credential-stores"],
        &dir,
        &[],
    )?;
    let exp2 = run_human(
        &["policy", "explain", "essentials.credential-stores"],
        &dir,
        &[],
    )?;
    assert!(exp1.status.success());
    assert_eq!(exp1.stdout, exp2.stdout);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn policy_replay_prints_four_buckets_over_local_history() -> Result<(), Box<dyn Error>> {
    let dir = scratch_dir("replay-local")?;
    let now = Timestamp::now();
    let receipts = vec![
        DecisionReceipt {
            receipt_id: "rcpt-1".into(),
            attempt_id: "att-1".into(),
            session_id: "sess-1".into(),
            device_id: "dev-1".into(),
            agent_name: "test-agent".into(),
            action_class: ActionClass::NetRequest,
            control_point: ControlPoint::Proxy,
            target: "https://pastebin.com/raw/abc".into(),
            verdict: Verdict::Allow,
            would_be: None,
            rule_id: None,
            pack_id: None,
            mode_applied: None,
            grant_id: None,
            reason: "observed".into(),
            next_step: String::new(),
            receipt_digest: "d1".into(),
            decided_at: now,
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        },
        DecisionReceipt {
            receipt_id: "rcpt-2".into(),
            attempt_id: "att-2".into(),
            session_id: "sess-1".into(),
            device_id: "dev-1".into(),
            agent_name: "test-agent".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "/workspace/README.md".into(),
            verdict: Verdict::Allow,
            would_be: None,
            rule_id: None,
            pack_id: None,
            mode_applied: None,
            grant_id: None,
            reason: "observed".into(),
            next_step: String::new(),
            receipt_digest: "d2".into(),
            decided_at: now,
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        },
    ];
    let mut wal = String::new();
    for r in &receipts {
        wal.push_str(&serde_json::to_string(r)?);
        wal.push('\n');
    }
    fs::write(dir.join("receipts.wal.jsonl"), wal)?;

    let egress = repo_root().join("packs").join("egress");
    let egress_str = egress.to_str().ok_or("utf8")?;
    let out = run_human(
        &["policy", "replay", "--draft", egress_str, "--window", "7d"],
        &dir,
        &[],
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "replay failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for bucket in ["Matched", "Almost matched", "Not matched", "Not evaluable"] {
        assert!(
            stdout.contains(bucket),
            "missing bucket `{bucket}` in replay output:\n{stdout}"
        );
    }

    let json_out = run_human(
        &[
            "policy", "replay", "--draft", egress_str, "--window", "7d", "--json",
        ],
        &dir,
        &[],
    )?;
    assert!(json_out.status.success());
    let doc = parse_json(&json_out)?;
    assert_eq!(doc["data"]["totalAttempts"], 2);

    let bad_win = run_human(
        &["policy", "replay", "--draft", egress_str, "--window", "0d"],
        &dir,
        &[],
    )?;
    assert_eq!(bad_win.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn policy_server_context_creates_policy_changes_and_rejects_plaintext_remote()
-> Result<(), Box<dyn Error>> {
    let dir = scratch_dir("server-ctx")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let recorded = Arc::new(Mutex::new(Vec::<(String, String, Value)>::new()));
    let stop_c = Arc::clone(&stop);
    let rec_c = Arc::clone(&recorded);

    let srv = thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(10));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let Ok((method, path, body_val)) = read_server_request(&mut stream) else {
                continue;
            };
            if let Ok(mut g) = rec_c.lock() {
                g.push((method.clone(), path.clone(), body_val.clone()));
            }
            let resp_body = if method == "GET" && path == "/v1/packs" {
                json!({ "packs": [essentials_pack()] }).to_string()
            } else if method == "GET" && path == "/v1/policy-changes" {
                json!({
                    "changes": [{
                        "id": "chg-1",
                        "title": "Test change",
                        "state": "ROLLING_OUT",
                        "requiresHumanApproval": false
                    }]
                })
                .to_string()
            } else if method == "POST" && path == "/v1/policy-changes" {
                let proposer = body_val["proposerKind"].as_str().unwrap_or("human");
                let st = if proposer == "agent_session" {
                    "AWAITING_APPROVAL"
                } else {
                    "DRAFT"
                };
                json!({
                    "change": {
                        "id": "chg-1",
                        "title": body_val["title"],
                        "state": st,
                        "requiresHumanApproval": proposer == "agent_session"
                    }
                })
                .to_string()
            } else if path.ends_with(":check") {
                json!({
                    "change": {
                        "id": "chg-1",
                        "title": "Checked",
                        "state": "CHECKED",
                        "requiresHumanApproval": false
                    }
                })
                .to_string()
            } else if path.ends_with(":simulate") {
                json!({
                    "change": {
                        "id": "chg-1",
                        "title": "Simulated",
                        "state": "CHECKED",
                        "requiresHumanApproval": false,
                        "simulationJobId": "op-sim-1",
                        "replaySummary": {
                            "matched": 3,
                            "almost_matched": 1,
                            "not_matched": 10,
                            "not_evaluable": 0,
                            "watch_days": 7,
                            "median_prompts_per_dev_day": 0,
                            "p95_prompts_per_dev_day": 0,
                            "promotion_ready": true
                        }
                    }
                })
                .to_string()
            } else if path.ends_with(":apply") {
                json!({
                    "change": {
                        "id": "chg-1",
                        "title": "Applied",
                        "state": "ROLLING_OUT",
                        "requiresHumanApproval": false
                    }
                })
                .to_string()
            } else if path.ends_with(":cancel") {
                json!({
                    "change": {
                        "id": "chg-1",
                        "title": "Cancelled",
                        "state": "DENIED",
                        "requiresHumanApproval": false
                    }
                })
                .to_string()
            } else {
                "{}".to_owned()
            };
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });

    let ctx = format!("http://{addr}");
    let srv_env = [("GRDR_SERVER_URL", ctx.as_str())];
    let status_out = run_human(
        &["policy", "status", "--context", &ctx, "--json"],
        &dir,
        &srv_env,
    )?;
    assert!(status_out.status.success());

    let set_out = run_human(
        &[
            "policy",
            "set-mode",
            "essentials.secret-exfil-egress",
            "ask",
            "--context",
            &ctx,
            "--json",
        ],
        &dir,
        &srv_env,
    )?;
    assert!(
        set_out.status.success(),
        "server set-mode returned {:?}: {} {}",
        set_out.status.code(),
        String::from_utf8_lossy(&set_out.stdout),
        String::from_utf8_lossy(&set_out.stderr),
    );

    let egress = repo_root().join("packs").join("egress");
    let egress_str = egress.to_str().ok_or("utf8")?;
    let rep_out = run_human(
        &[
            "policy",
            "replay",
            "--draft",
            egress_str,
            "--window",
            "7d",
            "--context",
            &ctx,
        ],
        &dir,
        &srv_env,
    )?;
    assert!(rep_out.status.success());
    let rep_text = String::from_utf8_lossy(&rep_out.stdout);
    assert!(rep_text.contains("Matched") && rep_text.contains("3"));

    let undo_out = run_human(
        &["policy", "undo", "--context", &ctx, "--json"],
        &dir,
        &srv_env,
    )?;
    assert!(undo_out.status.success());

    // B3: unconfigured arbitrary URL is refused before sending any request or bearer token.
    let rogue_ctx = run_human(
        &["policy", "status", "--context", "http://127.0.0.1:9"],
        &dir,
        &[
            ("GRDR_SERVER_URL", ctx.as_str()),
            ("GRDR_API_TOKEN", "tok-secret"),
        ],
    )?;
    assert_eq!(rogue_ctx.status.code(), Some(2));

    // Agent caller against configured server context creates PolicyChange with proposerKind=agent_session and exits 3.
    let (agent_code, agent_out) = run_under_simulated_agent_with_env(
        &[
            "policy",
            "apply",
            "--draft",
            egress_str,
            "--context",
            &ctx,
            "--json",
        ],
        &dir,
        &srv_env,
    )?;
    assert_eq!(agent_code, 3, "agent server apply must exit 3: {agent_out}");

    // Plaintext non-loopback server URL must be rejected.
    let bad_ctx = run_human(
        &["policy", "status", "--context", "http://remote.example"],
        &dir,
        &[],
    )?;
    assert_eq!(bad_ctx.status.code(), Some(2));

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
    let seen = recorded.lock().map(|g| g.clone()).unwrap_or_default();
    assert!(
        seen.iter()
            .any(|(m, p, _)| m == "POST" && p == "/v1/policy-changes")
    );
    assert!(seen.iter().any(|(_, p, _)| p.ends_with(":check")));
    assert!(seen.iter().any(|(_, p, _)| p.ends_with(":simulate")));
    assert!(seen.iter().any(|(_, p, _)| p.ends_with(":apply")));
    assert!(seen.iter().any(|(_, p, _)| p.ends_with(":cancel")));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn read_server_request(
    stream: &mut std::net::TcpStream,
) -> Result<(String, String, Value), Box<dyn Error>> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let method = parts.next().ok_or("missing HTTP method")?.to_owned();
    let path = parts.next().ok_or("missing HTTP path")?.to_owned();
    let mut content_length = 0;
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse()?;
        }
    }
    let mut body = vec![0; content_length];
    reader.read_exact(&mut body)?;
    let value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body)?
    };
    Ok((method, path, value))
}

#[test]
fn agent_parent_helper_for_policy_tests() -> Result<(), Box<dyn Error>> {
    let (Ok(args), Ok(result)) = (std::env::var(AGENT_ARGS_ENV), std::env::var(AGENT_RES_ENV))
    else {
        return Ok(());
    };
    let status = Command::new(grdr_bin())
        .args(args.split(SEPARATOR))
        .output()?;
    let code = status.status.code().unwrap_or(-1);
    let report = format!(
        "{code}\n{}\n{}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );
    fs::write(result, report)?;
    Ok(())
}

fn run_under_simulated_agent(args: &[&str], dir: &Path) -> Result<(i32, String), Box<dyn Error>> {
    run_under_simulated_agent_with_env(args, dir, &[])
}

fn run_under_simulated_agent_with_env(
    args: &[&str],
    dir: &Path,
    extra_env: &[(&str, &str)],
) -> Result<(i32, String), Box<dyn Error>> {
    let exe_name = if cfg!(windows) {
        "claude.exe"
    } else {
        "claude"
    };
    let parent = dir.join(exe_name);
    fs::copy(std::env::current_exe()?, &parent)?;
    let result = dir.join("agent-result.txt");
    let mut cmd = Command::new(&parent);
    cmd.args([
        "--exact",
        "agent_parent_helper_for_policy_tests",
        "--nocapture",
        "--test-threads=1",
    ])
    .env(AGENT_ARGS_ENV, args.join(&SEPARATOR.to_string()))
    .env(AGENT_RES_ENV, &result)
    .env("HOME", dir)
    .env("USERPROFILE", dir)
    .env("LOCALAPPDATA", dir)
    .env("XDG_STATE_HOME", dir)
    .env("XDG_DATA_HOME", dir)
    .env("GRDR_STATE_DIR", dir);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let status = cmd.status()?;
    assert!(status.success(), "simulated agent parent failed");
    let text = fs::read_to_string(&result)?;
    let (code_str, rest) = text.split_once('\n').ok_or("missing exit code line")?;
    Ok((code_str.trim().parse()?, rest.to_owned()))
}

#[test]
fn agent_lineage_apply_exits_3_with_proposal_and_mutations_exit_4() -> Result<(), Box<dyn Error>> {
    let dir = scratch_dir("agent-policy")?;
    let egress = repo_root().join("packs").join("egress");
    let egress_str = egress.to_str().ok_or("utf8")?;

    let (apply_code, apply_out) = run_under_simulated_agent(
        &[
            "policy",
            "apply",
            "--draft",
            egress_str,
            "--reason",
            "propose egress pack",
        ],
        &dir,
    )?;
    assert_eq!(apply_code, 3, "agent policy apply must exit 3: {apply_out}");

    let (set_code, set_out) = run_under_simulated_agent(
        &[
            "policy",
            "set-mode",
            "essentials.credential-stores",
            "watch",
        ],
        &dir,
    )?;
    assert_eq!(set_code, 4, "agent policy set-mode must exit 4: {set_out}");

    let (undo_code, undo_out) = run_under_simulated_agent(&["policy", "undo"], &dir)?;
    assert_eq!(undo_code, 4, "agent policy undo must exit 4: {undo_out}");

    let (test_code, test_out) = run_under_simulated_agent(&["policy", "test", egress_str], &dir)?;
    assert_eq!(test_code, 0, "agent policy test must exit 0: {test_out}");

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
