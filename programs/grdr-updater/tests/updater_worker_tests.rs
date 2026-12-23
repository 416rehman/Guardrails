// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;

use grdr_crypto::SigningKeypair;
use grdr_ipc_os::proto_io::{DuplexPipe, ProtoIpcStream};
use grdr_model::InstallProfile;
use grdr_model::api::TrustedKeyInfo;
use grdr_os_clock::ManualClock;
use grdr_update::{
    DsseTargetStatement, PackKind, RootKeyRole, RootMetadata, SnapshotMetadata, SnapshotTargetRef,
    TargetDescriptor, TargetsMetadata, TimestampMetadata, TufRole, TufRootKind, UpdateSlot,
    canonical_sha256, sign_dsse_envelope, sign_metadata,
};
use grdr_updater::journal_key::{
    JournalKeyStoreProbe, platform_journal_key_store, remove_journal_key,
};
use grdr_updater::slots::UpdateAuthority;
use grdr_updater::worker::{UpdaterWorkerConfig, UpdaterWorkerState};
use grdr_wire::frame::{IPC_WIRE_VERSION, WireFrame, WirePayload};
use grdr_wire::messages::{
    ChannelProfileKind, EndpointServiceKind, HeartbeatFrame, HelloFrame, UpdaterCommandFrame,
};
use grdr_wire::peer_auth::{ClientIdentityPolicy, OsPeerClaims, Profile, open};

const TEST_JOURNAL_KEY_STORE_ENV: &str = "GRDR_TEST_JOURNAL_KEY_STORE";
static TEST_UPDATER_EXE: OnceLock<Result<PathBuf, String>> = OnceLock::new();

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Which journal key store the real binary sees.
#[derive(Clone, Copy)]
enum HostStore {
    /// No hardware store, whatever the host has, so the run is the same on every host.
    None,
    /// The host's own TPM or Secure Enclave.
    Platform,
}

impl HostStore {
    fn command(self, exe: &str) -> Command {
        let mut command = Command::new(exe);
        match self {
            Self::None => command.env(TEST_JOURNAL_KEY_STORE_ENV, "none"),
            Self::Platform => command.env_remove(TEST_JOURNAL_KEY_STORE_ENV),
        };
        command
    }

    fn probe(self, root: &std::path::Path) -> JournalKeyStoreProbe {
        match self {
            Self::None => JournalKeyStoreProbe::NotOnThisHost,
            Self::Platform => platform_journal_key_store(root),
        }
    }

    fn exe(self) -> Result<PathBuf, Box<dyn Error>> {
        match self {
            Self::None => Ok(TEST_UPDATER_EXE
                .get_or_init(build_test_store_updater_exe)
                .clone()?),
            Self::Platform => Ok(PathBuf::from(env!("CARGO_BIN_EXE_grdr-updater"))),
        }
    }
}

// Built on demand instead of through a Cargo self-dev-dependency: an aliased self-dev-dep panics
// krates in cargo-deny 0.22.2 and an un-aliased one fails release-please cycle checks.
fn build_test_store_updater_exe() -> Result<PathBuf, String> {
    let base_exe = Path::new(env!("CARGO_BIN_EXE_grdr-updater"));
    let bin_dir = base_exe
        .parent()
        .ok_or_else(|| "grdr-updater binary has no parent directory".to_owned())?;
    let profile_name = bin_dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "grdr-updater binary directory has no profile name".to_owned())?;
    let profile_parent = bin_dir
        .parent()
        .ok_or_else(|| "grdr-updater binary directory has no target directory".to_owned())?;
    let mut cmd = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    cmd.args([
        "build",
        "--locked",
        "--offline",
        "-p",
        "grdr-updater",
        "--bin",
        "grdr-updater",
        "--features",
        "test-journal-key-store",
    ]);
    match profile_name {
        "debug" => {}
        "release" => {
            cmd.arg("--release");
        }
        other => {
            cmd.args(["--profile", other]);
        }
    }
    if let Ok(build_target) = std::env::var("CARGO_BUILD_TARGET")
        && !build_target.is_empty()
    {
        cmd.args(["--target", &build_target]);
        if let Some(root_target) = profile_parent.parent() {
            cmd.arg("--target-dir").arg(root_target);
        }
    } else {
        cmd.arg("--target-dir").arg(profile_parent);
    }
    if std::env::var_os("GRDR_NO_KACHE").is_some_and(|val| val == "1") {
        cmd.args(["--config", "build.rustc-wrapper=\"\""]);
    }
    let output = cmd
        .output()
        .map_err(|err| format!("invoking cargo build for grdr-updater: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "building grdr-updater with test-journal-key-store failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(base_exe.to_path_buf())
}

/// Deletes the state and any journal key the worker put in the host's store, however the test
/// ends, so a failed run leaves no hardware key behind.
struct StateGuard(std::path::PathBuf, HostStore);

impl Drop for StateGuard {
    fn drop(&mut self) {
        let probe = self.1.probe(&self.0);
        let _ = remove_journal_key(InstallProfile::User, &self.0, &probe);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn updater_daemon_worker_handles_handshake_slots_p7_reject_and_handover_marker() {
    let res = run_updater_worker_test(HostStore::None);
    assert!(res.is_ok(), "{res:?}");
}

#[test]
#[ignore = "writes a non-exportable journal key into this host's TPM or Secure Enclave"]
fn updater_daemon_worker_keeps_its_journal_key_in_the_host_store() {
    let res = run_updater_worker_test(HostStore::Platform);
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn updater_worker_enforces_pinned_roots_signed_floor_and_3crash_rollback() {
    let res = run_updater_worker_pinned_security_checks();
    assert!(res.is_ok(), "{res:?}");
}

fn private_test_base_dir() -> std::path::PathBuf {
    #[cfg(unix)]
    let keys = ["XDG_RUNTIME_DIR", "HOME"];
    #[cfg(windows)]
    let keys = ["LOCALAPPDATA", "USERPROFILE"];
    #[cfg(any(unix, windows))]
    for key in keys {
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
    std::env::temp_dir()
}

fn unique_test_dir(prefix: &str) -> std::path::PathBuf {
    private_test_base_dir().join(format!("{prefix}-{}", uuid::Uuid::now_v7().simple()))
}

fn run_updater_worker_test(store: HostStore) -> Result<(), Box<dyn Error>> {
    let exe_path = store.exe()?;
    let exe = exe_path.to_str().ok_or("grdr-updater path is not UTF-8")?;
    let root = unique_test_dir("grdr-updater-it");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root)?;
    let _state = StateGuard(root.clone(), store);

    let cand_bin = root.join("candidate-slot-b.bin");
    std::fs::write(&cand_bin, b"untrusted-candidate")?;
    let signer = grdr_updater::journal_key::load_journal_signer(
        grdr_model::InstallProfile::User,
        &root,
        grdr_updater::journal_key::JournalKeyCreation::FirstStart,
        &store.probe(&root),
    )?;
    let init_bytes = b"grdr-daemon-slot-a-image";
    let init_mgr = grdr_updater::slots::SlotActivationManager::init_new(
        root.clone(),
        UpdateAuthority::SelfManaged,
        signer,
        env!("CARGO_PKG_VERSION"),
        1,
        init_bytes,
    )?;
    let init_slot_a = init_mgr.slot_binary_path(UpdateSlot::SlotA);
    let init_sha = canonical_sha256(init_bytes);
    drop(init_mgr);

    let mut child = ChildGuard(
        store
            .command(exe)
            .args(["daemon-worker", "--install-profile", "user", "--state-root"])
            .arg(&root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let stdin = child.0.stdin.take().ok_or("missing stdin")?;
    let stdout = child.0.stdout.take().ok_or("missing stdout")?;

    let (mut chan, ready) = open(
        ProtoIpcStream::new(DuplexPipe::new(stdout, stdin)),
        &OsPeerClaims::Inherited,
        0,
        &ClientIdentityPolicy {
            profile: Profile::Inherited,
            allowed_server_uids: Vec::new(),
            expected_windows_sids: Vec::new(),
            minimum_integrity_rid: 0,
            require_start_time_before_connect: false,
            require_kernel_peer_token: false,
        },
        HelloFrame {
            protocol_version: IPC_WIRE_VERSION,
            service: EndpointServiceKind::ProviderUpdater as i32,
            profile: ChannelProfileKind::Inherited as i32,
            client_nonce: uuid::Uuid::now_v7().as_bytes().to_vec(),
            pid: std::process::id(),
            capabilities: vec!["updater.v1".to_string()],
        },
        1_048_576,
    )?;
    if ready.protocol_version != IPC_WIRE_VERSION {
        return Err("unexpected updater ReadyFrame version".into());
    }

    chan.send_frame(WireFrame::with_payload(
        1,
        1,
        WirePayload::Heartbeat(HeartbeatFrame {
            seq: 1,
            monotonic_ms: 100,
            rss_bytes: 0,
            queue_depth: 0,
            epoch: 1,
        }),
    ))?;
    let hb = chan.recv_frame()?;
    let Some(WirePayload::Heartbeat(hb_frame)) = hb.payload else {
        return Err("expected Heartbeat reply from updater".into());
    };
    if hb_frame.rss_bytes == 0 {
        return Err("updater heartbeat must report live nonzero RSS".into());
    }

    chan.send_frame(WireFrame::with_payload(
        1,
        2,
        WirePayload::UpdaterCommand(UpdaterCommandFrame {
            command_id: "upd-slots-1".to_string(),
            action: "query_slots".to_string(),
            security_floor: 1,
            payload: Vec::new(),
        }),
    ))?;
    let q_reply = chan.recv_frame()?;
    let Some(WirePayload::UpdaterEvent(q_ev)) = q_reply.payload else {
        return Err("expected UpdaterEvent on query_slots".into());
    };
    if !q_ev.ok || q_ev.active_slot != "slot_a" || q_ev.security_floor < 1 || q_ev.handover_active {
        return Err(format!("unexpected slot state: {q_ev:?}").into());
    }

    // Wrong slot / wrong path must be refused.
    for (id, payload) in [
        (
            "bad-slot",
            serde_json::to_vec(&serde_json::json!({
                "slot": "slot_b",
                "binary_path": cand_bin,
                "expected_sha256": canonical_sha256(b"untrusted-candidate"),
                "window_ms": 1800
            }))?,
        ),
        (
            "bad-path",
            serde_json::to_vec(&serde_json::json!({
                "slot": "slot_a",
                "binary_path": cand_bin,
                "expected_sha256": init_sha,
                "window_ms": 1800
            }))?,
        ),
        (
            "bad-digest",
            serde_json::to_vec(&serde_json::json!({
                "slot": "slot_a",
                "binary_path": init_slot_a,
                "expected_sha256": canonical_sha256(b"wrong"),
                "window_ms": 1800
            }))?,
        ),
    ] {
        chan.send_frame(WireFrame::with_payload(
            1,
            3,
            WirePayload::UpdaterCommand(UpdaterCommandFrame {
                command_id: id.to_string(),
                action: "prepare_handover".to_string(),
                security_floor: 1,
                payload,
            }),
        ))?;
        let reply = chan.recv_frame()?;
        let Some(WirePayload::UpdaterEvent(ev)) = reply.payload else {
            return Err("expected UpdaterEvent".into());
        };
        if ev.ok {
            return Err(format!("{id} prepare_handover must fail closed: {ev:?}").into());
        }
    }

    // Valid active slot handover marker creation + non-destructive query_slots check.
    let handover_json = serde_json::json!({
        "slot": "slot_a",
        "binary_path": init_slot_a,
        "expected_sha256": init_sha,
        "window_ms": 1800
    });
    chan.send_frame(WireFrame::with_payload(
        1,
        4,
        WirePayload::UpdaterCommand(UpdaterCommandFrame {
            command_id: "upd-ho-1".to_string(),
            action: "prepare_handover".to_string(),
            security_floor: 1,
            payload: serde_json::to_vec(&handover_json)?,
        }),
    ))?;
    let ho_reply = chan.recv_frame()?;
    let Some(WirePayload::UpdaterEvent(ho_ev)) = ho_reply.payload else {
        return Err("expected UpdaterEvent on prepare_handover".into());
    };
    if !ho_ev.ok || !ho_ev.handover_active || !root.join("handover").is_file() {
        return Err(format!("handover marker creation failed: {ho_ev:?}").into());
    }

    chan.send_frame(WireFrame::with_payload(
        1,
        5,
        WirePayload::UpdaterCommand(UpdaterCommandFrame {
            command_id: "upd-slots-preserve".to_string(),
            action: "query_slots".to_string(),
            security_floor: 1,
            payload: Vec::new(),
        }),
    ))?;
    let q2 = chan.recv_frame()?;
    let Some(WirePayload::UpdaterEvent(q2_ev)) = q2.payload else {
        return Err("expected UpdaterEvent on query_slots".into());
    };
    if !q2_ev.handover_active {
        return Err("query_slots must be non-destructive to active handover marker".into());
    }

    chan.send_frame(WireFrame::with_payload(
        1,
        6,
        WirePayload::UpdaterCommand(UpdaterCommandFrame {
            command_id: "upd-ho-consume-1".to_string(),
            action: "consume_handover".to_string(),
            security_floor: 1,
            payload: Vec::new(),
        }),
    ))?;
    let c1_reply = chan.recv_frame()?;
    let Some(WirePayload::UpdaterEvent(c1_ev)) = c1_reply.payload else {
        return Err("expected UpdaterEvent on first consume_handover".into());
    };
    if !c1_ev.ok || c1_ev.handover_active {
        return Err(format!("expected valid consume_handover once: {c1_ev:?}").into());
    }

    chan.send_frame(WireFrame::with_payload(
        1,
        7,
        WirePayload::UpdaterCommand(UpdaterCommandFrame {
            command_id: "upd-ho-consume-2".to_string(),
            action: "consume_handover".to_string(),
            security_floor: 1,
            payload: Vec::new(),
        }),
    ))?;
    let c2_reply = chan.recv_frame()?;
    let Some(WirePayload::UpdaterEvent(c2_ev)) = c2_reply.payload else {
        return Err("expected UpdaterEvent on replay consume_handover".into());
    };
    if c2_ev.ok {
        return Err(format!("replay consume_handover must fail closed: {c2_ev:?}").into());
    }

    // Verify P7 pack purity enforcement rejects forbidden fields fail-closed.
    chan.send_frame(WireFrame::with_payload(
        1,
        6,
        WirePayload::UpdaterCommand(UpdaterCommandFrame {
            command_id: "upd-p7-1".to_string(),
            action: "verify_pack_p7".to_string(),
            security_floor: 1,
            payload: br#"{"executablePath":"/bin/sh"}"#.to_vec(),
        }),
    ))?;
    let p7_reply = chan.recv_frame()?;
    let Some(WirePayload::UpdaterEvent(p7_ev)) = p7_reply.payload else {
        return Err("expected UpdaterEvent on verify_pack_p7".into());
    };
    if p7_ev.ok || p7_ev.error_code != "GRDR-UPDATER-0003" {
        return Err(format!("expected P7 purity rejection, got {p7_ev:?}").into());
    }

    drop(chan);
    drop(child);
    // Uninstall: deletes the journal key, from the host's TPM too, once the worker has stopped.
    let removed = store
        .command(exe)
        .args([
            "remove-journal-key",
            "--install-profile",
            "user",
            "--state-root",
        ])
        .arg(&root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !removed.success() || root.join("slots.journal.json").exists() {
        return Err("remove-journal-key must delete the journals and the key".into());
    }
    Ok(())
}

fn run_updater_worker_pinned_security_checks() -> Result<(), Box<dyn Error>> {
    let now = jiff::Timestamp::from_second(1_760_000_000)?;
    let clock = ManualClock::new(now, std::time::Duration::from_secs(10));
    let root = unique_test_dir("grdr-updater-pin");
    let _ = std::fs::remove_dir_all(&root);

    let root_signer = SigningKeypair::generate()?;
    let role_signer = SigningKeypair::generate()?;
    let mut keys = std::collections::BTreeMap::new();
    keys.insert(
        root_signer.key_id().to_string(),
        TrustedKeyInfo {
            key_id: root_signer.key_id().to_string(),
            public_key_b64: root_signer.public_key_b64(),
            purposes: Vec::new(),
        },
    );
    keys.insert(
        role_signer.key_id().to_string(),
        TrustedKeyInfo {
            key_id: role_signer.key_id().to_string(),
            public_key_b64: role_signer.public_key_b64(),
            purposes: Vec::new(),
        },
    );
    let expires = now.checked_add(jiff::Span::new().seconds(86_400))?;
    let mut roles = std::collections::BTreeMap::new();
    for r in [
        TufRole::Root,
        TufRole::Timestamp,
        TufRole::Snapshot,
        TufRole::Targets,
        TufRole::Binaries,
    ] {
        roles.insert(
            r,
            RootKeyRole {
                key_ids: vec![if r == TufRole::Root {
                    root_signer.key_id().to_string()
                } else {
                    role_signer.key_id().to_string()
                }],
                threshold: 1,
            },
        );
    }
    let project_root = sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Project,
            version: 1,
            expires,
            keys,
            roles,
            consistent_snapshot: None,
        },
        &[&root_signer],
    )?;

    // Unpinned worker must refuse verify_and_activate.
    let unpinned_dir = root.join("unpinned");
    let mut unpinned = UpdaterWorkerState::open(unpinned_dir)?;
    let unpinned_ev = unpinned.handle_command(
        &UpdaterCommandFrame {
            command_id: "unpinned-1".to_string(),
            action: "verify_and_activate".to_string(),
            security_floor: 1,
            payload: b"{}".to_vec(),
        },
        &clock,
    );
    if unpinned_ev.ok {
        return Err("unpinned worker must reject verify_and_activate".into());
    }

    // Pinned worker activates v2 cleanly on SlotB and rejects disallowed DSSE payload_type.
    let pinned_dir = root.join("pinned");
    let mut pinned = UpdaterWorkerState::open_with_config(
        pinned_dir,
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            install_profile: grdr_model::InstallProfile::User,
            project_root: Some(project_root.clone()),
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
        },
        &clock,
    )?;

    let v2 = b"signed-slot-b-v2";
    let sha_v2 = canonical_sha256(v2);
    let mut targets_map = std::collections::BTreeMap::new();
    targets_map.insert(
        "bin/grdrd".to_string(),
        TargetDescriptor {
            role: TufRole::Binaries,
            pack_kind: PackKind::Binary,
            signer_class: grdr_update::SignerClass::ProjectBinaries,
            version: "0.2.0".to_string(),
            generation: 2,
            sha256: sha_v2.clone(),
            length: u64::try_from(v2.len())?,
        },
    );
    let bins = sign_metadata(
        TargetsMetadata {
            role: TufRole::Binaries,
            version: 2,
            expires,
            targets: targets_map.clone(),
        },
        &[&role_signer],
    )?;
    let targets = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: 2,
            expires,
            targets: targets_map,
        },
        &[&role_signer],
    )?;
    let bin_bytes = serde_json::to_vec(&bins.signed)?;
    let tgt_bytes = serde_json::to_vec(&targets.signed)?;
    let mut snap_meta_map = std::collections::BTreeMap::new();
    snap_meta_map.insert(
        TufRole::Targets,
        SnapshotTargetRef {
            version: 2,
            sha256: canonical_sha256(&tgt_bytes),
            length: u64::try_from(tgt_bytes.len())?,
        },
    );
    snap_meta_map.insert(
        TufRole::Binaries,
        SnapshotTargetRef {
            version: 2,
            sha256: canonical_sha256(&bin_bytes),
            length: u64::try_from(bin_bytes.len())?,
        },
    );
    let snapshot = sign_metadata(
        SnapshotMetadata {
            version: 2,
            expires,
            meta: snap_meta_map,
            published_unix_s: Some(now.as_second()),
        },
        &[&role_signer],
    )?;
    let snap_bytes = serde_json::to_vec(&snapshot.signed)?;
    let timestamp = sign_metadata(
        TimestampMetadata {
            version: 2,
            expires,
            snapshot: SnapshotTargetRef {
                version: 2,
                sha256: canonical_sha256(&snap_bytes),
                length: u64::try_from(snap_bytes.len())?,
            },
        },
        &[&role_signer],
    )?;

    let stmt_bytes = serde_json::to_vec(&DsseTargetStatement {
        target_path: "bin/grdrd".to_string(),
        sha256: sha_v2.clone(),
        length: u64::try_from(v2.len())?,
    })?;
    let bad_dsse = sign_dsse_envelope(
        "application/vnd.evil.unknown+json",
        &stmt_bytes,
        &[&role_signer],
    )?;
    let bad_ev = pinned.handle_command(
        &UpdaterCommandFrame {
            command_id: "bad-dsse-type".to_string(),
            action: "verify_and_activate".to_string(),
            security_floor: 99,
            payload: serde_json::to_vec(&serde_json::json!({
                "channel": "binary",
                "target_path": "bin/grdrd",
                "component_name": "grdr-daemon",
                "artifact_bytes": v2.to_vec(),
                "timestamp": timestamp,
                "snapshot": snapshot,
                "targets": targets,
                "binaries_targets": bins,
                "dsse_envelope": bad_dsse
            }))?,
        },
        &clock,
    );
    if bad_ev.ok {
        return Err("disallowed DSSE payload_type must fail closed".into());
    }

    // Idle confirm_commit must fail closed, and UNC handover path must fail before canonicalize.
    let idle_commit = pinned.handle_command(
        &UpdaterCommandFrame {
            command_id: "idle-commit".to_string(),
            action: "confirm_commit".to_string(),
            security_floor: 1,
            payload: Vec::new(),
        },
        &clock,
    );
    if idle_commit.ok {
        return Err("confirm_commit without pending activation must fail closed".into());
    }
    let unc_ho = pinned.handle_command(
        &UpdaterCommandFrame {
            command_id: "unc-handover".to_string(),
            action: "prepare_handover".to_string(),
            security_floor: 1,
            payload: serde_json::to_vec(&serde_json::json!({
                "slot": "slot_a",
                "binary_path": r"\\attacker.example\share\grdrd.exe",
                "expected_sha256": canonical_sha256(b"grdr-initial-slot-a"),
                "window_ms": 1800
            }))?,
        },
        &clock,
    );
    if unc_ho.ok {
        return Err("UNC network path in prepare_handover must fail closed".into());
    }

    // Signed statement security_floor > artifact generation must fail closed cleanly.
    let over_floor_stmt = serde_json::to_vec(&serde_json::json!({
        "target_path": "bin/grdrd",
        "sha256": sha_v2,
        "length": v2.len(),
        "security_floor": 99
    }))?;
    let over_floor_dsse = sign_dsse_envelope(
        "application/vnd.grdr.binary-manifest+json",
        &over_floor_stmt,
        &[&role_signer],
    )?;
    let over_floor_ev = pinned.handle_command(
        &UpdaterCommandFrame {
            command_id: "over-floor".to_string(),
            action: "verify_and_activate".to_string(),
            security_floor: 1,
            payload: serde_json::to_vec(&serde_json::json!({
                "channel": "binary",
                "target_path": "bin/grdrd",
                "component_name": "grdr-daemon",
                "artifact_bytes": v2.to_vec(),
                "timestamp": timestamp,
                "snapshot": snapshot,
                "targets": targets,
                "binaries_targets": bins,
                "dsse_envelope": over_floor_dsse
            }))?,
        },
        &clock,
    );
    if over_floor_ev.ok {
        return Err("signed floor exceeding target generation must fail closed".into());
    }

    // When dist.toml publisher pins are unenrolled (`require_platform_signature = false`, no pins),
    // `--self-test` still rejects invalid non-executable bytes (GRDR-UPDATER-0018); when enrolled
    // (or `pgp_keyring` / `require_platform_signature = true`), unsigned binaries fail signature check (GRDR-UPDATER-0017).
    let ok_dsse = sign_dsse_envelope(
        "application/vnd.grdr.binary-manifest+json",
        &stmt_bytes,
        &[&role_signer],
    )?;
    let unenrolled_bin_ev = pinned.handle_command(
        &UpdaterCommandFrame {
            command_id: "unsigned-bin-unenrolled-v2".to_string(),
            action: "verify_and_activate".to_string(),
            security_floor: 99,
            payload: serde_json::to_vec(&serde_json::json!({
                "channel": "binary",
                "target_path": "bin/grdrd",
                "component_name": "grdr-daemon",
                "snapshot_published_unix_s": now.as_second(),
                "artifact_bytes": v2.to_vec(),
                "timestamp": timestamp,
                "snapshot": snapshot,
                "targets": targets,
                "binaries_targets": bins,
                "dsse_envelope": ok_dsse
            }))?,
        },
        &clock,
    );
    if unenrolled_bin_ev.ok || unenrolled_bin_ev.error_code != "GRDR-UPDATER-0018" {
        return Err(format!(
            "expected GRDR-UPDATER-0018 when unenrolled --self-test runs on raw bytes, got {unenrolled_bin_ev:?}"
        )
        .into());
    }

    let mut enforced_trust = grdr_peer_os::binary_sig::load_embedded_dist_manifest()?.trust;
    enforced_trust.require_platform_signature = true;
    let mut enforced = UpdaterWorkerState::open_with_runtime_options(
        root.join("pinned-enforced"),
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            install_profile: grdr_model::InstallProfile::User,
            project_root: Some(project_root.clone()),
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
        },
        grdr_updater::worker::UpdaterWorkerRuntimeOptions {
            platform_trust: Some(enforced_trust),
            ..Default::default()
        },
        &clock,
    )?;
    let unsigned_bin_ev = enforced.handle_command(
        &UpdaterCommandFrame {
            command_id: "unsigned-bin-v2".to_string(),
            action: "verify_and_activate".to_string(),
            security_floor: 99,
            payload: serde_json::to_vec(&serde_json::json!({
                "channel": "binary",
                "target_path": "bin/grdrd",
                "component_name": "grdr-daemon",
                "artifact_bytes": v2.to_vec(),
                "timestamp": timestamp,
                "snapshot": snapshot,
                "targets": targets,
                "binaries_targets": bins,
                "dsse_envelope": ok_dsse
            }))?,
        },
        &clock,
    );
    if unsigned_bin_ev.ok || unsigned_bin_ev.error_code != "GRDR-UPDATER-0017" {
        return Err(format!(
            "expected GRDR-UPDATER-0017 for unsigned binary when platform signature enforced, got {unsigned_bin_ev:?}"
        )
        .into());
    }
    drop(enforced);

    // Signed detection pack activates cleanly at version=2 and persists TUF watermarks across restart.
    let det_bytes = br#"{"rules":[]}"#;
    let det_sha = canonical_sha256(det_bytes);
    let mut det_targets_map = targets_map_clone_with_det(&det_sha, u64::try_from(det_bytes.len())?);
    det_targets_map.insert(
        "bin/grdrd".to_string(),
        TargetDescriptor {
            role: TufRole::Binaries,
            pack_kind: PackKind::Binary,
            signer_class: grdr_update::SignerClass::ProjectBinaries,
            version: "0.2.0".to_string(),
            generation: 2,
            sha256: sha_v2.clone(),
            length: u64::try_from(v2.len())?,
        },
    );
    let det_targets = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: 2,
            expires,
            targets: det_targets_map,
        },
        &[&role_signer],
    )?;
    let det_tgt_bytes = serde_json::to_vec(&det_targets.signed)?;
    let mut det_snap_map = std::collections::BTreeMap::new();
    det_snap_map.insert(
        TufRole::Targets,
        SnapshotTargetRef {
            version: 2,
            sha256: canonical_sha256(&det_tgt_bytes),
            length: u64::try_from(det_tgt_bytes.len())?,
        },
    );
    det_snap_map.insert(
        TufRole::Binaries,
        SnapshotTargetRef {
            version: 2,
            sha256: canonical_sha256(&bin_bytes),
            length: u64::try_from(bin_bytes.len())?,
        },
    );
    let det_snapshot = sign_metadata(
        SnapshotMetadata {
            version: 2,
            expires,
            meta: det_snap_map,
            published_unix_s: Some(now.as_second()),
        },
        &[&role_signer],
    )?;
    let det_snap_bytes = serde_json::to_vec(&det_snapshot.signed)?;
    let det_timestamp = sign_metadata(
        TimestampMetadata {
            version: 2,
            expires,
            snapshot: SnapshotTargetRef {
                version: 2,
                sha256: canonical_sha256(&det_snap_bytes),
                length: u64::try_from(det_snap_bytes.len())?,
            },
        },
        &[&role_signer],
    )?;
    let det_stmt_bytes = serde_json::to_vec(&DsseTargetStatement {
        target_path: "packs/det.json".to_string(),
        sha256: det_sha.clone(),
        length: u64::try_from(det_bytes.len())?,
    })?;
    let det_dsse = sign_dsse_envelope(
        "application/vnd.grdr.pack-manifest+json",
        &det_stmt_bytes,
        &[&role_signer],
    )?;
    let ok_ev = pinned.handle_command(
        &UpdaterCommandFrame {
            command_id: "activate-det-v2".to_string(),
            action: "verify_and_activate".to_string(),
            security_floor: 99,
            payload: serde_json::to_vec(&serde_json::json!({
                "pack_kind": "detection",
                "channel": "detection",
                "target_path": "packs/det.json",
                "component_name": "grdr-daemon",
                "artifact_bytes": det_bytes.to_vec(),
                "timestamp": det_timestamp,
                "snapshot": det_snapshot,
                "targets": det_targets,
                "binaries_targets": bins,
                "dsse_envelope": det_dsse
            }))?,
        },
        &clock,
    );
    if !ok_ev.ok
        || ok_ev.active_slot != "slot_a"
        || ok_ev.security_floor != 1
        || !ok_ev.detail.contains(&det_sha)
    {
        return Err(format!(
            "expected Detection pack activation preserving floor=1, got {ok_ev:?}"
        )
        .into());
    }

    // Drop and reopen worker on same state_root: persisted TUF watermarks survive restart and block v1 rollback.
    drop(pinned);
    let mut reopened = UpdaterWorkerState::open_with_config(
        root.join("pinned"),
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            install_profile: grdr_model::InstallProfile::User,
            project_root: Some(project_root.clone()),
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
        },
        &clock,
    )?;
    let old_targets = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: 1,
            expires,
            targets: std::collections::BTreeMap::new(),
        },
        &[&role_signer],
    )?;
    let stale_replay = reopened.handle_command(
        &UpdaterCommandFrame {
            command_id: "stale-tuf-after-restart".to_string(),
            action: "verify_and_activate".to_string(),
            security_floor: 1,
            payload: serde_json::to_vec(&serde_json::json!({
                "pack_kind": "detection",
                "channel": "detection",
                "target_path": "packs/det.json",
                "component_name": "grdr-daemon",
                "artifact_bytes": det_bytes.to_vec(),
                "timestamp": det_timestamp,
                "snapshot": det_snapshot,
                "targets": old_targets,
                "binaries_targets": bins,
                "dsse_envelope": det_dsse
            }))?,
        },
        &clock,
    );
    if stale_replay.ok {
        return Err("reopened updater must reject TUF metadata version rollback".into());
    }
    drop(reopened);

    // Stage SlotB binary transition in SlotActivationManager and verify 3 worker crashes auto-rollback to SlotA.
    let key_loc = grdr_updater::journal_key::resolve_journal_key_location(
        grdr_model::InstallProfile::User,
        &root.join("pinned"),
    );
    let signer = grdr_updater::journal_key::load_file_signer(
        &key_loc,
        grdr_updater::journal_key::JournalKeyCreation::ExistingOnly,
    )?;
    let boot_id = {
        use grdr_os_clock::Clock as _;
        clock.boot_id()?
    };
    let mut mgr = grdr_updater::slots::SlotActivationManager::open_existing(
        root.join("pinned"),
        UpdateAuthority::SelfManaged,
        signer,
    )?;
    let bin_v2_verified =
        grdr_updater::verify::DualRootVerifier::new(project_root.clone(), None, &clock)?
            .verify_bundle(
                &grdr_updater::verify::StagedUpdateBundle {
                    root_kind: TufRootKind::Project,
                    pack_kind: PackKind::Binary,
                    channel: "binary",
                    target_path: "bin/grdrd",
                    component_name: "grdr-daemon",
                    artifact_bytes: v2,
                    timestamp: &timestamp,
                    snapshot: &snapshot,
                    targets: &targets,
                    binaries_targets: Some(&bins),
                    freshness: None,
                    dsse_envelope: &ok_dsse,
                    compat_matrix: &grdr_compat::CompatMatrix::default_v1(),
                },
                now,
            )?;
    mgr.activate_verified_binary(&bin_v2_verified, None, now.as_second(), &boot_id, 10_000)?;
    drop(mgr);

    let mut crash_worker = UpdaterWorkerState::open_with_config(
        root.join("pinned"),
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            install_profile: grdr_model::InstallProfile::User,
            project_root: Some(project_root.clone()),
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
        },
        &clock,
    )?;

    // 3 crashes within stabilization window auto-rollback cleanly to initial SlotA binary.
    for i in 1..=2 {
        let ev = crash_worker.handle_command(
            &UpdaterCommandFrame {
                command_id: format!("crash-{i}"),
                action: "record_crash".to_string(),
                security_floor: 1,
                payload: Vec::new(),
            },
            &clock,
        );
        if ev.active_slot != "slot_b" {
            return Err(format!("should not rollback before 3 crashes: {ev:?}").into());
        }
    }
    let crash3 = crash_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "crash-3".to_string(),
            action: "record_crash".to_string(),
            security_floor: 1,
            payload: Vec::new(),
        },
        &clock,
    );
    if !crash3.ok
        || crash3.active_slot != "slot_a"
        || !crash3.detail.contains("rolled-back-to:slot_a")
    {
        return Err(format!("3rd crash must rollback to real SlotA: {crash3:?}").into());
    }
    drop(crash_worker);
    let mut after_rollback = UpdaterWorkerState::open_with_config(
        root.join("pinned"),
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            install_profile: grdr_model::InstallProfile::User,
            project_root: Some(project_root),
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
        },
        &clock,
    )?;
    let rolled_q = after_rollback.handle_command(
        &UpdaterCommandFrame {
            command_id: "q-post-rollback".to_string(),
            action: "query_slots".to_string(),
            security_floor: 1,
            payload: Vec::new(),
        },
        &clock,
    );
    if !rolled_q.ok || rolled_q.active_slot != "slot_a" {
        return Err(format!("reopen after baseline rollback failed: {rolled_q:?}").into());
    }
    let _ = UpdateSlot::SlotA;
    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}

fn targets_map_clone_with_det(
    sha: &str,
    len: u64,
) -> std::collections::BTreeMap<String, TargetDescriptor> {
    let mut map = std::collections::BTreeMap::new();
    map.insert(
        "packs/det.json".to_string(),
        TargetDescriptor {
            role: TufRole::Targets,
            pack_kind: PackKind::Detection,
            signer_class: grdr_update::SignerClass::ProjectContent,
            version: "0.2.0".to_string(),
            generation: 2,
            sha256: sha.to_string(),
            length: len,
        },
    );
    map
}

#[test]
fn updater_rejects_duplicate_dsse_keys_and_tampered_freshness_statement() {
    use grdr_compat::CompatMatrix;
    use grdr_update::{DsseLimits, FreshnessStatement};
    use grdr_updater::verify::{DualRootVerifier, StagedUpdateBundle};

    let now = jiff::Timestamp::from_second(1_760_000_000).unwrap();
    let expires = now.checked_add(jiff::Span::new().seconds(86_400)).unwrap();
    let root_kp = SigningKeypair::generate().unwrap();
    let dup_kp = SigningKeypair::generate().unwrap();
    let fleet_kp = SigningKeypair::generate().unwrap();

    // Build root where two distinct key_ids carry identical [u8; 32] public key material (with whitespace).
    let mut keys = std::collections::BTreeMap::new();
    keys.insert(
        root_kp.key_id().to_string(),
        TrustedKeyInfo {
            key_id: root_kp.key_id().to_string(),
            public_key_b64: root_kp.public_key_b64(),
            purposes: Vec::new(),
        },
    );
    keys.insert(
        "alias-1".to_string(),
        TrustedKeyInfo {
            key_id: "alias-1".to_string(),
            public_key_b64: dup_kp.public_key_b64(),
            purposes: Vec::new(),
        },
    );
    keys.insert(
        "alias-2".to_string(),
        TrustedKeyInfo {
            key_id: "alias-2".to_string(),
            public_key_b64: format!(" {} ", dup_kp.public_key_b64()),
            purposes: Vec::new(),
        },
    );
    let mut roles = std::collections::BTreeMap::new();
    for r in [
        TufRole::Root,
        TufRole::Timestamp,
        TufRole::Snapshot,
        TufRole::Targets,
    ] {
        roles.insert(
            r,
            RootKeyRole {
                key_ids: vec![root_kp.key_id().to_string()],
                threshold: 1,
            },
        );
    }
    roles.insert(
        TufRole::Binaries,
        RootKeyRole {
            key_ids: vec!["alias-1".to_string(), "alias-2".to_string()],
            threshold: 2,
        },
    );
    let dup_proj_root = sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Project,
            version: 1,
            expires,
            keys: keys.clone(),
            roles,
            consistent_snapshot: None,
        },
        &[&root_kp],
    )
    .unwrap();
    let mut dup_verifier = DualRootVerifier::with_timestamp(dup_proj_root, None, now).unwrap();
    let bin = b"dup-key-test";
    let sha = canonical_sha256(bin);
    let mut tmap = std::collections::BTreeMap::new();
    tmap.insert(
        "bin/grdrd".to_string(),
        TargetDescriptor {
            role: TufRole::Binaries,
            pack_kind: PackKind::Binary,
            signer_class: grdr_update::SignerClass::ProjectBinaries,
            version: "0.2.0".to_string(),
            generation: 2,
            sha256: sha.clone(),
            length: u64::try_from(bin.len()).unwrap(),
        },
    );
    let bins = sign_metadata(
        TargetsMetadata {
            role: TufRole::Binaries,
            version: 1,
            expires,
            targets: tmap.clone(),
        },
        &[&root_kp],
    )
    .unwrap();
    let tgts = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: 1,
            expires,
            targets: tmap,
        },
        &[&root_kp],
    )
    .unwrap();
    let bins_b = serde_json::to_vec(&bins.signed).unwrap();
    let tgts_b = serde_json::to_vec(&tgts.signed).unwrap();
    let mut smap = std::collections::BTreeMap::new();
    smap.insert(
        TufRole::Targets,
        SnapshotTargetRef {
            version: 1,
            sha256: canonical_sha256(&tgts_b),
            length: u64::try_from(tgts_b.len()).unwrap(),
        },
    );
    smap.insert(
        TufRole::Binaries,
        SnapshotTargetRef {
            version: 1,
            sha256: canonical_sha256(&bins_b),
            length: u64::try_from(bins_b.len()).unwrap(),
        },
    );
    let snap = sign_metadata(
        SnapshotMetadata {
            version: 1,
            expires,
            meta: smap,
            published_unix_s: Some(now.as_second()),
        },
        &[&root_kp],
    )
    .unwrap();
    let snap_b = serde_json::to_vec(&snap.signed).unwrap();
    let ts = sign_metadata(
        TimestampMetadata {
            version: 1,
            expires,
            snapshot: SnapshotTargetRef {
                version: 1,
                sha256: canonical_sha256(&snap_b),
                length: u64::try_from(snap_b.len()).unwrap(),
            },
        },
        &[&root_kp],
    )
    .unwrap();
    let stmt_b = serde_json::to_vec(&DsseTargetStatement {
        target_path: "bin/grdrd".to_string(),
        sha256: sha,
        length: u64::try_from(bin.len()).unwrap(),
    })
    .unwrap();
    let dsse = sign_dsse_envelope(
        "application/vnd.grdr.binary-manifest+json",
        &stmt_b,
        &[&dup_kp],
    )
    .unwrap();
    let matrix = CompatMatrix::default_v1();
    assert!(
        dup_verifier
            .verify_bundle(
                &StagedUpdateBundle {
                    root_kind: TufRootKind::Project,
                    pack_kind: PackKind::Binary,
                    channel: "binary",
                    target_path: "bin/grdrd",
                    component_name: "grdr-daemon",
                    artifact_bytes: bin,
                    timestamp: &ts,
                    snapshot: &snap,
                    targets: &tgts,
                    binaries_targets: Some(&bins),
                    freshness: None,
                    dsse_envelope: &dsse,
                    compat_matrix: &matrix,
                },
                now,
            )
            .is_err(),
        "duplicate/whitespace [u8; 32] keys must fail closed before reaching threshold=2"
    );

    // Tampered FreshnessStatement on otherwise valid unexpired chain must fail closed.
    let mut clean_keys = std::collections::BTreeMap::new();
    clean_keys.insert(
        root_kp.key_id().to_string(),
        TrustedKeyInfo {
            key_id: root_kp.key_id().to_string(),
            public_key_b64: root_kp.public_key_b64(),
            purposes: Vec::new(),
        },
    );
    let mut clean_roles = std::collections::BTreeMap::new();
    for r in [
        TufRole::Root,
        TufRole::Timestamp,
        TufRole::Snapshot,
        TufRole::Targets,
        TufRole::Binaries,
    ] {
        clean_roles.insert(
            r,
            RootKeyRole {
                key_ids: vec![root_kp.key_id().to_string()],
                threshold: 1,
            },
        );
    }
    let clean_proj = sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Project,
            version: 1,
            expires,
            keys: clean_keys,
            roles: clean_roles,
            consistent_snapshot: None,
        },
        &[&root_kp],
    )
    .unwrap();
    let mut dep_keys = std::collections::BTreeMap::new();
    dep_keys.insert(
        fleet_kp.key_id().to_string(),
        TrustedKeyInfo {
            key_id: fleet_kp.key_id().to_string(),
            public_key_b64: fleet_kp.public_key_b64(),
            purposes: Vec::new(),
        },
    );
    let mut dep_roles = std::collections::BTreeMap::new();
    for r in [
        TufRole::Root,
        TufRole::Timestamp,
        TufRole::Snapshot,
        TufRole::Targets,
        TufRole::Fleet,
    ] {
        dep_roles.insert(
            r,
            RootKeyRole {
                key_ids: vec![fleet_kp.key_id().to_string()],
                threshold: 1,
            },
        );
    }
    let dep_root = sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Deployment,
            version: 1,
            expires,
            keys: dep_keys,
            roles: dep_roles,
            consistent_snapshot: None,
        },
        &[&fleet_kp],
    )
    .unwrap();
    let fv_unpinned_id =
        DualRootVerifier::with_timestamp(clean_proj.clone(), Some(dep_root.clone()), now)
            .unwrap()
            .with_dsse_limits(DsseLimits::from_limits().expect("embedded limits"));
    let mut fv = DualRootVerifier::with_timestamp(clean_proj, Some(dep_root), now)
        .unwrap()
        .with_deployment_id("dep-1")
        .unwrap()
        .with_dsse_limits(DsseLimits::from_limits().expect("embedded limits"));
    let valid_dsse = sign_dsse_envelope(
        "application/vnd.grdr.binary-manifest+json",
        &stmt_b,
        &[&root_kp],
    )
    .unwrap();
    let valid_freshness = sign_metadata(
        FreshnessStatement {
            deployment_id: "dep-1".to_string(),
            issued_at: now,
            expires,
            project_root_version: 1,
            project_snapshot_version: 1,
            project_snapshot_sha256: canonical_sha256(&snap_b),
            imported_at: now,
        },
        &[&fleet_kp],
    )
    .unwrap();
    let mut ts_short = ts.signed.clone();
    ts_short.expires = jiff::Timestamp::from_second(now.as_second().saturating_sub(60)).unwrap();
    let expired_ts = sign_metadata(ts_short, &[&root_kp]).unwrap();
    let mut fv_unpinned_mut = fv_unpinned_id;
    assert!(
        fv_unpinned_mut
            .verify_bundle(
                &StagedUpdateBundle {
                    root_kind: TufRootKind::Project,
                    pack_kind: PackKind::Binary,
                    channel: "binary",
                    target_path: "bin/grdrd",
                    component_name: "grdr-daemon",
                    artifact_bytes: bin,
                    timestamp: &expired_ts,
                    snapshot: &snap,
                    targets: &tgts,
                    binaries_targets: Some(&bins),
                    freshness: Some(&valid_freshness),
                    dsse_envelope: &valid_dsse,
                    compat_matrix: &matrix,
                },
                now,
            )
            .is_err(),
        "FreshnessStatement must fail closed without pinned deployment_id"
    );
    let mut bad_freshness = valid_freshness;
    bad_freshness.signatures[0].sig = "AAAA".to_string();
    assert!(
        fv.verify_bundle(
            &StagedUpdateBundle {
                root_kind: TufRootKind::Project,
                pack_kind: PackKind::Binary,
                channel: "binary",
                target_path: "bin/grdrd",
                component_name: "grdr-daemon",
                artifact_bytes: bin,
                timestamp: &ts,
                snapshot: &snap,
                targets: &tgts,
                binaries_targets: Some(&bins),
                freshness: Some(&bad_freshness),
                dsse_envelope: &valid_dsse,
                compat_matrix: &matrix,
            },
            now,
        )
        .is_err(),
        "tampered FreshnessStatement signature must fail closed"
    );
}

#[test]
fn updater_worker_rotate_root_supports_chain_and_rejects_ambiguous_directive() {
    use grdr_model::SigningKeypairExt as _;

    let dir = unique_test_dir("grdr-worker-rotchain");
    let _ = std::fs::remove_dir_all(&dir);

    let now = jiff::Timestamp::from_second(1_760_000_000).unwrap();
    let past = now.checked_sub(jiff::Span::new().seconds(600)).unwrap();
    let future = now.checked_add(jiff::Span::new().seconds(86_400)).unwrap();
    let clock = ManualClock::new(now, std::time::Duration::from_secs(1));

    let k1 = SigningKeypair::generate().unwrap();
    let k2 = SigningKeypair::generate().unwrap();
    let k3 = SigningKeypair::generate().unwrap();
    let mk_root =
        |version: u64, exp: jiff::Timestamp, kp: &SigningKeypair, signers: &[&SigningKeypair]| {
            let mut roles = std::collections::BTreeMap::new();
            for r in [
                TufRole::Root,
                TufRole::Timestamp,
                TufRole::Snapshot,
                TufRole::Targets,
                TufRole::Binaries,
            ] {
                roles.insert(
                    r,
                    RootKeyRole {
                        key_ids: vec![kp.key_id().to_string()],
                        threshold: 1,
                    },
                );
            }
            sign_metadata(
                RootMetadata {
                    root_kind: TufRootKind::Project,
                    version,
                    expires: exp,
                    keys: std::collections::BTreeMap::from([(
                        kp.key_id().to_string(),
                        kp.public_info(),
                    )]),
                    roles,
                    consistent_snapshot: None,
                },
                signers,
            )
            .unwrap()
        };

    let v1 = mk_root(1, future, &k1, &[&k1]);
    let v2_expired = mk_root(2, past, &k2, &[&k1, &k2]);
    let v3_valid = mk_root(3, future, &k3, &[&k2, &k3]);

    let mut worker = UpdaterWorkerState::open_with_config(
        dir.clone(),
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            install_profile: grdr_model::InstallProfile::User,
            project_root: Some(v1),
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
        },
        &clock,
    )
    .unwrap();

    for bad_payload in [
        serde_json::json!({ "root_kind": "project" }),
        serde_json::json!({ "root_kind": "project", "next_root": v2_expired, "roots": [&v2_expired, &v3_valid] }),
    ] {
        let ev = worker.handle_command(
            &UpdaterCommandFrame {
                command_id: "rot-bad".to_string(),
                action: "rotate_root".to_string(),
                security_floor: 0,
                payload: serde_json::to_vec(&bad_payload).unwrap(),
            },
            &clock,
        );
        assert!(
            !ev.ok,
            "invalid rotate_root directive must fail closed: {ev:?}"
        );
    }

    let ok_ev = worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "rot-chain".to_string(),
            action: "rotate_root".to_string(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "root_kind": "project",
                "roots": [v2_expired, v3_valid],
            }))
            .unwrap(),
        },
        &clock,
    );
    assert!(ok_ev.ok && ok_ev.detail == "root-rotated", "{ok_ev:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn updater_worker_recovers_expired_persisted_project_root_via_rotate_root() {
    use grdr_model::SigningKeypairExt as _;

    let dir = unique_test_dir("grdr-worker-exp-rec");
    let _ = std::fs::remove_dir_all(&dir);

    let t0 = jiff::Timestamp::from_second(1_760_000_000).unwrap();
    let short_exp = t0.checked_add(jiff::Span::new().seconds(60)).unwrap();
    let later = t0.checked_add(jiff::Span::new().seconds(120)).unwrap();
    let future = later
        .checked_add(jiff::Span::new().seconds(86_400))
        .unwrap();
    let c0 = ManualClock::new(t0, std::time::Duration::from_secs(1));
    let c_later = ManualClock::new(later, std::time::Duration::from_secs(2));

    let k1 = SigningKeypair::generate().unwrap();
    let k2 = SigningKeypair::generate().unwrap();
    let k3 = SigningKeypair::generate().unwrap();
    let mk_root =
        |version: u64, exp: jiff::Timestamp, kp: &SigningKeypair, signers: &[&SigningKeypair]| {
            let mut roles = std::collections::BTreeMap::new();
            for r in [
                TufRole::Root,
                TufRole::Timestamp,
                TufRole::Snapshot,
                TufRole::Targets,
                TufRole::Binaries,
            ] {
                roles.insert(
                    r,
                    RootKeyRole {
                        key_ids: vec![kp.key_id().to_string()],
                        threshold: 1,
                    },
                );
            }
            sign_metadata(
                RootMetadata {
                    root_kind: TufRootKind::Project,
                    version,
                    expires: exp,
                    keys: std::collections::BTreeMap::from([(
                        kp.key_id().to_string(),
                        kp.public_info(),
                    )]),
                    roles,
                    consistent_snapshot: None,
                },
                signers,
            )
            .unwrap()
        };

    let v1_short = mk_root(1, short_exp, &k1, &[&k1]);
    let v2_exp = mk_root(2, short_exp, &k2, &[&k1, &k2]);
    let v3_valid = mk_root(3, future, &k3, &[&k2, &k3]);

    drop(
        UpdaterWorkerState::open_with_config(
            dir.clone(),
            UpdaterWorkerConfig {
                authority: UpdateAuthority::SelfManaged,
                install_profile: grdr_model::InstallProfile::User,
                project_root: Some(v1_short.clone()),
                deployment_root: None,
                deployment_id: None,
                journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
            },
            &c0,
        )
        .unwrap(),
    );

    let mut expired_worker = UpdaterWorkerState::open_with_config(
        dir.clone(),
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            install_profile: grdr_model::InstallProfile::User,
            project_root: Some(v1_short.clone()),
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
        },
        &c_later,
    )
    .expect("worker with expired persisted root opens into fail-closed recovery mode");

    let blocked = expired_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "verify-blocked".to_string(),
            action: "verify_and_activate".to_string(),
            security_floor: 0,
            payload: b"{}".to_vec(),
        },
        &c_later,
    );
    assert!(
        !blocked.ok && blocked.detail.contains("rotate_root recovery required"),
        "{blocked:?}"
    );

    let wrong_kind = expired_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "recover-wrong-kind".to_string(),
            action: "rotate_root".to_string(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "root_kind": "deployment",
                "next_root": v2_exp,
            }))
            .unwrap(),
        },
        &c_later,
    );
    assert!(
        !wrong_kind.ok && wrong_kind.detail.contains("TufRootKind::Project recovery"),
        "{wrong_kind:?}"
    );

    let mut bad_v2_meta = v2_exp.signed.clone();
    bad_v2_meta.version = 99;
    let forged_v2 = sign_metadata(bad_v2_meta, &[&k1]).unwrap();
    let failed_rec = expired_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "recover-bad-chain".to_string(),
            action: "rotate_root".to_string(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "root_kind": "project",
                "next_root": forged_v2,
            }))
            .unwrap(),
        },
        &c_later,
    );
    assert!(!failed_rec.ok, "forged recovery must fail closed");

    let still_blocked = expired_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "verify-still-blocked".to_string(),
            action: "verify_and_activate".to_string(),
            security_floor: 0,
            payload: b"{}".to_vec(),
        },
        &c_later,
    );
    assert!(
        !still_blocked.ok
            && still_blocked
                .detail
                .contains("rotate_root recovery required"),
        "failed recovery must leave worker in fail-closed recovery state: {still_blocked:?}"
    );

    let recovered = expired_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "recover-chain".to_string(),
            action: "rotate_root".to_string(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "root_kind": "project",
                "roots": [v2_exp, v3_valid.clone()],
            }))
            .unwrap(),
        },
        &c_later,
    );
    assert!(
        recovered.ok && recovered.detail == "root-rotated",
        "{recovered:?}"
    );

    drop(expired_worker);
    let reopened = UpdaterWorkerState::open_with_config(
        dir.clone(),
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            install_profile: grdr_model::InstallProfile::User,
            project_root: Some(v1_short.clone()),
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
        },
        &c_later,
    )
    .expect("reopening after recovery succeeds");
    drop(reopened);

    std::fs::write(dir.join("tuf-state.journal.json"), b"{tampered-journal").unwrap();
    assert!(
        UpdaterWorkerState::open_with_config(
            dir.clone(),
            UpdaterWorkerConfig {
                authority: UpdateAuthority::SelfManaged,
                install_profile: grdr_model::InstallProfile::User,
                project_root: Some(v1_short),
                deployment_root: None,
                deployment_id: None,
                journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
            },
            &c_later,
        )
        .is_err(),
        "tampered journal must fail closed instead of entering recovery"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn updater_worker_handles_grdrpack_zstd_patch_self_test_pin_pause_and_rollback() {
    use grdr_os_clock::Clock;
    use grdr_update::grdrpack::{GrdrPackBuildSpec, build_grdrpack, encode_grdrpack_delta};
    use grdr_updater::pack_stage::{
        PreparedArtifact, prepare_binary_artifact, resolve_staged_payload_bytes,
        verify_staged_slot_executable,
    };

    let now = jiff::Timestamp::from_second(1_760_000_000).unwrap();
    let clock = ManualClock::new(now, std::time::Duration::from_secs(5));
    let root = unique_test_dir("grdr-updater-pack-it");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // 1. Build base + target .grdrpack and verify zstd --patch-from reconstruction + tar extraction.
    let bin_name = if cfg!(windows) {
        "grdr-daemon.exe"
    } else {
        "grdr-daemon"
    };
    let base_files = vec![(
        bin_name.to_string(),
        0o755u32,
        b"MZ-base-daemon-image-v1".to_vec(),
    )];
    let base_spec = GrdrPackBuildSpec {
        pack_id: "grdr-daemon".to_string(),
        kind: PackKind::Binary,
        version: "0.1.0".to_string(),
        generation: 1,
        target_platform: Some(if cfg!(windows) {
            "windows-x86_64".to_string()
        } else {
            "linux-x86_64".to_string()
        }),
        entry_binary: Some(bin_name.to_string()),
        binary_signature_path: None,
        delta_base_sha256: None,
    };
    let base_pack = build_grdrpack(&base_spec, &base_files).unwrap();
    let base_pack_path = root.join("base.grdrpack");
    std::fs::write(&base_pack_path, &base_pack).unwrap();

    let next_files = vec![
        (
            bin_name.to_string(),
            0o755u32,
            b"MZ-next-daemon-image-v2".to_vec(),
        ),
        ("helper.dat".to_string(), 0o644u32, b"helper-bytes".to_vec()),
    ];
    let next_spec = GrdrPackBuildSpec {
        pack_id: "grdr-daemon".to_string(),
        kind: PackKind::Binary,
        version: "0.2.0".to_string(),
        generation: 2,
        target_platform: Some(if cfg!(windows) {
            "windows-x86_64".to_string()
        } else {
            "linux-x86_64".to_string()
        }),
        entry_binary: Some(bin_name.to_string()),
        binary_signature_path: None,
        delta_base_sha256: Some(canonical_sha256(&base_pack)),
    };
    let next_pack = build_grdrpack(&next_spec, &next_files).unwrap();
    let patch_bytes = encode_grdrpack_delta(&base_pack, &next_pack).unwrap();
    let patch_path = root.join("next.patch");
    std::fs::write(&patch_path, &patch_bytes).unwrap();

    let (reconstructed, was_delta) = resolve_staged_payload_bytes(
        &root,
        None,
        Some(std::path::Path::new("next.patch")),
        Some(&base_pack_path),
        None,
    )
    .unwrap();
    assert!(was_delta);
    assert_eq!(reconstructed, next_pack);
    let PreparedArtifact::PackDirectory {
        files,
        entry_rel_path,
        ..
    } = prepare_binary_artifact(&reconstructed, "0.2.0", 2).unwrap()
    else {
        panic!("expected PackDirectory for .grdrpack payload");
    };
    assert_eq!(entry_rel_path, bin_name);
    assert!(files.contains_key("pack.grdrpack"));
    assert!(files.contains_key(bin_name));
    assert!(files.contains_key("helper.dat"));

    // 2. Verify staged slot executable failure refuses activation (both invalid sig & failing --self-test).
    let slot_dir = root.join("bad-slot");
    std::fs::create_dir_all(&slot_dir).unwrap();
    let bad_bin = slot_dir.join(bin_name);
    std::fs::write(&bad_bin, b"not-a-valid-binary").unwrap();
    let sig_err = verify_staged_slot_executable(
        &slot_dir,
        &bad_bin,
        None,
        grdr_updater::pack_stage::PlatformSignatureEnforcement::Required(
            grdr_updater::pack_stage::BinarySignaturePin::default(),
        ),
        2_000,
    )
    .expect_err("required enforcement must fail closed");
    assert_eq!(sig_err.code(), "GRDR-UPDATER-0017");
    let selftest_err = verify_staged_slot_executable(
        &slot_dir,
        &bad_bin,
        None,
        grdr_updater::pack_stage::PlatformSignatureEnforcement::OptionalWhenUnenrolled,
        2_000,
    )
    .expect_err("unenrolled self-test must still run and fail on invalid binary");
    assert_eq!(selftest_err.code(), "GRDR-UPDATER-0018");

    // 3. Verify pin, pause, last_report, rollback, and UpdateAuthority::{Managed, Image} worker actions.
    let worker_dir = root.join("worker");
    let worker = UpdaterWorkerState::open_with_config(
        worker_dir.clone(),
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            install_profile: grdr_model::InstallProfile::User,
            project_root: None,
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
        },
        &clock,
    )
    .unwrap();
    drop(worker);

    let key_loc = grdr_updater::journal_key::resolve_journal_key_location(
        grdr_model::InstallProfile::User,
        &worker_dir,
    );
    let signer = grdr_updater::journal_key::load_file_signer(
        &key_loc,
        grdr_updater::journal_key::JournalKeyCreation::ExistingOnly,
    )
    .unwrap();
    let mut mgr = grdr_updater::slots::SlotActivationManager::open_existing(
        worker_dir.clone(),
        UpdateAuthority::SelfManaged,
        signer,
    )
    .unwrap();
    mgr.set_pin(Some("0.1.0".to_string())).unwrap();
    mgr.set_pause(Some("maintenance".to_string())).unwrap();
    drop(mgr);

    let mut reopened = UpdaterWorkerState::open_with_config(
        worker_dir.clone(),
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            install_profile: grdr_model::InstallProfile::User,
            project_root: None,
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
        },
        &clock,
    )
    .unwrap();
    let status_ev = reopened.handle_command(
        &UpdaterCommandFrame {
            command_id: "q1".into(),
            action: "query_slots".into(),
            security_floor: 1,
            payload: Vec::new(),
        },
        &clock,
    );
    assert!(status_ev.ok, "{status_ev:?}");
    let snap: grdr_wire::update_ipc::UpdateStatusSnapshot =
        serde_json::from_str(&status_ev.detail).unwrap();
    assert_eq!(snap.pinned_version.as_deref(), Some("0.1.0"));
    assert!(snap.paused);
    assert_eq!(snap.pause_reason.as_deref(), Some("maintenance"));
    assert_eq!(
        snap.active_binary_path, None,
        "fresh unpopulated SelfManaged baseline must not advertise a non-existent slot binary"
    );

    let pause_ev = reopened.handle_command(
        &UpdaterCommandFrame {
            command_id: "resume-1".into(),
            action: "set_pause".into(),
            security_floor: 1,
            payload: serde_json::to_vec(&serde_json::json!({ "reason": null })).unwrap(),
        },
        &clock,
    );
    assert!(pause_ev.ok && pause_ev.detail == "resumed", "{pause_ev:?}");

    let rb_fail = reopened.handle_command(
        &UpdaterCommandFrame {
            command_id: "rb-none".into(),
            action: "rollback".into(),
            security_floor: 1,
            payload: Vec::new(),
        },
        &clock,
    );
    assert!(!rb_fail.ok, "rollback without previous slot must fail");

    let rep_ev = reopened.handle_command(
        &UpdaterCommandFrame {
            command_id: "rep-1".into(),
            action: "last_report".into(),
            security_floor: 1,
            payload: Vec::new(),
        },
        &clock,
    );
    assert!(rep_ev.ok && rep_ev.detail != "null", "{rep_ev:?}");

    let managed_dir = root.join("managed");
    let mut managed = UpdaterWorkerState::open_with_config(
        managed_dir,
        UpdaterWorkerConfig {
            authority: UpdateAuthority::Managed,
            install_profile: grdr_model::InstallProfile::User,
            project_root: None,
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
        },
        &clock,
    )
    .unwrap();
    let managed_q = managed.handle_command(
        &UpdaterCommandFrame {
            command_id: "mq".into(),
            action: "query_slots".into(),
            security_floor: 1,
            payload: Vec::new(),
        },
        &clock,
    );
    let managed_snap: grdr_wire::update_ipc::UpdateStatusSnapshot =
        serde_json::from_str(&managed_q.detail).unwrap();
    assert_eq!(managed_snap.authority, UpdateAuthority::Managed);

    let image_dir = root.join("image");
    let mut image_worker = UpdaterWorkerState::open_with_config(
        image_dir,
        UpdaterWorkerConfig {
            authority: UpdateAuthority::Image,
            install_profile: grdr_model::InstallProfile::User,
            project_root: None,
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
        },
        &clock,
    )
    .unwrap();
    let image_q = image_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "iq".into(),
            action: "query_slots".into(),
            security_floor: 1,
            payload: Vec::new(),
        },
        &clock,
    );
    let image_snap: grdr_wire::update_ipc::UpdateStatusSnapshot =
        serde_json::from_str(&image_q.detail).unwrap();
    assert_eq!(image_snap.authority, UpdateAuthority::Image);

    let _ = Clock::boot_id(&clock);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn managed_authority_worker_writes_no_slot_binaries_on_init_or_reopen() {
    let dir = unique_test_dir("grdr-updater-managed-worker");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create managed dir");
    let clock = grdr_os_clock::SystemClock::new();
    let cfg = UpdaterWorkerConfig {
        authority: UpdateAuthority::Managed,
        install_profile: grdr_model::InstallProfile::User,
        project_root: None,
        deployment_root: None,
        deployment_id: None,
        journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
    };

    let mut worker = UpdaterWorkerState::open_with_config(dir.clone(), cfg.clone(), &clock)
        .expect("open managed worker");
    assert!(dir.join("slots.journal.json").is_file());
    assert!(
        !dir.join("slot_a.bin").exists() && !dir.join("slot_b.bin").exists(),
        "managed authority must create zero A/B binary slots on first start"
    );

    let queried = worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "q-managed".to_string(),
            action: "query_slots".to_string(),
            security_floor: 0,
            payload: Vec::new(),
        },
        &clock,
    );
    assert!(
        queried.ok,
        "query_slots should succeed under managed: {queried:?}"
    );
    drop(worker);

    let reopened = UpdaterWorkerState::open_with_config(dir.clone(), cfg, &clock)
        .expect("reopen managed worker without slot_a.bin");
    drop(reopened);
    assert!(
        !dir.join("slot_a.bin").exists() && !dir.join("slot_b.bin").exists(),
        "reopen under managed authority must still keep A/B binary slots absent"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn slot_preflight_enforces_required_signatures_whenever_policy_or_pin_present() {
    use grdr_updater::pack_stage::{
        should_require_platform_signature, verify_staged_slot_with_trust,
    };

    let root = unique_test_dir("grdr-updater-preflight-policy");
    let _ = std::fs::remove_dir_all(&root);
    let slot_dir = root.join("slot");
    std::fs::create_dir_all(&slot_dir).expect("create slot_dir");
    let bin_path = slot_dir.join(if cfg!(windows) {
        "grdr-daemon.exe"
    } else {
        "grdr-daemon"
    });
    std::fs::write(&bin_path, b"not-a-signed-executable").expect("write dummy binary");

    let mut base_unenrolled = grdr_peer_os::binary_sig::load_embedded_dist_manifest()
        .expect("embedded dist manifest")
        .trust;
    base_unenrolled.require_platform_signature = false;
    base_unenrolled.windows_authenticode_thumbprints.clear();
    base_unenrolled.windows_authenticode_subjects.clear();
    base_unenrolled.macos_team_id.clear();
    base_unenrolled.macos_signing_id_prefix = "com.example.grdr".to_owned();
    base_unenrolled.linux_pgp_keyring_path.clear();
    assert!(!should_require_platform_signature(
        &base_unenrolled,
        None,
        None
    ));
    let unenrolled_err =
        verify_staged_slot_with_trust(&slot_dir, &bin_path, None, None, &base_unenrolled, 1_000)
            .expect_err("unenrolled self-test runs and rejects non-executable bytes");
    assert_eq!(unenrolled_err.code(), "GRDR-UPDATER-0018");

    // Any flag, pin, keyring, or detached signature switches enforcement to fail-closed Required.
    let mut require_flag = base_unenrolled.clone();
    require_flag.require_platform_signature = true;

    let mut win_thumb = base_unenrolled.clone();
    win_thumb.windows_authenticode_thumbprints =
        vec!["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned()];

    let mut mac_team = base_unenrolled.clone();
    mac_team.macos_team_id = "ABCDE12345".to_owned();

    let mut linux_keyring_path = base_unenrolled.clone();
    linux_keyring_path.linux_pgp_keyring_path = "/etc/grdr/release-signing.asc".to_owned();

    let enrolled_cases = [
        ("require_platform_signature=true", &require_flag, None, None),
        ("windows_authenticode_thumbprints", &win_thumb, None, None),
        ("macos_team_id", &mac_team, None, None),
        (
            "linux_pgp_keyring_path without runtime keyring",
            &linux_keyring_path,
            None,
            None,
        ),
        (
            "runtime pgp_keyring bytes supplied",
            &base_unenrolled,
            Some(b"test-keyring".as_slice()),
            None,
        ),
        (
            "pack detached signature path present",
            &base_unenrolled,
            None,
            Some("grdr-daemon.sig"),
        ),
    ];

    for (label, trust, keyring, sig_rel) in enrolled_cases {
        assert!(
            should_require_platform_signature(trust, keyring, sig_rel),
            "case `{label}` must require platform signature verification"
        );
        let err =
            verify_staged_slot_with_trust(&slot_dir, &bin_path, sig_rel, keyring, trust, 1_000)
                .expect_err(
                    "enrolled preflight must reject unsigned dummy binary before --self-test",
                );
        assert_eq!(
            err.code(),
            "GRDR-UPDATER-0017",
            "case `{label}` expected BinarySignatureRejected, got {err}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}
