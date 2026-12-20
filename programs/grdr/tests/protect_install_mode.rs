// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Acceptance tests for issue #507: no-source `grdr protect` refusal, service-owned install mode
//! exclusivity across `programs/`, and live `grdr status --json` service projection.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn grdr_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_grdr"))
}

fn scratch_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let base = {
        #[cfg(windows)]
        {
            ["LOCALAPPDATA", "USERPROFILE"]
                .into_iter()
                .find_map(std::env::var_os)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
        }
        #[cfg(not(windows))]
        {
            ["HOME", "XDG_RUNTIME_DIR"]
                .into_iter()
                .find_map(std::env::var_os)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
        }
    };
    let dir = base.join(format!(
        "grdr-507-{label}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn protect_with_no_source_exits_nonzero_with_coded_error_and_changes_no_file()
-> Result<(), Box<dyn Error>> {
    let dir = scratch_dir("nosrc")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let install_toml = state_dir.join("install.toml");
    fs::write(&install_toml, "[updates]\nenabled = false\n")?;

    for args in [
        vec!["protect", "--state-dir"],
        vec!["protect", "--apply", "--json", "--state-dir"],
    ] {
        let mut cmd = Command::new(grdr_bin());
        cmd.args(&args)
            .arg(&state_dir)
            .current_dir(&dir)
            .env("HOME", &dir)
            .env("USERPROFILE", &dir)
            .env("LOCALAPPDATA", &dir)
            .env("XDG_STATE_HOME", &dir)
            .env("XDG_DATA_HOME", &dir)
            .env("GRDR_TEST_CALLER", "person");
        let out = cmd.output()?;
        if out.status.success() {
            return Err(format!("`grdr {args:?}` without source must exit non-zero").into());
        }
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if !combined.contains("GRDR-ENROL-0015") {
            return Err(format!("missing GRDR-ENROL-0015 in output: {combined}").into());
        }
        if !(combined.contains("--package")
            && combined.contains("--from")
            && combined.contains("install.toml"))
        {
            return Err(format!("error must name the three package sources: {combined}").into());
        }
        if fs::read_dir(&state_dir)?.count() != 1 || !install_toml.is_file() {
            return Err("missing-source `grdr protect` must not create any files".into());
        }
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn expect_eq<T: PartialEq + std::fmt::Debug>(
    actual: T,
    expected: T,
    context: &str,
) -> Result<(), Box<dyn Error>> {
    if actual != expected {
        return Err(format!("{context}: expected {expected:?}, got {actual:?}").into());
    }
    Ok(())
}

fn expect_cond(cond: bool, context: &str) -> Result<(), Box<dyn Error>> {
    if !cond {
        return Err(context.into());
    }
    Ok(())
}

#[test]
fn protect_enforces_cli_exit_codes_envelope_preview_and_doctor_ignores_profile_hint()
-> Result<(), Box<dyn Error>> {
    let dir = scratch_dir("cli-contract")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;

    let usage_out = Command::new(grdr_bin())
        .args([
            "protect",
            "--package",
            "dummy.msi",
            "--from",
            "dummy-dir",
            "--json",
        ])
        .env("GRDR_STATE_DIR", &state_dir)
        .env("GRDR_TEST_CALLER", "person")
        .output()?;
    expect_eq(
        usage_out.status.code(),
        Some(2),
        &format!(
            "conflicting --package/--from must exit 2: stdout={} stderr={}",
            String::from_utf8_lossy(&usage_out.stdout),
            String::from_utf8_lossy(&usage_out.stderr)
        ),
    )?;
    let usage_doc: serde_json::Value = serde_json::from_slice(&usage_out.stdout)?;
    expect_eq(
        usage_doc["type"].as_str(),
        Some("enrol.protect"),
        "usage envelope type",
    )?;
    expect_eq(
        usage_doc["error"]["code"].as_str(),
        Some("GRDR-ENROL-0001"),
        "usage error code",
    )?;
    expect_eq(
        usage_doc["error"]["class"].as_str(),
        Some("INVALID_ARGUMENT"),
        "usage error class",
    )?;
    expect_cond(
        usage_doc["error"]["reason"].as_str().is_some(),
        "usage reason",
    )?;
    expect_cond(usage_doc["error"]["fix"].as_str().is_some(), "usage fix")?;
    expect_cond(usage_doc["meta"].is_object(), "usage meta")?;

    let isolated_state = dir.join("isolated-state");
    fs::create_dir_all(&isolated_state)?;
    fs::write(
        isolated_state.join("install.toml"),
        "[network]\nmode = \"isolated\"\n[updates]\nenabled = true\nsources = [\"https://updates.blocked.example/tuf\"]\n",
    )?;
    let isolated_out = Command::new(grdr_bin())
        .args([
            "protect",
            "--state-dir",
            isolated_state.to_str().ok_or("utf8")?,
            "--json",
        ])
        .env("GRDR_TEST_CALLER", "person")
        .env("HOME", &dir)
        .env("USERPROFILE", &dir)
        .env("LOCALAPPDATA", &dir)
        .env("XDG_STATE_HOME", &dir)
        .env("XDG_DATA_HOME", &dir)
        .output()?;
    expect_eq(
        isolated_out.status.code(),
        Some(4),
        &format!(
            "install.toml network.mode=isolated blocking external origin must exit 4: {}",
            String::from_utf8_lossy(&isolated_out.stdout)
        ),
    )?;
    let isolated_doc: serde_json::Value = serde_json::from_slice(&isolated_out.stdout)?;
    expect_eq(
        isolated_doc["error"]["code"].as_str(),
        Some("GRDR-ENROL-0016"),
        "isolated error code",
    )?;
    expect_eq(
        isolated_doc["error"]["class"].as_str(),
        Some("PERMISSION_DENIED"),
        "isolated error class",
    )?;
    expect_cond(isolated_doc["meta"].is_object(), "isolated meta")?;

    let baseline = Command::new(grdr_bin())
        .args(["doctor", "profile", "--json"])
        .env("GRDR_TEST_CALLER", "person")
        .env("HOME", &dir)
        .env("USERPROFILE", &dir)
        .env("LOCALAPPDATA", &dir)
        .env("XDG_STATE_HOME", &dir)
        .env("XDG_DATA_HOME", &dir)
        .output()?;
    let baseline_doc: serde_json::Value = serde_json::from_slice(&baseline.stdout)?;
    let service_profile = baseline_doc["data"]["install_profile"]
        .as_str()
        .ok_or("doctor baseline install_profile")?;

    let spoof_state = dir.join("spoof-state");
    fs::create_dir_all(&spoof_state)?;
    for bogus in ["protected", "user"] {
        fs::write(
            spoof_state.join("install.toml"),
            format!("[install]\nprofile = \"{bogus}\"\n"),
        )?;
        let spoofed = Command::new(grdr_bin())
            .args([
                "doctor",
                "profile",
                "--state-dir",
                spoof_state.to_str().ok_or("utf8")?,
                "--json",
            ])
            .env("GRDR_TEST_CALLER", "person")
            .env("HOME", &dir)
            .env("USERPROFILE", &dir)
            .env("LOCALAPPDATA", &dir)
            .env("XDG_STATE_HOME", &dir)
            .env("XDG_DATA_HOME", &dir)
            .output()?;
        let spoofed_doc: serde_json::Value = serde_json::from_slice(&spoofed.stdout)?;
        expect_eq(
            spoofed_doc["data"]["install_profile"].as_str(),
            Some(service_profile),
            &format!("install.toml [install] profile={bogus} must not override doctor profile"),
        )?;
    }

    let conflict_state = dir.join("conflict-state");
    fs::create_dir_all(&conflict_state)?;
    let enrolled = grdr_model::enrolment::DeviceLifecycleState::Enrolled {
        server_url: "https://console.example.test".to_owned(),
        capture_level: grdr_model::enrolment::CaptureLevel::Metadata,
        local_org_alias: "org-1".to_owned(),
        server_org_id: "org_1".to_owned(),
        readers: vec![],
        locked_rules: vec![],
        admission: grdr_model::enrolment::DeviceAdmission::Admitted,
        backfill_audit: false,
        history_preserved_entries: 0,
        joined_at: jiff::Timestamp::now(),
        project_root_fingerprint: Some("a".repeat(64)),
        deployment_root_fingerprint: None,
        fleet_trust: Box::new(grdr_model::enrolment::FleetTrust::default()),
    };
    let signing_key = grdr_crypto::SigningKeypair::generate()?;
    let signed_record =
        grdr_model::enrolment_seal::SignedEnrolmentRecord::sign(enrolled, &signing_key)?;
    fs::write(
        conflict_state.join(grdr_model::enrolment::ENROLMENT_RECORD_FILE),
        serde_json::to_vec(&signed_record)?,
    )?;
    let dummy_mirror = dir.join("dummy-mirror");
    fs::create_dir_all(dummy_mirror.join("tuf"))?;
    fs::write(dummy_mirror.join("tuf/timestamp.json"), b"{}")?;
    let conflict_out = Command::new(grdr_bin())
        .args([
            "protect",
            "--from",
            dummy_mirror.to_str().ok_or("utf8")?,
            "--state-dir",
            conflict_state.to_str().ok_or("utf8")?,
            "--expected-fingerprint",
            &"b".repeat(64),
            "--json",
        ])
        .env("GRDR_TEST_CALLER", "person")
        .env("HOME", &dir)
        .env("USERPROFILE", &dir)
        .env("LOCALAPPDATA", &dir)
        .env("XDG_STATE_HOME", &dir)
        .env("XDG_DATA_HOME", &dir)
        .output()?;
    expect_eq(
        conflict_out.status.code(),
        Some(1),
        "pin conflict exit code",
    )?;
    let conflict_doc: serde_json::Value = serde_json::from_slice(&conflict_out.stdout)?;
    expect_eq(
        conflict_doc["error"]["code"].as_str(),
        Some("GRDR-ENROL-0016"),
        "pin conflict error code",
    )?;
    expect_cond(
        conflict_doc["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("conflict")),
        &format!(
            "enrolled pin conflict must fail cleanly across all hosts: {}",
            String::from_utf8_lossy(&conflict_out.stdout)
        ),
    )?;

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn no_program_other_than_service_stores_install_mode() -> Result<(), Box<dyn Error>> {
    let programs_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("missing programs/ parent")?;
    let mut rs_files = Vec::new();
    collect_rs_files(programs_root, &mut rs_files)?;
    if rs_files.is_empty() {
        return Err("expected at least one Rust file under programs/".into());
    }

    let mut violations = Vec::new();
    let mut found_daemon_owner = false;

    let model_enrolment = fs::read_to_string(
        programs_root
            .parent()
            .ok_or("missing repo root")?
            .join("crates/grdr-model/src/enrolment.rs"),
    )?;
    if let Some(after_enum) = model_enrolment
        .split("pub enum DeviceLifecycleState")
        .nth(1)
    {
        let enum_body = after_enum.split("\nimpl ").next().unwrap_or(after_enum);
        if enum_body.contains("profile:") || enum_body.contains("InstallProfile") {
            return Err("DeviceLifecycleState must not store an install profile field".into());
        }
    }

    for path in rs_files {
        let rel = path
            .strip_prefix(programs_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "grdr-daemon/src/install_mode.rs" {
            found_daemon_owner = true;
            continue;
        }
        let body = fs::read_to_string(&path)?;
        let non_test_src: String = body
            .lines()
            .take_while(|line| line.trim() != "#[cfg(test)]")
            .collect::<Vec<_>>()
            .join("\n");
        if !rel.starts_with("grdr-daemon/src/")
            && (non_test_src.contains("write_install_mode_record")
                || non_test_src.contains("encode_install_mode_record")
                || (non_test_src.contains("INSTALL_MODE_RECORD_FILE")
                    && (non_test_src.contains("write_all")
                        || non_test_src.contains("atomic_write"))))
        {
            violations.push(format!("{rel}: writes service install-mode record"));
        }
        if !rel.starts_with("grdr-daemon/src/") && non_test_src.contains("install-mode.json") {
            violations.push(format!("{rel}: references raw install-mode.json path"));
        }
    }

    if !found_daemon_owner {
        return Err("expected programs/grdr-daemon/src/install_mode.rs".into());
    }
    if !violations.is_empty() {
        return Err(format!(
            "only grdr-daemon may store host install mode; found violations:\n{}",
            violations.join("\n")
        )
        .into());
    }
    Ok(())
}

#[test]
fn grdr_status_json_reports_install_profile_from_service() -> Result<(), Box<dyn Error>> {
    let dir = scratch_dir("status")?;
    let (endpoint, server) = spawn_status_ipc_server(&dir)?;

    let out = Command::new(grdr_bin())
        .args(["status", "--json"])
        .current_dir(&dir)
        .env("HOME", &dir)
        .env("USERPROFILE", &dir)
        .env("LOCALAPPDATA", &dir)
        .env("GRDR_LOCAL_ENDPOINT", &endpoint)
        .env("GRDR_TEST_CALLER", "person")
        .output()?;

    let srv_res = server
        .join()
        .map_err(|_| "IPC status server thread panicked")?;
    srv_res?;
    if !out.status.success() {
        return Err(format!(
            "grdr status --json failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let data = doc
        .get("data")
        .ok_or_else(|| format!("missing data object in status JSON: {doc}"))?;
    if data.get("install_profile").and_then(|v| v.as_str()) != Some("protected") {
        return Err(format!(
            "grdr status --json must report data.install_profile from service: {doc}"
        )
        .into());
    }
    if data.get("profile").and_then(|v| v.as_str()) != Some("protected") {
        return Err(
            format!("grdr status --json must report data.profile from service: {doc}").into(),
        );
    }
    let details = data
        .get("details")
        .ok_or_else(|| format!("missing details object in status JSON: {doc}"))?;
    if details.get("install_profile").and_then(|v| v.as_str()) != Some("protected") {
        return Err(format!(
            "grdr status --json must report details.install_profile from service: {doc}"
        )
        .into());
    }
    if details.get("daemon_version").and_then(|v| v.as_str()) != Some(env!("CARGO_PKG_VERSION")) {
        return Err(
            format!("grdr status --json must include service daemon_version: {doc}").into(),
        );
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n == "tests")
        {
            continue;
        }
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn status_payload_bytes() -> Vec<u8> {
    serde_json::json!({
        "device_id": "dev-ci-protected",
        "install_profile": "protected",
        "daemon_version": env!("CARGO_PKG_VERSION"),
        "epoch": 1,
        "uplink": "local-only",
        "rules": [],
        "pending_approvals": [],
        "active_grants": []
    })
    .to_string()
    .into_bytes()
}

type StatusServerHandle = (String, std::thread::JoinHandle<Result<(), String>>);

fn spawn_status_ipc_server(dir: &Path) -> Result<StatusServerHandle, Box<dyn Error>> {
    use grdr_wire::frame::{WireFrame, WirePayload};
    use grdr_wire::messages::{
        EndpointServiceKind, HandoverStage, LocalCommandKind, LocalResponseFrame,
    };
    use grdr_wire::peer_auth::{Profile, ServerIdentityPolicy};

    let seq = uuid::Uuid::now_v7().as_u128();
    let payload_bytes = status_payload_bytes();

    #[cfg(windows)]
    {
        use grdr_ipc_os::proto_io::ProtoIpcStream;
        use grdr_ipc_os::windows_pipe_server::{WindowsNamedPipeAcceptor, WindowsServerPipeStream};
        use grdr_wire::peer_auth::{Evidence, OsPeerClaims, Refusal, accept_deferred_windows};

        let _ = dir;
        let pipe_name = format!(r"\\.\pipe\grdr-507-status-{}-{seq:x}", std::process::id());
        let owner_sid = grdr_peer_os::win_peer::current_process_sid()?;
        let sddl = format!("O:{owner_sid}D:(A;;GA;;;OW)(A;;0x00120083;;;AU)S:(ML;;NW;;;ME)");
        let mut acceptor = WindowsNamedPipeAcceptor::bind(&pipe_name, &sddl)?;
        let handle = std::thread::spawn(move || -> Result<(), String> {
            let link = acceptor
                .accept(std::time::Duration::from_secs(15))
                .map_err(|e| e.to_string())?;
            let connected_at = link.connected_at_100ns();
            let (pre_claims, proc_hold) =
                grdr_peer_os::win_peer::read_windows_pipe_client_pre(link.borrowed_handle())
                    .map_err(|e| e.to_string())?;
            let policy = ServerIdentityPolicy {
                profile: Profile::User,
                allowed_client_uids: vec![],
                allowed_windows_sids: vec![pre_claims.peer_sid.clone()],
                minimum_integrity_rid: 0x2000,
                reject_app_container: true,
                require_start_time_before_connect: true,
                require_open_as_self_pipe_check: true,
                require_kernel_peer_token: false,
            };
            let pending_chan =
                accept_deferred_windows(ProtoIpcStream::new(link), connected_at, &policy)
                    .map_err(|e| e.to_string())?;
            let pid = pre_claims.pid;
            let sid = pre_claims.peer_sid;
            let (mut chan, _) = pending_chan
                .first_frame_with_claims(
                    EndpointServiceKind::Local,
                    "sha256:test",
                    1,
                    HandoverStage::Normal,
                    1_048_576,
                    Some(move |s: &mut ProtoIpcStream<WindowsServerPipeStream>| {
                        let verified =
                            grdr_peer_os::win_peer::verify_windows_pipe_client_post_read(
                                s.get_ref().borrowed_handle(),
                                &proc_hold,
                                pid,
                                &sid,
                            )
                            .map_err(|err| {
                                Refusal::UnauthenticatedPeer(Evidence::MissingPeerToken {
                                    detail: err.to_string(),
                                })
                            })?;
                        Ok(OsPeerClaims::Windows(verified))
                    }),
                )
                .map_err(|e| e.to_string())?;
            let frame = chan.recv_frame().map_err(|e| e.to_string())?;
            let Some(WirePayload::LocalRequest(req)) = frame.payload else {
                return Err("expected LocalRequest".into());
            };
            if req.kind != LocalCommandKind::Status as i32 {
                return Err("expected LocalCommandKind::Status".into());
            }
            chan.send_frame(WireFrame::with_payload(
                1,
                2,
                WirePayload::LocalResponse(LocalResponseFrame {
                    request_id: req.request_id,
                    ok: true,
                    error_code: String::new(),
                    message: String::new(),
                    payload: payload_bytes,
                    health: None,
                }),
            ))
            .map_err(|e| e.to_string())?;
            Ok(())
        });
        Ok((pipe_name, handle))
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

        use grdr_ipc_os::LocalEndpointAddress;
        use grdr_ipc_os::proto_io::ProtoIpcStream;
        use grdr_ipc_os::transport::{Acceptor, FixedTimestampSource, IpcDeadline};
        use grdr_ipc_os::unix_domain::UnixDomainAcceptor;
        use grdr_os_clock::{Clock, SystemClock};
        use grdr_wire::endpoint::{PlatformKind, validate_unix_endpoint_path};
        use grdr_wire::peer_auth::{OsPeerClaims, accept};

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
        let dir_name = format!(".g507-{}-{:x}", std::process::id(), seq);
        let (sock_dir, sock_path) = ["XDG_RUNTIME_DIR", "HOME"]
            .into_iter()
            .find_map(|key| {
                let raw = std::env::var_os(key)?;
                let candidate = PathBuf::from(raw);
                if !candidate.is_absolute() {
                    return None;
                }
                let base = fs::canonicalize(&candidate).ok()?;
                grdr_peer_os::fs_open::check_no_ancestor_symlinks(&base).ok()?;
                let d = base.join(&dir_name);
                let s = d.join("l.sock");
                validate_unix_endpoint_path(&s, platform).ok()?;
                Some((d, s))
            })
            .unwrap_or_else(|| {
                let d = dir.join("ipc");
                let s = d.join("l.sock");
                (d, s)
            });
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&sock_dir)?;
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700))?;
        let addr_str = sock_path.to_string_lossy().into_owned();
        let mut acceptor = UnixDomainAcceptor::bind_with_mode(
            LocalEndpointAddress::UnixSocket { path: sock_path },
            0o600,
        )?;
        let handle = std::thread::spawn(move || -> Result<(), String> {
            let _guard = UnixSocketDirGuard(sock_dir);
            let clock = SystemClock::new();
            let now = clock.now_wall().map_err(|e| e.to_string())?;
            let ts = FixedTimestampSource::new(now);
            let link = acceptor
                .accept(IpcDeadline::from_millis_capped(15_000, 15_000), &ts)
                .map_err(|e| e.to_string())?;
            let (uid, _) = grdr_peer_os::unix_peer::current_effective_ids()
                .ok_or_else(|| "uid unavailable".to_string())?;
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
            let hold = grdr_peer_os::unix_peer::read_unix_socket_peer(link.borrowed_fd(), stamp)
                .map_err(|e| e.to_string())?;
            let policy = ServerIdentityPolicy {
                profile: Profile::User,
                allowed_client_uids: vec![uid, 0],
                allowed_windows_sids: vec![],
                minimum_integrity_rid: 0,
                reject_app_container: false,
                require_start_time_before_connect: true,
                require_open_as_self_pipe_check: false,
                require_kernel_peer_token: true,
            };
            let pending = accept(
                ProtoIpcStream::new(link),
                &OsPeerClaims::Unix(hold.claims.clone()),
                stamp.for_platform(),
                &policy,
            )
            .map_err(|e| e.to_string())?;
            let (mut chan, _) = pending
                .first_frame(
                    EndpointServiceKind::Local,
                    "sha256:test",
                    1,
                    HandoverStage::Normal,
                    1_048_576,
                )
                .map_err(|e| e.to_string())?;
            let frame = chan.recv_frame().map_err(|e| e.to_string())?;
            let Some(WirePayload::LocalRequest(req)) = frame.payload else {
                return Err("expected LocalRequest".into());
            };
            if req.kind != LocalCommandKind::Status as i32 {
                return Err("expected LocalCommandKind::Status".into());
            }
            chan.send_frame(WireFrame::with_payload(
                1,
                2,
                WirePayload::LocalResponse(LocalResponseFrame {
                    request_id: req.request_id,
                    ok: true,
                    error_code: String::new(),
                    message: String::new(),
                    payload: payload_bytes,
                    health: None,
                }),
            ))
            .map_err(|e| e.to_string())?;
            Ok(())
        });
        Ok((addr_str, handle))
    }
}
