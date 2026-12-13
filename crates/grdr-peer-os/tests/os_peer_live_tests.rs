// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[cfg(unix)]
#[test]
fn unix_socketpair_kernel_peer_read_and_live_path_check() {
    let res = run_unix_peer_check();
    assert!(res.is_ok(), "{res:?}");
}

#[cfg(unix)]
fn run_unix_peer_check() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    use grdr_os_clock::{Clock, SystemClock};
    use grdr_peer_os::PeerError;
    use grdr_peer_os::unix_peer::{
        UnixConnectStamp, inspect_unix_path_live, read_unix_socket_peer,
        refresh_unix_path_post_connect,
    };
    use grdr_wire::endpoint::{PathExpectation, check_directory_path, check_path};
    use grdr_wire::peer_auth::{OsPeerClaims, Profile, Refusal, ServerIdentityPolicy};
    use grdr_wire::peer_policy::verify_client_peer;

    let (a, _b) = UnixStream::pair()?;
    let clk = SystemClock::new();
    let boot_ms = clk
        .boot_uptime()
        .map_or(1, |d| u64::try_from(d.as_millis()).unwrap_or(1));
    let wall_us = clk
        .now_wall()
        .map_or(1, |ts| u64::try_from(ts.as_microsecond()).unwrap_or(1));
    let stamp = UnixConnectStamp {
        boot_uptime_ms: boot_ms,
        wall_unix_us: wall_us,
    };

    let held = read_unix_socket_peer(a.as_fd(), stamp)?;
    let claims = held.claims;
    let policy = ServerIdentityPolicy {
        profile: Profile::User,
        allowed_client_uids: vec![claims.uid],
        allowed_windows_sids: vec![],
        minimum_integrity_rid: 0,
        reject_app_container: true,
        require_start_time_before_connect: claims.peer_started_at_ticks.is_some(),
        require_open_as_self_pipe_check: true,
        require_kernel_peer_token: true,
    };
    let verified = verify_client_peer(&OsPeerClaims::Unix(claims), stamp.for_platform(), &policy)?;
    if verified.uid().is_none() {
        return Err("expected verified unix uid".into());
    }

    // Connected stamp before process boot/wall start must trigger PidReuse.
    let zero_stamp = UnixConnectStamp {
        boot_uptime_ms: 1,
        wall_unix_us: 1,
    };
    if !matches!(
        read_unix_socket_peer(a.as_fd(), zero_stamp),
        Err(PeerError::PidReuse)
    ) {
        return Err("expected PidReuse when stamp precedes process start".into());
    }

    // Un-refreshed inspect_unix_path_live initializes post_dev=0, so check_directory_path refuses.
    // Refreshing post-connect restores dev/ino, and /tmp is still refused as world-writable.
    let tmp_dir = std::env::temp_dir();
    if let Ok(mut facts) = inspect_unix_path_live(&tmp_dir) {
        let exp = PathExpectation {
            profile: Profile::User,
            trusted_owner_uids: vec![0, verified.uid().unwrap_or(0)],
            trusted_group_gids: vec![0, verified.gid().unwrap_or(0)],
            allow_world_writable_socket_leaf: false,
        };
        if !matches!(
            check_directory_path(&facts, &exp),
            Err(Refusal::UnsafeEndpointPath(_))
        ) {
            return Err("unrefreshed facts must fail check_directory_path".into());
        }
        refresh_unix_path_post_connect(&mut facts, &tmp_dir)?;
        let check = check_path(&facts, &exp);
        if !matches!(check, Err(Refusal::UnsafeEndpointPath(_))) {
            return Err("expected UnsafeEndpointPath for world-writable /tmp directory".into());
        }
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_peer_auth_sid_time_and_non_windows_unix_refusal() {
    let res = run_windows_peer_checks();
    assert!(res.is_ok(), "{res:?}");
}

#[cfg(windows)]
fn run_windows_peer_checks() -> Result<(), Box<dyn std::error::Error>> {
    use grdr_peer_os::PeerError;
    use grdr_peer_os::unix_peer::{
        UnixConnectStamp, inspect_unix_path_live, read_unix_socket_peer,
    };
    use grdr_peer_os::win_peer::{current_filetime_100ns, current_process_sid, probe_scm_services};

    let t1 = current_filetime_100ns();
    if t1 == 0 {
        return Err("expected non-zero FILETIME".into());
    }
    let sid = current_process_sid()?;
    if !sid.starts_with("S-1-") {
        return Err(format!("invalid current process SID `{sid}`").into());
    }
    let probes = probe_scm_services(&["GuardrailsNonExistentServiceForUnitTest"]);
    if probes.len() != 1 || probes.first().is_none_or(Option::is_some) {
        return Err("missing SCM service must yield None".into());
    }
    if !matches!(
        read_unix_socket_peer(UnixConnectStamp::default()),
        Err(PeerError::Unverifiable(_))
    ) {
        return Err("non-Unix peer reader must fail closed".into());
    }
    if !matches!(
        inspect_unix_path_live(std::path::Path::new("/tmp")),
        Err(PeerError::PathUnsafe(_))
    ) {
        return Err("non-Unix inspect_unix_path_live must fail closed".into());
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_live_named_pipe_roundtrip_verifies_open_as_self_and_server_owner() {
    let res = run_windows_pipe_live_roundtrip();
    assert!(res.is_ok(), "{res:?}");
}

#[cfg(windows)]
fn run_windows_pipe_live_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsHandle, FromRawHandle, OwnedHandle};

    use grdr_peer_os::win_peer::{
        current_filetime_100ns, current_process_sid, read_windows_pipe_client_pre,
        read_windows_pipe_server, verify_windows_pipe_client_post_read,
    };
    use grdr_wire::peer_auth::{ClientIdentityPolicy, OsPeerClaims, Profile, ServerIdentityPolicy};
    use grdr_wire::peer_policy::{verify_client_peer, verify_server_peer};
    use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    struct LocalSdGuard(PSECURITY_DESCRIPTOR);

    impl Drop for LocalSdGuard {
        #[allow(
            unsafe_code,
            reason = "Frees Win32 SDDL security descriptor via LocalFree"
        )]
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    let sid = current_process_sid()?;
    let pipe_name = format!(r"\\.\pipe\grdr-peer-live-{}", std::process::id());
    let mut wide: Vec<u16> = pipe_name.encode_utf16().collect();
    wide.push(0);
    // Pin pipe owner to current user SID so elevated admin tokens (where default TokenOwner is
    // BUILTIN\Administrators) still satisfy `read_windows_pipe_server` owner parity.
    let sddl = format!("O:{sid}D:P(A;;GA;;;{sid})");
    let mut wide_sddl: Vec<u16> = sddl.encode_utf16().collect();
    wide_sddl.push(0);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();

    #[allow(
        unsafe_code,
        reason = "Converts SDDL security descriptor for live named pipe test"
    )]
    let conv_ok = {
        // SAFETY: `wide_sddl` is NUL-terminated UTF-16 and `sd` is freed on all paths by `_sd_guard`.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        }
    };
    let _sd_guard = LocalSdGuard(sd);
    if conv_ok == 0 || sd.is_null() {
        return Err(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
            std::io::Error::last_os_error()
        )
        .into());
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>())?,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };

    #[allow(
        unsafe_code,
        reason = "Live named pipe integration test handle creation"
    )]
    let raw = {
        // SAFETY: `wide` is NUL-terminated UTF-16 pipe name and `sa` holds a live security descriptor for `CreateNamedPipeW`.
        unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                &sa,
            )
        }
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(format!(
            "CreateNamedPipeW failed: {}",
            std::io::Error::last_os_error()
        )
        .into());
    }
    #[allow(unsafe_code, reason = "Valid CreateNamedPipeW handle owned for test")]
    let server_handle = {
        // SAFETY: `raw` checked non-null and not INVALID_HANDLE_VALUE above.
        unsafe { OwnedHandle::from_raw_handle(raw) }
    };

    let client_pipe = pipe_name.clone();
    let expected_sid = sid.clone();
    let client_join = std::thread::spawn(move || -> Result<(), String> {
        let mut client = OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(&client_pipe)
            .map_err(|e| e.to_string())?;
        let pre = Vec::new();
        let server_claims = read_windows_pipe_server(client.as_handle(), Profile::User, &[], &pre)
            .map_err(|e| e.to_string())?;
        let policy = ClientIdentityPolicy {
            profile: Profile::User,
            allowed_server_uids: Vec::new(),
            expected_windows_sids: vec![expected_sid],
            minimum_integrity_rid: 0x2000,
            require_kernel_peer_token: true,
            require_start_time_before_connect: true,
        };
        let connected = current_filetime_100ns().saturating_add(10_000_000);
        verify_server_peer(&OsPeerClaims::Windows(server_claims), connected, &policy)
            .map_err(|e| e.to_string())?;
        client.write_all(&[0x42]).map_err(|e| e.to_string())?;
        let mut ack = [0u8; 1];
        client.read_exact(&mut ack).map_err(|e| e.to_string())?;
        Ok(())
    });

    #[allow(
        unsafe_code,
        reason = "ConnectNamedPipe accepts single live test client"
    )]
    let conn_ok = {
        // SAFETY: `raw` remains owned by `server_file`/`server_handle` and accepts a single client.
        unsafe { ConnectNamedPipe(raw, std::ptr::null_mut()) }
    };
    if conn_ok == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(windows_sys::Win32::Foundation::ERROR_PIPE_CONNECTED as i32) {
            return Err(format!("ConnectNamedPipe failed: {err}").into());
        }
    }

    let (pre_claims, proc_hold) = read_windows_pipe_client_pre(server_handle.as_handle())?;
    let mut server_file = std::fs::File::from(server_handle);
    let mut byte = [0u8; 1];
    if let Err(err) = server_file.read_exact(&mut byte) {
        let client_res = client_join.join().map_err(|_| "client thread panicked");
        return Err(format!("server read failed: {err}; client outcome: {client_res:?}").into());
    }
    let post_claims = verify_windows_pipe_client_post_read(
        server_file.as_handle(),
        &proc_hold,
        pre_claims.pid,
        &pre_claims.peer_sid,
    )?;
    if !post_claims.thread_token_open_as_self {
        return Err("expected OpenAsSelf=TRUE verification".into());
    }
    let srv_policy = ServerIdentityPolicy {
        profile: Profile::User,
        allowed_client_uids: Vec::new(),
        allowed_windows_sids: vec![sid],
        minimum_integrity_rid: 0x2000,
        reject_app_container: true,
        require_start_time_before_connect: true,
        require_open_as_self_pipe_check: true,
        require_kernel_peer_token: false,
    };
    let connected = current_filetime_100ns().saturating_add(10_000_000);
    let verified = verify_client_peer(&OsPeerClaims::Windows(post_claims), connected, &srv_policy)?;
    if verified.windows_sid().is_none() {
        return Err("expected verified Windows client SID".into());
    }
    server_file.write_all(&[0x99])?;
    let join_res = client_join.join().map_err(|_| "client thread panicked")?;
    join_res.map_err(|e| e.into())
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[test]
fn os_peer_reader_walks_live_parent_chain_with_monotonic_start_times() {
    use grdr_peer_os::{ChainEnd, OsPeerReader, PeerReader};

    let reader = OsPeerReader;
    let self_pid = std::process::id();
    let chain = reader
        .read_parent_chain(self_pid, 16)
        .expect("live parent chain on Tier-1 OS");
    let nodes = &chain.nodes;
    assert!(!nodes.is_empty());
    assert_eq!(nodes[0].pid, self_pid);
    assert!(nodes[0].exe_path.is_some());
    assert!(nodes[0].started_at_ticks > 0);
    for pair in nodes.windows(2) {
        assert_eq!(pair[0].ppid, pair[1].pid);
        assert!(pair[1].started_at_ticks <= pair[0].started_at_ticks);
    }
    let last = nodes.last().expect("non-empty chain");
    match chain.end {
        ChainEnd::Root => assert!(last.ppid == 0 || last.ppid == last.pid, "{chain:?}"),
        ChainEnd::ParentExited { ppid } => assert_eq!(last.ppid, ppid, "{chain:?}"),
        ChainEnd::DepthLimit => assert_eq!(nodes.len(), 16, "{chain:?}"),
    }

    let exe = reader
        .read_exe_identity(self_pid)
        .expect("read current process exe identity");
    assert!(exe.exe_path.is_some());

    let missing = reader.read_parent_chain(u32::MAX - 1, 16);
    assert!(
        matches!(
            missing,
            Err(grdr_peer_os::PeerError::ProcessExited(_)
                | grdr_peer_os::PeerError::Unverifiable(_))
        ),
        "{missing:?}"
    );
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[test]
fn os_peer_reader_reports_a_reaped_child_as_exited() {
    use grdr_peer_os::{OsPeerReader, PeerError, PeerReader};

    let exe = std::env::current_exe().expect("test binary path");
    let mut child = std::process::Command::new(exe)
        .arg("--list")
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn short-lived child");
    let child_pid = child.id();
    child.wait().expect("reap child");
    drop(child);

    assert_eq!(
        OsPeerReader.read_peer(child_pid).map(|_| ()),
        Err(PeerError::ProcessExited(child_pid))
    );
}

#[cfg(windows)]
#[test]
fn native_windows_toolhelp_enumerates_live_processes_without_shell_outs() {
    let procs =
        grdr_peer_os::enumerate_windows_processes().expect("ToolHelp32 snapshot works on Windows");
    assert!(
        !procs.is_empty(),
        "expected active processes from native ToolHelp32 snapshot"
    );
    let my_pid = std::process::id();
    let me = procs
        .iter()
        .find(|p| p.pid == my_pid)
        .expect("current test pid in snapshot");
    assert!(!me.image_name.is_empty());
    assert!(me.started_100ns > 0);
}

#[test]
fn os_local_fs_enforces_bounds_atomic_writes_and_symlink_guards() {
    use grdr_peer_os::OsLocalFs;
    use grdr_ports::{LocalFsPort, RegularEntryKind};

    let fs = OsLocalFs;
    let root = std::env::temp_dir().join(format!(
        "grdr-oslocalfs-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let sub = root.join("nested");
    fs.ensure_dir_nofollow(&sub, true)
        .expect("create private dir");
    assert_eq!(fs.inspect_nofollow(&sub).unwrap(), RegularEntryKind::Dir);

    let cfg = sub.join("config.json");
    fs.atomic_write_nofollow(&cfg, br#"{"ok":true}"#, true)
        .expect("atomic write private file");
    assert_eq!(fs.inspect_nofollow(&cfg).unwrap(), RegularEntryKind::File);
    assert_eq!(
        fs.read_bounded_regular_string(&cfg, 1024).unwrap(),
        r#"{"ok":true}"#
    );
    assert!(fs.read_bounded_regular_bytes(&cfg, 4).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let mode = std::fs::symlink_metadata(&cfg)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let victim = root.join("victim.txt");
        std::fs::write(&victim, b"secret").unwrap();
        let sym = sub.join("sym.json");
        symlink(&victim, &sym).unwrap();
        assert_eq!(
            fs.inspect_nofollow(&sym).unwrap(),
            RegularEntryKind::UnsafeOrOther
        );
        assert!(fs.read_bounded_regular_bytes(&sym, 1024).is_err());
        assert!(fs.atomic_write_nofollow(&sym, b"overwrite", false).is_err());

        let sym_dir = root.join("symdir");
        symlink(&sub, &sym_dir).unwrap();
        assert!(
            fs.check_no_ancestor_symlinks(&sym_dir.join("child"))
                .is_err()
        );
        assert!(
            fs.atomic_write_nofollow(&sym_dir.join("child"), b"x", false)
                .is_err()
        );
    }

    fs.remove_regular_file_nofollow(&cfg).unwrap();
    assert_eq!(
        fs.inspect_nofollow(&cfg).unwrap(),
        RegularEntryKind::Missing
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn foreign_service_local_service_and_network_service_pipe_owners_are_refused() {
    use grdr_wire::peer_auth::{
        ClientIdentityPolicy, OsPeerClaims, Profile, ScmServiceState, WindowsPeerClaims,
    };
    use grdr_wire::peer_policy::verify_server_peer;
    use grdr_wire::windows_identity::{derive_windows_service_sid, protected_daemon_expected_sids};

    let expected_windows_sids = protected_daemon_expected_sids().expect("declared daemon sids");
    let spooler = derive_windows_service_sid("Spooler").expect("spooler sid");
    let daemon_service_sid =
        derive_windows_service_sid("grdr-daemon").expect("declared daemon service sid");

    assert_eq!(expected_windows_sids, vec!["S-1-5-18".to_owned()]);

    let policy = ClientIdentityPolicy {
        profile: Profile::Protected,
        allowed_server_uids: Vec::new(),
        expected_windows_sids,
        minimum_integrity_rid: 0x3000,
        require_kernel_peer_token: true,
        require_start_time_before_connect: false,
    };

    let valid = WindowsPeerClaims {
        pid: 4200,
        peer_sid: "S-1-5-18".to_owned(),
        integrity_rid: 0x4000,
        is_app_container: false,
        logon_session: None,
        thread_token_open_as_self: false,
        peer_started_at_100ns: None,
        server_pid_from_pipe: Some(4200),
        pipe_owner_sid: Some("S-1-5-18".to_owned()),
        scm_pre_pids: vec![4200],
        scm_post_pids: vec![4200],
        scm_state: ScmServiceState::Running,
        scm_expected_sid: None,
    };
    assert!(verify_server_peer(&OsPeerClaims::Windows(valid.clone()), 10_000, &policy).is_ok());

    for foreign in [
        spooler.as_str(),
        "S-1-5-19",
        "S-1-5-20",
        daemon_service_sid.as_str(),
    ] {
        let mut spoofed = valid.clone();
        spoofed.peer_sid = foreign.to_owned();
        spoofed.pipe_owner_sid = Some(foreign.to_owned());
        assert!(
            verify_server_peer(&OsPeerClaims::Windows(spoofed), 10_000, &policy).is_err(),
            "undeclared pipe owner `{foreign}` must be refused"
        );
    }
}

#[cfg(unix)]
#[test]
fn unix_local_fs_missing_component_stops_check_and_refuses_symlinks() {
    use grdr_peer_os::OsLocalFs;
    use grdr_ports::LocalFsPort;
    use std::os::unix::fs::symlink;

    let fs = OsLocalFs;
    let root = std::env::temp_dir().join(format!(
        "grdr-unix-localfs-missing-{}",
        uuid::Uuid::now_v7()
    ));
    let real_dir = root.join("real");
    let outside = root.join("outside");
    std::fs::create_dir_all(&real_dir).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let sym_dir = root.join("symdir");
    symlink(&outside, &sym_dir).unwrap();

    fs.check_no_ancestor_symlinks(&real_dir.join("missing").join("leaf"))
        .expect("missing intermediate component should stop traversal safely");
    assert!(
        fs.check_no_ancestor_symlinks(&sym_dir.join("missing").join("leaf"))
            .is_err(),
        "symlink intermediate before missing child must be refused"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn unix_local_fs_refuses_symlinks_without_modifying_external_targets() {
    use grdr_peer_os::OsLocalFs;
    use grdr_peer_os::unix_local_fs::hand_back_to_owner;
    use grdr_ports::{LocalFsPort, RegularEntryKind};
    use std::os::unix::fs::symlink;

    let fs = OsLocalFs;
    let root = std::env::temp_dir().join(format!(
        "grdr-unix-localfs-nofollow-{}",
        uuid::Uuid::now_v7()
    ));
    let pinned = root.join("pinned");
    let outside = root.join("outside");
    std::fs::create_dir_all(&pinned).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let outside_file = outside.join("victim.txt");
    std::fs::write(&outside_file, b"keep-me").unwrap();
    let sym_leaf = pinned.join("sym-leaf.txt");
    let sym_dir = pinned.join("sym-dir");
    symlink(&outside_file, &sym_leaf).unwrap();
    symlink(&outside, &sym_dir).unwrap();

    let real_file = pinned.join("real.txt");
    fs.atomic_write_nofollow(&real_file, b"owned-data", true)
        .expect("pinned atomic write succeeds");
    hand_back_to_owner(&pinned, &real_file).expect("pinned hand_back_to_owner succeeds");

    assert_eq!(
        fs.inspect_nofollow(&sym_leaf).unwrap(),
        RegularEntryKind::UnsafeOrOther
    );
    assert!(fs.read_bounded_regular_bytes(&sym_leaf, 1024).is_err());
    assert!(
        fs.read_bounded_regular_bytes(&sym_dir.join("victim.txt"), 1024)
            .is_err()
    );
    assert!(fs.read_dir_entries(&sym_dir).is_err());
    assert!(
        fs.ensure_dir_nofollow(&sym_dir.join("nested"), true)
            .is_err()
    );
    assert!(!outside.join("nested").exists());

    assert!(
        fs.atomic_write_nofollow(&sym_leaf, b"overwrite", true)
            .is_err()
    );
    assert!(
        fs.atomic_write_nofollow(&sym_dir.join("victim.txt"), b"overwrite", true)
            .is_err()
    );
    assert!(
        fs.atomic_write_nofollow(&sym_dir.join("new.txt"), b"created", true)
            .is_err()
    );
    assert!(!outside.join("new.txt").exists());

    assert!(fs.remove_regular_file_nofollow(&sym_leaf).is_err());
    assert!(
        fs.remove_regular_file_nofollow(&sym_dir.join("victim.txt"))
            .is_err()
    );
    assert_eq!(std::fs::read(&outside_file).unwrap(), b"keep-me");

    let sym_home = root.join("sym-home");
    symlink(&pinned, &sym_home).unwrap();
    assert!(hand_back_to_owner(&sym_home, &real_file).is_err());
    assert!(hand_back_to_owner(&pinned, &sym_leaf).is_err());
    assert!(hand_back_to_owner(&pinned, &sym_dir.join("victim.txt")).is_err());
    assert_eq!(std::fs::read(&outside_file).unwrap(), b"keep-me");

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn unix_local_fs_checked_ops_dangling_and_unreadable_file_hand_back() {
    use grdr_peer_os::unix_local_fs::{
        DirPrivacy, FilePrivacy, UnixFsError, WriteParentPolicy, atomic_write_nofollow_checked,
        ensure_dir_nofollow_checked, hand_back_to_owner, open_nofollow_read_checked,
        remove_regular_file_nofollow_checked,
    };
    use std::os::unix::fs::{PermissionsExt, symlink};

    let root = std::env::temp_dir().join(format!("grdr-unix-checked-ops-{}", uuid::Uuid::now_v7()));
    let pinned = root.join("pinned");
    let outside = root.join("outside");
    std::fs::create_dir_all(&pinned).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let outside_target = outside.join("dangling-target.txt");
    let dangling_leaf = pinned.join("dangling.txt");
    symlink(&outside_target, &dangling_leaf).unwrap();

    assert!(matches!(
        atomic_write_nofollow_checked(
            &dangling_leaf,
            b"blocked",
            FilePrivacy::Private,
            WriteParentPolicy::VerifiedOnly
        ),
        Err(UnixFsError::SymlinkOrUnsafe(_))
    ));
    assert!(!outside_target.exists());
    assert!(matches!(
        remove_regular_file_nofollow_checked(&dangling_leaf),
        Err(UnixFsError::SymlinkOrUnsafe(_))
    ));
    assert!(hand_back_to_owner(&pinned, &dangling_leaf).is_err());

    let sym_dir = pinned.join("sym-dir");
    symlink(&outside, &sym_dir).unwrap();
    assert!(matches!(
        ensure_dir_nofollow_checked(&sym_dir.join("nested"), DirPrivacy::Private),
        Err(UnixFsError::SymlinkOrUnsafe(_))
    ));
    assert!(!outside.join("nested").exists());
    assert!(matches!(
        atomic_write_nofollow_checked(
            &sym_dir.join("new.txt"),
            b"blocked",
            FilePrivacy::Private,
            WriteParentPolicy::Harden
        ),
        Err(UnixFsError::SymlinkOrUnsafe(_))
    ));
    assert!(!outside.join("new.txt").exists());

    let missing = pinned.join("does-not-exist.txt");
    assert!(matches!(
        open_nofollow_read_checked(&missing),
        Err(UnixFsError::Io {
            kind: std::io::ErrorKind::NotFound,
            ..
        })
    ));

    let protected_file = pinned.join(".claude").join("unreadable.json");
    atomic_write_nofollow_checked(
        &protected_file,
        b"{\"ok\":true}",
        FilePrivacy::Private,
        WriteParentPolicy::Harden,
    )
    .unwrap();
    std::fs::set_permissions(&protected_file, std::fs::Permissions::from_mode(0o000)).unwrap();
    let hand_back_res = hand_back_to_owner(&pinned, &protected_file);
    std::fs::set_permissions(&protected_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    hand_back_res.expect("hand_back_to_owner handles mode 000 via fstatat_nofollow + fchownat");
    assert_eq!(std::fs::read(&protected_file).unwrap(), b"{\"ok\":true}");

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn unix_dir_tree_refuses_symlinks_without_removing_external_targets() {
    use grdr_peer_os::unix_dir_tree::{
        DirTreeError, WipePolicy, remove_dir_tree_nofollow, secure_delete_file_nofollow,
    };
    use std::os::unix::fs::symlink;

    let root = std::env::temp_dir().join(format!(
        "grdr-unix-dirtree-nofollow-{}",
        uuid::Uuid::now_v7()
    ));
    let outside = root.join("outside");
    let outside_nested = outside.join("nested");
    std::fs::create_dir_all(&outside_nested).unwrap();
    let outside_file = outside_nested.join("keep.txt");
    std::fs::write(&outside_file, b"important-data").unwrap();

    let sym_root = root.join("sym-root");
    symlink(&outside, &sym_root).unwrap();
    assert!(matches!(
        remove_dir_tree_nofollow(&sym_root, WipePolicy::UnlinkOnly),
        Err(DirTreeError::SymlinkForbidden(_))
    ));
    assert_eq!(std::fs::read(&outside_file).unwrap(), b"important-data");

    let tree_sym_child_dir = root.join("tree-sym-dir");
    std::fs::create_dir_all(&tree_sym_child_dir).unwrap();
    symlink(&outside, tree_sym_child_dir.join("child")).unwrap();
    assert!(matches!(
        remove_dir_tree_nofollow(
            &tree_sym_child_dir,
            WipePolicy::ZeroThenUnlink { max_bytes: 4096 }
        ),
        Err(DirTreeError::SymlinkForbidden(_))
    ));
    assert_eq!(std::fs::read(&outside_file).unwrap(), b"important-data");

    let tree_sym_child_file = root.join("tree-sym-file");
    std::fs::create_dir_all(&tree_sym_child_file).unwrap();
    let child_link = tree_sym_child_file.join("link.txt");
    symlink(&outside_file, &child_link).unwrap();
    assert!(matches!(
        remove_dir_tree_nofollow(
            &tree_sym_child_file,
            WipePolicy::ZeroThenUnlink { max_bytes: 4096 }
        ),
        Err(DirTreeError::SymlinkForbidden(_))
    ));
    assert_eq!(std::fs::read(&outside_file).unwrap(), b"important-data");

    assert!(matches!(
        secure_delete_file_nofollow(&child_link, 4096),
        Err(DirTreeError::SymlinkForbidden(_))
    ));
    assert!(matches!(
        secure_delete_file_nofollow(&sym_root.join("nested").join("keep.txt"), 4096),
        Err(DirTreeError::SymlinkForbidden(_))
    ));
    assert_eq!(std::fs::read(&outside_file).unwrap(), b"important-data");

    let deep_tree = root.join("deep-tree");
    std::fs::create_dir_all(deep_tree.join("a").join("b")).unwrap();
    symlink(
        &outside_file,
        deep_tree.join("a").join("b").join("leaf-link"),
    )
    .unwrap();
    assert!(matches!(
        remove_dir_tree_nofollow(&deep_tree, WipePolicy::UnlinkOnly),
        Err(DirTreeError::SymlinkForbidden(_))
    ));
    assert_eq!(std::fs::read(&outside_file).unwrap(), b"important-data");

    let deep_dir_link_tree = root.join("deep-dir-link-tree");
    std::fs::create_dir_all(deep_dir_link_tree.join("a").join("b")).unwrap();
    symlink(
        &outside,
        deep_dir_link_tree.join("a").join("b").join("dir-link"),
    )
    .unwrap();
    assert!(matches!(
        remove_dir_tree_nofollow(
            &deep_dir_link_tree,
            WipePolicy::ZeroThenUnlink { max_bytes: 4096 }
        ),
        Err(DirTreeError::SymlinkForbidden(_))
    ));
    assert_eq!(std::fs::read(&outside_file).unwrap(), b"important-data");

    let real_tree = root.join("real-tree");
    std::fs::create_dir_all(real_tree.join("sub")).unwrap();
    std::fs::write(real_tree.join("sub").join("temp.txt"), b"remove-me").unwrap();
    assert!(
        remove_dir_tree_nofollow(&real_tree, WipePolicy::ZeroThenUnlink { max_bytes: 4096 })
            .unwrap()
    );
    assert!(!real_tree.exists());
    assert!(
        !remove_dir_tree_nofollow(&real_tree, WipePolicy::UnlinkOnly).unwrap(),
        "missing directory should return Ok(false)"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn unix_ensure_dir_private_hardens_created_ancestors_without_touching_existing_root() {
    use grdr_peer_os::unix_local_fs::{DirPrivacy, ensure_dir_nofollow_checked};
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!(
        "grdr-unix-private-ancestors-{}",
        uuid::Uuid::now_v7()
    ));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();

    let nested = root.join("a/b/c");
    ensure_dir_nofollow_checked(&nested, DirPrivacy::Private).unwrap();

    let mode_of = |path: &std::path::Path| {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode_of(&root), 0o755);
    assert_eq!(mode_of(&root.join("a")), 0o700);
    assert_eq!(mode_of(&root.join("a/b")), 0o700);
    assert_eq!(mode_of(&nested), 0o700);

    let _ = std::fs::remove_dir_all(&root);
}
