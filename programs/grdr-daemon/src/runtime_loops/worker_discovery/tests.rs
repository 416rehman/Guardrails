// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Unit tests for canonical sibling, `libexec`, and `self`-slot worker discovery.

use std::path::{Path, PathBuf};

use grdr_wire::endpoint::PlatformKind;
use grdr_wire::install_layout::{
    BrandInstallNames, InstallLayout, UpdateAuthorityKind, install_layout_for,
};

use super::{
    WorkerOverrides, discover_trusted_worker_result_with_layout,
    discover_trusted_worker_with_layout, resolve_worker_bins_for_exe,
};
use crate::child_loop::build_child_command;
use crate::supervisor::{ChildRole, RestartSpec};

fn linux_layout() -> InstallLayout {
    install_layout_for(
        PlatformKind::Linux,
        &BrandInstallNames {
            namespace: "grdr".to_owned(),
            windows_program_dir: "Guardrails ADR".to_owned(),
            windows_data_dir: "Guardrails".to_owned(),
        },
    )
}

fn fresh_root(label: &str) -> PathBuf {
    let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
        "grdr-worker-layout-{label}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&root);
    grdr_peer_os::fs_open::create_private_dir_all(&root).expect("create private temp root");
    root
}

fn create_private_dir(dir: &Path) {
    grdr_peer_os::fs_open::create_private_dir_all(dir).expect("create private dir");
}

fn write_fake_worker(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("write fake worker");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .expect("chmod fake worker");
    }
}

#[test]
fn linux_prefix_discovers_engine_in_libexec_and_companions_in_bin() {
    let root = fresh_root("linux_libexec");
    let prefix = root.join("prefix");
    let bin_dir = prefix.join("bin");
    let libexec_dir = prefix.join("libexec").join("grdr");
    create_private_dir(&bin_dir);
    create_private_dir(&libexec_dir);

    let daemon_exe = bin_dir.join("grdr-daemon");
    let engine_exe = libexec_dir.join("grdr-engine");
    write_fake_worker(&daemon_exe, b"daemon");
    write_fake_worker(&engine_exe, b"engine");
    for worker in ["grdr-uplink", "grdr-updater", "grdr-proxy", "grdr-infer"] {
        write_fake_worker(&bin_dir.join(worker), b"worker");
    }

    let layout = linux_layout();
    let resolved_engine = discover_trusted_worker_with_layout(
        &daemon_exe,
        "grdr-engine",
        false,
        &layout,
        UpdateAuthorityKind::Managed,
        None,
    );
    assert_eq!(resolved_engine.as_deref(), Some(engine_exe.as_path()));

    for worker in ["grdr-uplink", "grdr-updater", "grdr-proxy", "grdr-infer"] {
        let resolved = discover_trusted_worker_with_layout(
            &daemon_exe,
            worker,
            false,
            &layout,
            UpdateAuthorityKind::Managed,
            None,
        );
        assert_eq!(
            resolved.as_deref(),
            Some(bin_dir.join(worker).as_path()),
            "companion worker {worker}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn non_system_prefix_missing_engine_returns_none() {
    let root = fresh_root("missing_engine");
    let bin_dir = root.join("prefix").join("bin");
    create_private_dir(&bin_dir);
    let daemon_exe = bin_dir.join("grdr-daemon");
    write_fake_worker(&daemon_exe, b"daemon");

    let layout = linux_layout();
    let resolved = discover_trusted_worker_with_layout(
        &daemon_exe,
        "grdr-engine",
        false,
        &layout,
        UpdateAuthorityKind::Managed,
        None,
    );
    assert_eq!(resolved, None);
    let err = discover_trusted_worker_result_with_layout(
        &daemon_exe,
        "grdr-engine",
        false,
        &layout,
        UpdateAuthorityKind::Managed,
        None,
    )
    .expect_err("missing engine must list searched directories");
    assert_eq!(err.matches("not found").count(), 2, "{err}");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn self_authority_resolves_active_slot_worker_before_libexec() {
    let root = fresh_root("self_slot");
    let sys_bin = root.join("usr_bin");
    let sys_libexec = root.join("usr_libexec_grdr");
    let slots_dir = root.join("slots");
    let slot_libexec = slots_dir.join("slot_b").join("libexec").join("grdr");
    create_private_dir(&sys_bin);
    create_private_dir(&sys_libexec);
    create_private_dir(&slot_libexec);

    let daemon_exe = sys_bin.join("grdr-daemon");
    let slot_engine = slot_libexec.join("grdr-engine");
    let sys_engine = sys_libexec.join("grdr-engine");
    write_fake_worker(&daemon_exe, b"daemon");
    write_fake_worker(&slot_engine, b"slot-engine");
    write_fake_worker(&sys_engine, b"sys-engine");

    let layout = InstallLayout {
        platform: PlatformKind::Linux,
        namespace: "grdr".to_owned(),
        system_bin_dirs: vec![sys_bin],
        libexec_dir: sys_libexec,
        slots_dir: slots_dir.clone(),
        install_config_paths: Vec::new(),
    };
    write_fake_worker(&slots_dir.join("current"), b"b\n");
    let active = grdr_wire::install_layout::resolve_active_slot(&slots_dir);
    assert_eq!(active.as_deref(), Some("b"));

    let resolved = discover_trusted_worker_with_layout(
        &daemon_exe,
        "grdr-engine",
        false,
        &layout,
        UpdateAuthorityKind::SelfManaged,
        active.as_deref(),
    );
    assert_eq!(resolved.as_deref(), Some(slot_engine.as_path()));

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn symlinked_bin_candidate_fails_closed_without_libexec_fallback() {
    use std::os::unix::fs::symlink;

    let root = fresh_root("symlink_refusal");
    let prefix = root.join("prefix");
    let bin_dir = prefix.join("bin");
    let libexec_dir = prefix.join("libexec").join("grdr");
    create_private_dir(&bin_dir);
    create_private_dir(&libexec_dir);

    let daemon_exe = bin_dir.join("grdr-daemon");
    let real_engine = libexec_dir.join("grdr-engine");
    write_fake_worker(&daemon_exe, b"daemon");
    write_fake_worker(&real_engine, b"engine");
    symlink(&real_engine, bin_dir.join("grdr-engine")).expect("symlink candidate");

    let layout = linux_layout();
    let resolved = discover_trusted_worker_with_layout(
        &daemon_exe,
        "grdr-engine",
        false,
        &layout,
        UpdateAuthorityKind::Managed,
        None,
    );
    assert_eq!(resolved, None);
    let err = discover_trusted_worker_result_with_layout(
        &daemon_exe,
        "grdr-engine",
        false,
        &layout,
        UpdateAuthorityKind::Managed,
        None,
    )
    .expect_err("symlinked candidate must fail closed");
    assert!(!err.contains("not found"), "{err}");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn user_profile_discovers_and_starts_engine_from_user_layout() {
    let root = fresh_root("user_layout_start");
    let bin_dir = root.join(".local").join("share").join("grdr").join("bin");
    let state_dir = root.join("state");
    create_private_dir(&bin_dir);
    create_private_dir(&state_dir);

    let platform = grdr_wire::data_dirs::current_platform();
    let daemon_exe = bin_dir.join(grdr_wire::install_layout::worker_binary_filename(
        "grdr-daemon",
        platform,
    ));
    let engine_exe = bin_dir.join(grdr_wire::install_layout::worker_binary_filename(
        "grdr-engine",
        platform,
    ));
    let current_exe = std::env::current_exe().expect("test binary path");
    std::fs::copy(&current_exe, &daemon_exe).expect("copy stand-in daemon binary");
    std::fs::copy(&current_exe, &engine_exe).expect("copy stand-in engine binary");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(&daemon_exe, mode.clone()).expect("chmod daemon");
        std::fs::set_permissions(&engine_exe, mode).expect("chmod engine");
    }

    let resolved = resolve_worker_bins_for_exe(
        Some(&daemon_exe),
        WorkerOverrides {
            uplink: None,
            infer: None,
            engine: None,
            updater: None,
            proxy: None,
        },
        false,
        &state_dir,
    );
    assert_eq!(resolved.engine.as_deref(), Some(engine_exe.as_path()));
    assert_eq!(resolved.uplink, None);
    assert_eq!(resolved.updater, None);

    let spec = RestartSpec {
        role: ChildRole::Engine,
        bin_path: resolved.engine.expect("discovered engine path"),
        extra_args: vec![
            "--exact".into(),
            "child_loop::containment_tests::contained_engine_idle_entry".into(),
            "--ignored".into(),
        ],
        work_dir: state_dir.join("engine-work"),
        ladder_path: state_dir.join("engine-ladder.bin"),
        protected_profile: false,
        helper_bins: Vec::new(),
        uplink_origin: None,
    };
    let prepared = build_child_command(&spec).expect("build contained engine command");
    let launch = prepared.containment.expect("engine containment plan");
    let mut command = prepared.command;
    command
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut child = prepared
        .binary
        .spawn(&mut command)
        .expect("start discovered engine");
    let attached = launch.attach(&child);
    std::thread::sleep(std::time::Duration::from_millis(250));
    let running = child.try_wait().map(|status| status.is_none());
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&root);

    attached.expect("attach containment to discovered engine");
    assert!(
        running.is_ok_and(|alive| alive),
        "discovered user-profile engine failed to stay running"
    );
}

#[test]
fn unprotected_dev_target_dir_skips_auto_discovery_without_cli_overrides() {
    let root = fresh_root("dev_target_no_auto");
    let state_dir = root.join("state");
    create_private_dir(&state_dir);
    let platform = grdr_wire::data_dirs::current_platform();
    let daemon_name = grdr_wire::install_layout::worker_binary_filename("grdr-daemon", platform);
    let engine_name = grdr_wire::install_layout::worker_binary_filename("grdr-engine", platform);
    let uplink_name = grdr_wire::install_layout::worker_binary_filename("grdr-uplink", platform);

    for profile_dir in ["debug", "release"] {
        let dir = root.join("target").join(profile_dir);
        create_private_dir(&dir);
        let daemon_exe = dir.join(&daemon_name);
        let engine_exe = dir.join(&engine_name);
        let uplink_exe = dir.join(&uplink_name);
        write_fake_worker(&daemon_exe, b"daemon");
        write_fake_worker(&engine_exe, b"engine");
        write_fake_worker(&uplink_exe, b"uplink");

        let resolved = resolve_worker_bins_for_exe(
            Some(&daemon_exe),
            WorkerOverrides {
                uplink: None,
                infer: None,
                engine: None,
                updater: None,
                proxy: None,
            },
            false,
            &state_dir,
        );
        assert_eq!(resolved.engine, None, "{profile_dir}");
        assert_eq!(resolved.uplink, None, "{profile_dir}");
        assert_eq!(resolved.infer, None, "{profile_dir}");
        assert_eq!(resolved.updater, None, "{profile_dir}");
        assert_eq!(resolved.proxy, None, "{profile_dir}");

        let with_override = resolve_worker_bins_for_exe(
            Some(&daemon_exe),
            WorkerOverrides {
                uplink: None,
                infer: None,
                engine: Some(&engine_exe),
                updater: None,
                proxy: None,
            },
            false,
            &state_dir,
        );
        assert_eq!(with_override.engine.as_deref(), Some(engine_exe.as_path()));
        assert_eq!(with_override.uplink, None);
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn unprotected_prefix_bin_discovers_engine_in_prefix_libexec() {
    let root = fresh_root("user_prefix_libexec");
    let prefix = root.join("prefix");
    let bin_dir = prefix.join("bin");
    let libexec_dir = prefix.join("libexec").join("grdr");
    let state_dir = root.join("state");
    create_private_dir(&bin_dir);
    create_private_dir(&libexec_dir);
    create_private_dir(&state_dir);

    let platform = grdr_wire::data_dirs::current_platform();
    let daemon_exe = bin_dir.join(grdr_wire::install_layout::worker_binary_filename(
        "grdr-daemon",
        platform,
    ));
    let engine_exe = libexec_dir.join(grdr_wire::install_layout::worker_binary_filename(
        "grdr-engine",
        platform,
    ));
    write_fake_worker(&daemon_exe, b"daemon");
    write_fake_worker(&engine_exe, b"engine");

    let resolved = resolve_worker_bins_for_exe(
        Some(&daemon_exe),
        WorkerOverrides {
            uplink: None,
            infer: None,
            engine: None,
            updater: None,
            proxy: None,
        },
        false,
        &state_dir,
    );
    assert_eq!(resolved.engine.as_deref(), Some(engine_exe.as_path()));

    let _ = std::fs::remove_dir_all(&root);
}
