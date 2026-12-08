// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Unit tests for canonical sibling, `libexec`, and `self`-slot worker discovery.

use std::path::{Path, PathBuf};

use grdr_wire::endpoint::PlatformKind;
use grdr_wire::install_layout::{
    BrandInstallNames, InstallLayout, UpdateAuthorityKind, install_layout_for,
};

use super::{
    WorkerOverrides, discover_trusted_worker_with_layout, resolve_worker_bins_for_exe,
    resolve_worker_lookup_context_for_exe,
};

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

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn user_profile_target_debug_binary_does_not_auto_discover_siblings() {
    let root = fresh_root("target_debug_isolated");
    let debug_dir = root.join("target").join("debug");
    let data_dir = root.join("data");
    let state_dir = root.join("state");
    create_private_dir(&debug_dir);
    create_private_dir(&data_dir);
    create_private_dir(&state_dir);

    let platform = grdr_wire::data_dirs::current_platform();
    let bin_name = |base| grdr_wire::install_layout::worker_binary_filename(base, platform);
    let daemon_exe = debug_dir.join(bin_name("grdr-daemon"));
    let engine_exe = debug_dir.join(bin_name("grdr-engine"));
    write_fake_worker(&daemon_exe, b"daemon");
    write_fake_worker(&engine_exe, b"engine");
    for worker in ["grdr-uplink", "grdr-updater", "grdr-proxy", "grdr-infer"] {
        write_fake_worker(&debug_dir.join(bin_name(worker)), b"worker");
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
        &data_dir,
        &state_dir,
    );
    assert_eq!(resolved.engine, None);
    assert_eq!(resolved.uplink, None);
    assert_eq!(resolved.updater, None);
    assert_eq!(resolved.proxy, None);
    assert_eq!(resolved.infer, None);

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
        &data_dir,
        &state_dir,
    );
    assert_eq!(with_override.engine.as_deref(), Some(engine_exe.as_path()));
    assert_eq!(with_override.uplink, None);
    assert_eq!(with_override.updater, None);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn user_profile_installed_prefix_discovers_libexec_and_homebrew_siblings() {
    let root = fresh_root("installed_prefix_user");
    let prefix = root.join("Cellar").join("grdr").join("0.1.0");
    let bin_dir = prefix.join("bin");
    let libexec_dir = prefix.join("libexec").join("grdr");
    let share_dir = prefix.join("share").join("grdr");
    let data_dir = root.join("data");
    let state_dir = root.join("state");
    create_private_dir(&bin_dir);
    create_private_dir(&libexec_dir);
    create_private_dir(&share_dir);
    create_private_dir(&data_dir);
    create_private_dir(&state_dir);

    let platform = grdr_wire::data_dirs::current_platform();
    let bin_name = |base| grdr_wire::install_layout::worker_binary_filename(base, platform);
    let daemon_exe = bin_dir.join(bin_name("grdr-daemon"));
    let engine_exe = libexec_dir.join(bin_name("grdr-engine"));
    let updater_exe = bin_dir.join(bin_name("grdr-updater"));
    write_fake_worker(&daemon_exe, b"daemon");
    write_fake_worker(&engine_exe, b"engine");
    write_fake_worker(&updater_exe, b"updater");
    std::fs::write(
        share_dir.join("install.toml"),
        "profile = \"user\"\nupdate_authority = \"managed\"\n",
    )
    .expect("write prefix install.toml");

    let ctx = resolve_worker_lookup_context_for_exe(
        Some(&daemon_exe),
        false,
        Some(&data_dir),
        Some(&state_dir),
    )
    .expect("lookup context");
    assert_eq!(ctx.authority, UpdateAuthorityKind::Managed);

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
        &data_dir,
        &state_dir,
    );
    assert_eq!(resolved.engine.as_deref(), Some(engine_exe.as_path()));
    assert_eq!(resolved.updater.as_deref(), Some(updater_exe.as_path()));
    assert_eq!(resolved.uplink, None);

    let _ = std::fs::remove_dir_all(&root);
}
