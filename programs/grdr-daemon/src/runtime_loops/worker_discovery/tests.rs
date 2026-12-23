// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Unit tests for canonical sibling, `libexec`, and `self`-slot worker discovery.

use std::path::{Path, PathBuf};

use grdr_wire::endpoint::PlatformKind;
use grdr_wire::install_descriptor::DESCRIPTOR_FILENAME;
use grdr_wire::install_layout::{
    BrandInstallNames, InstallLayout, UpdateAuthorityKind, install_layout_for,
};

use super::{
    WorkerOverrides, discover_trusted_worker_result_with_layout,
    discover_trusted_worker_with_layout, resolve_worker_bins_for_exe,
    resolve_worker_bins_for_exe_with_identity, resolve_worker_lookup_context_for_exe,
    resolve_worker_lookup_context_for_exe_with_identity,
};
use crate::child_args::UpdaterAuthority;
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
fn user_profile_discovers_and_starts_engine_from_user_layout() {
    let root = fresh_root("user_layout_start");
    let bin_dir = root.join(".local").join("share").join("grdr").join("bin");
    let data_dir = root.join("data");
    let state_dir = root.join("state");
    create_private_dir(&bin_dir);
    create_private_dir(&data_dir);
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
        &data_dir,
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
        #[cfg(windows)]
        windows_egress: None,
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
    let data_dir = root.join("data");
    let state_dir = root.join("state");
    create_private_dir(&data_dir);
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
            &data_dir,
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
            &data_dir,
            &state_dir,
        );
        assert_eq!(with_override.engine.as_deref(), Some(engine_exe.as_path()));
        assert_eq!(with_override.uplink, None);
    }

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

#[test]
fn unprotected_prefix_bin_discovers_engine_in_prefix_libexec() {
    let root = fresh_root("user_prefix_libexec");
    let prefix = root.join("prefix");
    let bin_dir = prefix.join("bin");
    let libexec_dir = prefix.join("libexec").join("grdr");
    let data_dir = root.join("data");
    let state_dir = root.join("state");
    create_private_dir(&bin_dir);
    create_private_dir(&libexec_dir);
    create_private_dir(&data_dir);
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
        &data_dir,
        &state_dir,
    );
    assert_eq!(resolved.engine.as_deref(), Some(engine_exe.as_path()));

    let _ = std::fs::remove_dir_all(&root);
}

const MSIX_DESCRIPTOR: &str = "install_method = \"msix\"\n\n[updates]\nauthority = \"managed\"\n";

fn no_overrides() -> WorkerOverrides<'static> {
    WorkerOverrides {
        uplink: None,
        infer: None,
        engine: None,
        updater: None,
        proxy: None,
    }
}

#[test]
fn msix_package_folder_finds_engine_and_updater_and_keeps_its_authority() {
    let root = fresh_root("msix_package");
    let package_dir = root.join("package");
    let data_dir = root.join("data");
    let state_dir = root.join("state");
    create_private_dir(&package_dir);
    create_private_dir(&data_dir);
    create_private_dir(&state_dir);

    let platform = grdr_wire::data_dirs::current_platform();
    let bin_name = |base| grdr_wire::install_layout::worker_binary_filename(base, platform);
    let daemon_exe = package_dir.join(bin_name("grdr-daemon"));
    let engine_exe = package_dir.join(bin_name("grdr-engine"));
    let updater_exe = package_dir.join(bin_name("grdr-updater"));
    for (path, body) in [
        (&daemon_exe, b"daemon".as_slice()),
        (&engine_exe, b"engine".as_slice()),
        (&updater_exe, b"updater".as_slice()),
    ] {
        write_fake_worker(path, body);
    }

    let without_descriptor = resolve_worker_bins_for_exe(
        Some(&daemon_exe),
        no_overrides(),
        false,
        &data_dir,
        &state_dir,
    );
    assert_eq!(without_descriptor.engine, None);
    assert_eq!(without_descriptor.updater, None);

    std::fs::write(package_dir.join(DESCRIPTOR_FILENAME), MSIX_DESCRIPTOR).expect("descriptor");
    let unverified = resolve_worker_bins_for_exe_with_identity(
        Some(&daemon_exe),
        no_overrides(),
        false,
        &data_dir,
        &state_dir,
        None,
        false,
    );
    assert_eq!(unverified.engine, None);
    assert_eq!(unverified.updater, None);
    let wrong_pkg = resolve_worker_bins_for_exe_with_identity(
        Some(&daemon_exe),
        no_overrides(),
        false,
        &data_dir,
        &state_dir,
        Some("Other.Vendor_1.0.0.0_x64__abc"),
        false,
    );
    assert_eq!(wrong_pkg.engine, None);
    assert_eq!(wrong_pkg.updater, None);

    let brand_pkg = format!(
        "{}_1.0.0.0_x64__abc",
        grdr_schema::brand::embedded()
            .expect("embedded brand")
            .os_identity
            .windows_package_name
    );
    let packaged = resolve_worker_bins_for_exe_with_identity(
        Some(&daemon_exe),
        no_overrides(),
        false,
        &data_dir,
        &state_dir,
        Some(&brand_pkg),
        false,
    );
    assert_eq!(packaged.engine.as_deref(), Some(engine_exe.as_path()));
    assert_eq!(packaged.updater.as_deref(), Some(updater_exe.as_path()));
    assert_eq!(packaged.uplink, None);

    std::fs::write(
        data_dir.join("install.toml"),
        "update_authority = \"self\"\n",
    )
    .expect("user install.toml");
    let unverified_ctx = resolve_worker_lookup_context_for_exe_with_identity(
        Some(&daemon_exe),
        false,
        Some(&data_dir),
        Some(&state_dir),
        Some("Other.Vendor_1.0.0.0_x64__abc"),
        false,
    )
    .expect("unverified lookup context");
    assert_eq!(
        unverified_ctx.updater_authority(),
        UpdaterAuthority::Settings(UpdateAuthorityKind::SelfManaged)
    );

    let ctx = resolve_worker_lookup_context_for_exe_with_identity(
        Some(&daemon_exe),
        false,
        Some(&data_dir),
        Some(&state_dir),
        Some(&brand_pkg),
        false,
    )
    .expect("lookup context");
    assert_eq!(
        ctx.updater_authority(),
        UpdaterAuthority::Package(UpdateAuthorityKind::Managed)
    );
    assert_eq!(ctx.active_slot, None);

    std::fs::write(
        package_dir.join(DESCRIPTOR_FILENAME),
        "install_method = \"archive\"\n\n[updates]\nauthority = \"managed\"\n",
    )
    .expect("archive descriptor");
    let user_dir_ctx = resolve_worker_lookup_context_for_exe_with_identity(
        Some(&daemon_exe),
        false,
        Some(&data_dir),
        Some(&state_dir),
        None,
        false,
    )
    .expect("user dir lookup context");
    assert_eq!(
        user_dir_ctx.updater_authority(),
        UpdaterAuthority::Settings(UpdateAuthorityKind::SelfManaged)
    );
    let admin_dir_ctx = resolve_worker_lookup_context_for_exe_with_identity(
        Some(&daemon_exe),
        false,
        Some(&data_dir),
        Some(&state_dir),
        None,
        true,
    )
    .expect("admin dir lookup context");
    assert_eq!(
        admin_dir_ctx.updater_authority(),
        UpdaterAuthority::Package(UpdateAuthorityKind::Managed)
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_unreadable_package_descriptor_keeps_the_binaries_managed_and_finds_no_workers() {
    let root = fresh_root("msix_invalid");
    let package_dir = root.join("package");
    let data_dir = root.join("data");
    let state_dir = root.join("state");
    create_private_dir(&package_dir);
    create_private_dir(&data_dir);
    create_private_dir(&state_dir);

    let platform = grdr_wire::data_dirs::current_platform();
    let daemon_exe = package_dir.join(grdr_wire::install_layout::worker_binary_filename(
        "grdr-daemon",
        platform,
    ));
    let engine_exe = package_dir.join(grdr_wire::install_layout::worker_binary_filename(
        "grdr-engine",
        platform,
    ));
    write_fake_worker(&daemon_exe, b"daemon");
    write_fake_worker(&engine_exe, b"engine");
    std::fs::write(
        package_dir.join(DESCRIPTOR_FILENAME),
        "install_method = \"msix\"\n",
    )
    .expect("partial descriptor");

    let ctx = resolve_worker_lookup_context_for_exe(
        Some(&daemon_exe),
        false,
        Some(&data_dir),
        Some(&state_dir),
    )
    .expect("lookup context");
    assert_eq!(
        ctx.updater_authority(),
        UpdaterAuthority::Package(UpdateAuthorityKind::Managed)
    );
    let resolved = resolve_worker_bins_for_exe(
        Some(&daemon_exe),
        no_overrides(),
        false,
        &data_dir,
        &state_dir,
    );
    assert_eq!(resolved.engine, None);

    let _ = std::fs::remove_dir_all(&root);
}
