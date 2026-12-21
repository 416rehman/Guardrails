// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(
    dead_code,
    reason = "each integration test crate compiles this module and uses a different part of it"
)]

//! Helpers the daemon's integration tests share: a sealed snapshot store to seed policy, and the
//! sibling programs built and staged where the daemon trusts them.

use std::error::Error;
use std::path::PathBuf;
use std::process::Command;

use grdr_store_local::LocalStore;

/// One build of the sibling programs at a time across the tests of one crate.
static SIBLING_BUILD: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn open_daemon_sealed_snapshot_store(
    data_dir: &std::path::Path,
) -> Result<LocalStore, Box<dyn Error>> {
    grdr_peer_os::fs_open::create_private_dir_all(data_dir)?;
    let signing_key = grdr_crypto::load_or_create_keypair_with_scope(
        &data_dir.join("daemon-signing.key"),
        grdr_crypto::KeyFileScope::User,
    )?;
    let key_id = format!("snapshot-seal-{}", signing_key.key_id());
    let sealing_key =
        grdr_identity::resolve_snapshot_sealing_key(grdr_identity::SnapshotSealingRequest {
            vault_dir: &data_dir.join("snapshot-keystore"),
            fallback_key_path: &data_dir.join("snapshot-sealing.key"),
            key_id: &key_id,
            key_scope: grdr_crypto::KeyFileScope::User,
            create_if_missing: true,
        })?
        .ok_or("missing snapshot sealing key")?;
    Ok(LocalStore::open_sealed(
        data_dir.join("snapshot-store"),
        grdr_store_local::SnapshotSealConfig {
            sealing_key: Some(sealing_key.key),
            signing_key,
            hwm_path: data_dir.join("daemon-snapshot-hwm.sig"),
            read_only: false,
        },
    )?)
}

pub fn built_sibling_exe(package_and_bin: &str) -> Result<PathBuf, Box<dyn Error>> {
    const SIBLING_BINS: &[&str] = &[
        "grdr-engine",
        "grdr-hook",
        "grdr-proxy",
        "grdr-uplink",
        "grdr-updater",
    ];

    let _build_guard = SIBLING_BUILD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let daemon_exe = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let bin_dir = daemon_exe
        .parent()
        .ok_or("daemon binary has no directory")?;
    let bin = bin_dir.join(format!("{package_and_bin}{}", std::env::consts::EXE_SUFFIX));
    if bin.is_file() {
        return Ok(bin);
    }
    let mut packages: Vec<&str> = SIBLING_BINS
        .iter()
        .copied()
        .filter(|pkg| {
            !bin_dir
                .join(format!("{pkg}{}", std::env::consts::EXE_SUFFIX))
                .is_file()
        })
        .collect();
    if !packages.contains(&package_and_bin) {
        packages.push(package_and_bin);
    }
    let mut build = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    build.args(["build", "--locked"]);
    for pkg in packages {
        build.args(["-p", pkg]);
    }
    if bin_dir.file_name().is_some_and(|name| name == "release") {
        build.arg("--release");
    }
    let status = build.status()?;
    if !status.success() || !bin.is_file() {
        return Err(format!("building {package_and_bin} failed ({status})").into());
    }
    Ok(bin)
}

pub fn stage_trusted_test_bin(
    bin_dir: &std::path::Path,
    src: &std::path::Path,
) -> Result<PathBuf, Box<dyn Error>> {
    let name = src
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("missing binary filename")?;
    stage_trusted_test_bin_as(bin_dir, src, name)
}

pub fn stage_trusted_test_bin_as(
    bin_dir: &std::path::Path,
    src: &std::path::Path,
    target_name: &str,
) -> Result<PathBuf, Box<dyn Error>> {
    if let Some(parent) = bin_dir.parent()
        && !parent.exists()
    {
        let _ = grdr_peer_os::fs_open::create_private_dir_all(parent)?;
    }
    let _ = grdr_peer_os::fs_open::create_private_dir_all(bin_dir)?;
    let dst = bin_dir.join(target_name);
    std::fs::copy(src, &dst)?;
    #[cfg(windows)]
    if target_name.starts_with("grdr-") {
        // Trigger first-run OS image validation on the copied binary before daemon enforces the 1.5s child handshake budget.
        let _ = Command::new(&dst)
            .arg("--help")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dst)
}
