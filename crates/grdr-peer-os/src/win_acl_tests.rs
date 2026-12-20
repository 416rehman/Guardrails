// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::fs;
use std::os::windows::io::AsHandle as _;
use std::path::PathBuf;
use std::process::Command;

use grdr_wire::windows_identity::{
    DeclaredWindowsIdentities, SID_LOCAL_SERVICE, SID_LOCAL_SYSTEM, SID_NETWORK_SERVICE,
    SID_TRUSTED_INSTALLER, WindowsServiceRole,
};

use super::{
    build_protected_shared_dir_sddl_for, ensure_protected_shared_dir,
    ensure_protected_shared_dir_checked, ensure_service_readable_private_file,
    ensure_service_readable_private_file_checked, ensure_service_writable_private_dir,
    ensure_service_writable_private_dir_checked,
};
use crate::PeerError;
use crate::fs_open::{
    OpenNofollowAccess, create_private_dir_all, open_nofollow_dir, open_nofollow_file,
};
use crate::win_acl::query_handle_security_sddl;

struct TempCleanup(PathBuf);

impl Drop for TempCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_test_root(tag: &str) -> TempCleanup {
    let base = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!(
        "grdr-win-acl-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = create_private_dir_all(&dir).expect("create private temp test dir");
    TempCleanup(dir)
}

#[test]
fn rejects_undeclared_service_sids_and_trusted_installer() {
    let root = temp_test_root("undeclared-sid");
    let dir = root.0.join("staging");
    let file = root.0.join("secret.bin");
    fs::write(&file, b"ok").expect("seed file");

    let undeclared_sid = "S-1-5-80-1111111111-2222222222-3333333333-4444444444-5555555555";
    for bad_sid in [
        undeclared_sid,
        SID_TRUSTED_INSTALLER,
        "S-1-1-0",
        "SY",
        SID_LOCAL_SERVICE,
        "LS",
        SID_NETWORK_SERVICE,
        "NS",
    ] {
        assert!(
            matches!(
                ensure_service_writable_private_dir(&dir, bad_sid),
                Err(PeerError::Unverifiable(_))
            ),
            "staging dir accepted undeclared SID {bad_sid}"
        );
        assert!(
            matches!(
                ensure_service_readable_private_file(&file, bad_sid),
                Err(PeerError::Unverifiable(_))
            ),
            "readable file accepted undeclared SID {bad_sid}"
        );
        assert!(
            matches!(
                ensure_protected_shared_dir(&root.0.join("shared"), &[bad_sid.to_owned()]),
                Err(PeerError::Unverifiable(_))
            ),
            "shared dir accepted undeclared SID {bad_sid}"
        );
    }
    assert!(matches!(
        ensure_service_writable_private_dir(&dir, SID_LOCAL_SYSTEM),
        Err(PeerError::Unverifiable(_))
    ));
    assert!(matches!(
        ensure_service_readable_private_file(&file, SID_LOCAL_SYSTEM),
        Err(PeerError::Unverifiable(_))
    ));
}

#[test]
fn protected_helpers_refuse_foreign_owner_without_mutating_dacl() {
    let ids = DeclaredWindowsIdentities::embedded().expect("embedded identities");
    let uplink_sid = &ids
        .service(WindowsServiceRole::Uplink)
        .expect("uplink")
        .service_sid;
    let proxy_sid = &ids
        .service(WindowsServiceRole::Proxy)
        .expect("proxy")
        .service_sid;
    let caller_sid = crate::win_peer::current_process_sid().expect("caller sid");
    // Elevated admin processes create files owned by Administrators, which Protected helpers accept.
    let elevated = crate::win_peer::windows_pid_is_elevated_admin(std::process::id())
        .expect("elevation probe");
    if elevated || crate::win_acl_sddl::is_privileged_os_filesystem_sid(&caller_sid) {
        return;
    }

    let root = temp_test_root("foreign-owner");
    let file = root.0.join("floor.bin");
    fs::write(&file, b"payload").expect("write floor test file");
    let before_file = query_handle_security_sddl(
        open_nofollow_file(&file, OpenNofollowAccess::ReadOnly, 0o600)
            .expect("open floor file")
            .as_handle(),
    )
    .expect("query file sddl before");

    assert!(matches!(
        ensure_service_readable_private_file(&file, proxy_sid),
        Err(PeerError::PathForeign)
    ));
    let after_file = query_handle_security_sddl(
        open_nofollow_file(&file, OpenNofollowAccess::ReadOnly, 0o600)
            .expect("reopen floor file")
            .as_handle(),
    )
    .expect("query file sddl after");
    assert_eq!(before_file.dacl_sddl, after_file.dacl_sddl);

    let staging = root.0.join("uplink-staging");
    fs::create_dir(&staging).expect("create staging dir");
    let before_dir = query_handle_security_sddl(
        open_nofollow_dir(&staging)
            .expect("open staging")
            .as_handle(),
    )
    .expect("query dir sddl before");
    assert!(matches!(
        ensure_service_writable_private_dir(&staging, uplink_sid),
        Err(PeerError::PathForeign)
    ));
    let after_dir = query_handle_security_sddl(
        open_nofollow_dir(&staging)
            .expect("reopen staging")
            .as_handle(),
    )
    .expect("query dir sddl after");
    assert_eq!(before_dir.dacl_sddl, after_dir.dacl_sddl);
}

#[test]
fn rejects_reparse_ancestors_on_service_dirs_and_files() {
    let ids = DeclaredWindowsIdentities::embedded().expect("embedded identities");
    let uplink_sid = &ids
        .service(WindowsServiceRole::Uplink)
        .expect("uplink")
        .service_sid;
    let proxy_sid = &ids
        .service(WindowsServiceRole::Proxy)
        .expect("proxy")
        .service_sid;

    let root = temp_test_root("reparse-ancestor");
    let target = root.0.join("real-target");
    let junction = root.0.join("junction-parent");
    fs::create_dir_all(&target).expect("create target");
    fs::write(target.join("floor.bin"), b"payload").expect("write target file");

    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&target)
        .status()
        .expect("spawn mklink /J");
    assert!(status.success(), "mklink /J failed: {status}");

    assert!(matches!(
        ensure_service_writable_private_dir_checked(&junction.join("sub"), uplink_sid, false),
        Err(PeerError::PathUnsafe(_))
    ));
    assert!(matches!(
        ensure_service_readable_private_file_checked(&junction.join("floor.bin"), proxy_sid, false),
        Err(PeerError::PathUnsafe(_))
    ));
    let _ = fs::remove_dir(&junction);
}

#[test]
fn applies_protected_sddl_to_declared_service_dirs_and_files_when_owner_trusted() {
    let ids = DeclaredWindowsIdentities::embedded().expect("embedded identities");
    let uplink_sid = &ids
        .service(WindowsServiceRole::Uplink)
        .expect("uplink")
        .service_sid;
    let proxy_sid = &ids
        .service(WindowsServiceRole::Proxy)
        .expect("proxy")
        .service_sid;
    let caller_sid = crate::win_peer::current_process_sid().expect("caller sid");
    if crate::win_acl_sddl::is_privileged_os_filesystem_sid(&caller_sid) {
        return;
    }

    let root = temp_test_root("apply-sddl");
    let state_dir = root.0.join("state");
    ensure_protected_shared_dir_checked(
        &state_dir,
        &[uplink_sid.clone(), proxy_sid.clone()],
        false,
    )
    .expect("apply shared dir SDDL");
    let state_sec = query_handle_security_sddl(
        open_nofollow_dir(&state_dir)
            .expect("open state_dir")
            .as_handle(),
    )
    .expect("query state_dir SDDL");
    assert!(state_sec.dacl_sddl.contains(&format!(";;;{proxy_sid})")));

    let staging = state_dir.join("nested").join("uplink-staging");
    ensure_service_writable_private_dir_checked(&staging, uplink_sid, false)
        .expect("create and harden nested staging dir");
    let staging_sec = query_handle_security_sddl(
        open_nofollow_dir(&staging)
            .expect("open staging")
            .as_handle(),
    )
    .expect("query staging SDDL");
    assert!(
        staging_sec
            .dacl_sddl
            .contains(&format!("FA;;;{uplink_sid})"))
    );

    let floor_file = state_dir.join("floor.bin");
    fs::write(&floor_file, b"GRDRFLT1").expect("write floor.bin");
    ensure_service_readable_private_file_checked(&floor_file, proxy_sid, false)
        .expect("apply readable SDDL to floor.bin");
    let file_sec = query_handle_security_sddl(
        open_nofollow_file(&floor_file, OpenNofollowAccess::ReadOnly, 0o600)
            .expect("open floor_file")
            .as_handle(),
    )
    .expect("query floor_file SDDL");
    assert!(file_sec.dacl_sddl.contains(&format!("FR;;;{proxy_sid})")));
}

#[test]
fn protected_shared_dir_accepts_manifest_dir_reader_sids_for_data_and_state_dirs() {
    let ids = DeclaredWindowsIdentities::embedded().expect("embedded identities");
    let data_readers = ids.dir_reader_sids("DataDir");
    let state_readers = ids.dir_reader_sids("StateDir");
    assert!(data_readers.contains(&SID_LOCAL_SYSTEM.to_owned()));
    assert!(state_readers.contains(&SID_LOCAL_SYSTEM.to_owned()));

    let data_sddl =
        build_protected_shared_dir_sddl_for(&data_readers, None, ids).expect("DataDir SDDL");
    assert!(data_sddl.starts_with("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
    assert!(!data_sddl.contains("FRFX;;;SY"));
    assert!(!data_sddl.contains(SID_LOCAL_SYSTEM));

    let state_sddl =
        build_protected_shared_dir_sddl_for(&state_readers, None, ids).expect("StateDir SDDL");
    assert!(!state_sddl.contains("FRFX;;;SY"));
    assert!(!state_sddl.contains(SID_LOCAL_SYSTEM));

    for role in [
        WindowsServiceRole::Engine,
        WindowsServiceRole::Uplink,
        WindowsServiceRole::Proxy,
    ] {
        let worker_sid = &ids.service(role).expect("worker").service_sid;
        assert!(data_sddl.contains(&format!("(A;;FRFX;;;{worker_sid})")));
        assert!(state_sddl.contains(&format!("(A;;FRFX;;;{worker_sid})")));
    }

    let caller_sid = crate::win_peer::current_process_sid().expect("caller sid");
    if crate::win_acl_sddl::is_privileged_os_filesystem_sid(&caller_sid) {
        return;
    }

    let root = temp_test_root("manifest-shared-dirs");
    let data_dir = root.0.join("data");
    let state_dir = data_dir.join("state");
    ensure_protected_shared_dir_checked(&data_dir, &data_readers, false)
        .expect("DataDir ACL validation must accept daemon S-1-5-18 alongside worker SIDs");
    ensure_protected_shared_dir_checked(&state_dir, &state_readers, false)
        .expect("StateDir ACL validation must accept daemon S-1-5-18 alongside worker SIDs");

    for dir in [&data_dir, &state_dir] {
        let sec = query_handle_security_sddl(open_nofollow_dir(dir).expect("open dir").as_handle())
            .expect("query dir SDDL");
        assert!(!sec.dacl_sddl.contains(SID_LOCAL_SYSTEM));
        for role in [
            WindowsServiceRole::Engine,
            WindowsServiceRole::Uplink,
            WindowsServiceRole::Proxy,
        ] {
            let worker_sid = &ids.service(role).expect("worker").service_sid;
            assert!(
                sec.dacl_sddl.contains(&format!(";;;{worker_sid})")),
                "{} missing worker {role:?}: {}",
                dir.display(),
                sec.dacl_sddl
            );
        }
    }
}
