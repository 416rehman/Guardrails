// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Protected ACL provisioning helpers for declared Windows worker services (`NT SERVICE\*`).

use std::os::windows::io::{AsHandle as _, BorrowedHandle};
use std::path::Path;

use grdr_wire::windows_identity::{DeclaredWindowsIdentities, SID_LOCAL_SYSTEM};

use crate::PeerError;
use crate::win_acl::{apply_handle_protected_sddl_dacl, query_handle_security_sddl};
use crate::win_acl_sddl::{
    build_restricted_handle_sddl_for, is_declared_product_service_sid_for, parse_owner_sddl_token,
    validate_daemon_or_admin_owner_sid,
};
use crate::win_peer::current_process_sid;

#[cfg(test)]
#[path = "win_acl_tests.rs"]
mod tests;

fn ensure_dir_chain_reparse_safe(
    dir: &Path,
    identities: &DeclaredWindowsIdentities,
    caller_sid: Option<&str>,
    protected: bool,
) -> Result<(), PeerError> {
    use std::path::Component;
    crate::fs_open::check_no_ancestor_symlinks(dir)?;
    let mut acc = std::path::PathBuf::new();
    for comp in dir.components() {
        acc.push(comp.as_os_str());
        if matches!(
            comp,
            Component::Prefix(_) | Component::RootDir | Component::CurDir
        ) {
            continue;
        }
        match std::fs::symlink_metadata(&acc) {
            Ok(meta) => {
                if crate::fs_open::is_reparse_or_symlink(&meta) || !meta.is_dir() {
                    return Err(PeerError::PathUnsafe(format!(
                        "directory {} is a symlink, reparse point, or non-directory",
                        acc.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::create_dir(&acc) {
                    Ok(()) => {
                        let dac_handle = crate::fs_open::open_nofollow_dir_write_dac(&acc)?;
                        validate_owner_before_dacl(
                            dac_handle.as_handle(),
                            identities,
                            caller_sid,
                            protected,
                        )?;
                        let daemon_trustee = daemon_sddl_trustee(identities)?;
                        let caller_ace = match caller_sid {
                            Some(caller) if !identities.is_trusted_service_sid(caller) => {
                                format!("(A;OICI;FA;;;{caller})")
                            }
                            _ => String::new(),
                        };
                        let sddl = format!(
                            "D:P(A;OICI;FA;;;{daemon_trustee})(A;OICI;FA;;;BA){caller_ace}"
                        );
                        apply_handle_protected_sddl_dacl(
                            dac_handle.as_handle(),
                            &sddl,
                            "service-parent-dir",
                        )?;
                    }
                    Err(create_err) if create_err.kind() == std::io::ErrorKind::AlreadyExists => {
                        let meta = std::fs::symlink_metadata(&acc).map_err(|e| {
                            PeerError::PathUnsafe(format!("stat dir {} failed: {e}", acc.display()))
                        })?;
                        if crate::fs_open::is_reparse_or_symlink(&meta) || !meta.is_dir() {
                            return Err(PeerError::PathUnsafe(format!(
                                "directory {} is a symlink, reparse point, or non-directory",
                                acc.display()
                            )));
                        }
                    }
                    Err(create_err) => {
                        return Err(PeerError::PathUnsafe(format!(
                            "create_dir {} failed: {create_err}",
                            acc.display()
                        )));
                    }
                }
            }
            Err(err) => {
                return Err(PeerError::PathUnsafe(format!(
                    "stat dir {} failed: {err}",
                    acc.display()
                )));
            }
        }
    }
    Ok(())
}

fn require_declared_service_sid(
    service_sid: &str,
    identities: &DeclaredWindowsIdentities,
    context: &str,
) -> Result<(), PeerError> {
    if !is_declared_product_service_sid_for(service_sid, identities) {
        return Err(PeerError::Unverifiable(format!(
            "{context} requires a declared product NT SERVICE SID, got `{service_sid}`"
        )));
    }
    Ok(())
}

fn daemon_account_sid(identities: &DeclaredWindowsIdentities) -> Result<&str, PeerError> {
    identities
        .daemon()
        .map(|d| d.account_sid.as_str())
        .ok_or_else(|| {
            PeerError::Unverifiable("declared Windows daemon identity missing".to_string())
        })
}

fn daemon_sddl_trustee(identities: &DeclaredWindowsIdentities) -> Result<&str, PeerError> {
    let daemon_sid = daemon_account_sid(identities)?;
    if daemon_sid == SID_LOCAL_SYSTEM {
        Ok("SY")
    } else {
        Ok(daemon_sid)
    }
}

pub(crate) fn build_protected_shared_dir_sddl_for(
    reader_sids: &[String],
    caller_sid: Option<&str>,
    identities: &DeclaredWindowsIdentities,
) -> Result<String, PeerError> {
    let daemon_sid = daemon_account_sid(identities)?;
    let daemon_trustee = daemon_sddl_trustee(identities)?;
    let mut seen_readers: Vec<&str> = Vec::with_capacity(reader_sids.len());
    for sid in reader_sids {
        if sid == daemon_sid {
            continue;
        }
        require_declared_service_sid(sid, identities, "protected directory grant")?;
        if !seen_readers.contains(&sid.as_str()) {
            seen_readers.push(sid.as_str());
        }
    }
    let mut sddl = format!("D:P(A;OICI;FA;;;{daemon_trustee})(A;OICI;FA;;;BA)");
    if let Some(caller) = caller_sid
        && !identities.is_trusted_service_sid(caller)
    {
        sddl.push_str(&format!("(A;OICI;FA;;;{caller})"));
    }
    for sid in seen_readers {
        sddl.push_str(&format!("(A;;FRFX;;;{sid})"));
    }
    Ok(sddl)
}

fn validate_owner_before_dacl(
    handle: BorrowedHandle<'_>,
    identities: &DeclaredWindowsIdentities,
    caller_sid: Option<&str>,
    protected: bool,
) -> Result<(), PeerError> {
    let sec = query_handle_security_sddl(handle)?;
    let owner_token = parse_owner_sddl_token(&sec.owner_sddl);
    validate_daemon_or_admin_owner_sid(
        &sec.owner_sid,
        owner_token,
        identities,
        caller_sid,
        protected,
    )
}

/// Creates `dir` safely (no ancestor or leaf reparse points) with a protected
/// DACL granting full access only to `LocalSystem` (`SY`), Administrators (`BA`), and `service_sid`.
pub fn ensure_service_writable_private_dir(dir: &Path, service_sid: &str) -> Result<(), PeerError> {
    ensure_service_writable_private_dir_checked(dir, service_sid, true)
}

pub(crate) fn ensure_service_writable_private_dir_checked(
    dir: &Path,
    service_sid: &str,
    protected: bool,
) -> Result<(), PeerError> {
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    require_declared_service_sid(service_sid, identities, "service staging directory")?;
    let caller_sid = (!protected).then(current_process_sid).transpose()?;
    ensure_dir_chain_reparse_safe(dir, identities, caller_sid.as_deref(), protected)?;
    let dac_handle = crate::fs_open::open_nofollow_dir_write_dac(dir)?;
    validate_owner_before_dacl(
        dac_handle.as_handle(),
        identities,
        caller_sid.as_deref(),
        protected,
    )?;
    let mut sddl = build_restricted_handle_sddl_for("OICI", service_sid, identities)?;
    if let Some(caller) = caller_sid.as_deref()
        && !identities.is_trusted_service_sid(caller)
    {
        sddl.push_str(&format!("(A;OICI;FA;;;{caller})"));
    }
    apply_handle_protected_sddl_dacl(dac_handle.as_handle(), &sddl, "service-directory")?;
    let verified_handle = crate::fs_open::open_nofollow_dir(dir)?;
    crate::fs_open::verify_open_dir_trust(&verified_handle, dir, protected)
}

/// Ensures `dir` exists safely (no ancestor or leaf reparse points) with a protected DACL granting
/// full access to `LocalSystem` (`SY`) and Administrators (`BA`), plus non-inherited read/traverse
/// access (`FRFX`) to each declared Guardrails service SID in `reader_sids`.
pub fn ensure_protected_shared_dir(dir: &Path, reader_sids: &[String]) -> Result<(), PeerError> {
    ensure_protected_shared_dir_checked(dir, reader_sids, true)
}

pub(crate) fn ensure_protected_shared_dir_checked(
    dir: &Path,
    reader_sids: &[String],
    protected: bool,
) -> Result<(), PeerError> {
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    let caller_sid = (!protected).then(current_process_sid).transpose()?;
    let sddl = build_protected_shared_dir_sddl_for(reader_sids, caller_sid.as_deref(), identities)?;
    ensure_dir_chain_reparse_safe(dir, identities, caller_sid.as_deref(), protected)?;
    let dac_handle = crate::fs_open::open_nofollow_dir_write_dac(dir)?;
    validate_owner_before_dacl(
        dac_handle.as_handle(),
        identities,
        caller_sid.as_deref(),
        protected,
    )?;
    apply_handle_protected_sddl_dacl(dac_handle.as_handle(), &sddl, "protected-shared-directory")?;
    let verified_handle = crate::fs_open::open_nofollow_dir(dir)?;
    crate::fs_open::verify_open_dir_trust(&verified_handle, dir, protected)
}

/// Applies a protected DACL granting full access to `LocalSystem` (`SY`) and Administrators
/// (`BA`), and read-only access (`FR`) to `service_sid`, on an existing private file.
pub fn ensure_service_readable_private_file(
    path: &Path,
    service_sid: &str,
) -> Result<(), PeerError> {
    ensure_service_readable_private_file_checked(path, service_sid, true)
}

/// Applies a protected DACL granting full access to the daemon and Administrators (`BA`) plus
/// read-only access (`FR`) to `service_sid` directly on an already-open file handle, then verifies
/// trust on that same handle.
pub fn apply_service_readable_dacl_to_handle(
    file: &std::fs::File,
    service_sid: &str,
    protected: bool,
) -> Result<(), PeerError> {
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    require_declared_service_sid(service_sid, identities, "service file grant")?;
    let caller_sid = (!protected).then(current_process_sid).transpose()?;
    validate_owner_before_dacl(
        file.as_handle(),
        identities,
        caller_sid.as_deref(),
        protected,
    )?;
    let daemon_trustee = daemon_sddl_trustee(identities)?;
    let caller_ace = match caller_sid.as_deref() {
        Some(caller) if !identities.is_trusted_service_sid(caller) => {
            format!("(A;;FA;;;{caller})")
        }
        _ => String::new(),
    };
    let sddl =
        format!("D:P(A;;FA;;;{daemon_trustee})(A;;FA;;;BA){caller_ace}(A;;FR;;;{service_sid})");
    apply_handle_protected_sddl_dacl(file.as_handle(), &sddl, "service-file")?;
    crate::fs_open_trust::verify_open_file_trust(file, protected)
}

pub(crate) fn ensure_service_readable_private_file_checked(
    path: &Path,
    service_sid: &str,
    protected: bool,
) -> Result<(), PeerError> {
    use std::os::windows::fs::OpenOptionsExt as _;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_SHARE_READ: u32 = 0x0001;
    const WRITE_DAC_AND_QUERY: u32 = 0x0016_0081;

    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    require_declared_service_sid(service_sid, identities, "service file grant")?;
    crate::fs_open::check_no_ancestor_symlinks(path)?;
    let pre = std::fs::symlink_metadata(path)
        .map_err(|e| crate::fs_open::io_open_error("stat private file", path, e))?;
    if crate::fs_open::is_reparse_or_symlink(&pre) || !pre.is_file() {
        return Err(PeerError::PathUnsafe(format!(
            "refusing non-regular service file at {}",
            path.display()
        )));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.access_mode(WRITE_DAC_AND_QUERY);
    opts.share_mode(FILE_SHARE_READ);
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let dac_file = opts
        .open(path)
        .map_err(|e| crate::fs_open::io_open_error("open private file", path, e))?;
    let post = dac_file
        .metadata()
        .map_err(|e| crate::fs_open::io_open_error("stat opened private file", path, e))?;
    if crate::fs_open::is_reparse_or_symlink(&post) || !post.is_file() {
        return Err(PeerError::PathUnsafe(format!(
            "refusing non-regular service file at {}",
            path.display()
        )));
    }
    apply_service_readable_dacl_to_handle(&dac_file, service_sid, protected)
}
