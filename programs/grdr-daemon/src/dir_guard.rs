// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Directory security guards and local caller privilege checks.

use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use grdr_crypto::{KeyFileScope, SigningKeypair, sha256_hex};
use grdr_model::InstallProfile;
#[cfg(unix)]
use grdr_peer_os::fs_open::restrict_dir_mode_value;
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, create_private_dir_all, open_nofollow_dir,
    open_nofollow_file, verify_open_dir_trust, verify_open_file_trust,
};
use grdr_store_local::fs_hardening::{is_symlink_or_reparse, redact_path_label};
use grdr_wire::peer_auth::{Profile, VerifiedPeer};

use crate::peer_lineage::{
    PeerLineageVerdict, caller_has_agent_ancestry, verify_live_peer_lineage,
};
use crate::types::LocalAccess;

const MIN_PROTECTED_LOCAL_ADMIN_INTEGRITY_RID: u32 = 0x3000;
const MIN_USER_LOCAL_ADMIN_INTEGRITY_RID: u32 = 0x2000;

/// Who must own the daemon's directories, fixed once by the install profile: the daemon's own
/// user in a User install, a privileged principal in a Protected one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirTrust {
    UserOwned,
    PrivilegedOwned,
}

pub(crate) struct LocalCallerClaims<'a> {
    pub profile: Profile,
    pub integrity_rid: Option<u32>,
    pub windows_sid: Option<&'a str>,
    pub uid: Option<u32>,
    pub win_elevated_admin: Option<bool>,
    /// RID 500 of the local account domain and of the joined domain, from LSA.
    pub trusted_administrator_sids: &'a [String],
}

pub(crate) struct DispatchContext {
    pub access: LocalAccess,
    pub recovery: Option<(&'static str, String)>,
}

#[must_use]
pub(crate) const fn key_scope_for_profile(profile: InstallProfile) -> KeyFileScope {
    match profile {
        InstallProfile::User => KeyFileScope::User,
        InstallProfile::Protected => KeyFileScope::Protected,
    }
}

impl DirTrust {
    #[must_use]
    pub(crate) const fn for_profile(profile: InstallProfile) -> Self {
        match profile {
            InstallProfile::User => Self::UserOwned,
            InstallProfile::Protected => Self::PrivilegedOwned,
        }
    }
}

pub(crate) fn private_ephemeral_base_dir() -> PathBuf {
    #[cfg(unix)]
    {
        for key in ["XDG_RUNTIME_DIR", "HOME"] {
            if let Some(val) = std::env::var_os(key)
                && !val.is_empty()
            {
                let candidate = PathBuf::from(val);
                if candidate.is_absolute() {
                    return candidate;
                }
            }
        }
    }
    #[cfg(windows)]
    {
        for key in ["LOCALAPPDATA", "USERPROFILE"] {
            if let Some(val) = std::env::var_os(key)
                && !val.is_empty()
            {
                let candidate = PathBuf::from(val);
                if candidate.is_absolute() {
                    return candidate;
                }
            }
        }
    }
    std::env::temp_dir()
}

pub(crate) fn ensure_dir_secure(
    dir: &Path,
    public_readable: bool,
    trust: DirTrust,
) -> Result<(), String> {
    if public_readable {
        return ensure_shared_readable_dir(dir, trust);
    }
    ensure_private_dir_with_mode(dir, 0o700, trust)
}

/// Ensures a parent directory (for example `data_dir` when `state_dir` is nested below it)
/// forbids unprivileged reads/listings while preserving execute/traverse access on Unix so hooks
/// can reach public/dropbox subdirectories under `state_dir`.
pub(crate) fn ensure_dir_traversable_parent(dir: &Path, trust: DirTrust) -> Result<(), String> {
    ensure_private_dir_with_mode(dir, 0o711, trust)
}

/// Ensures `data_dir` has appropriate permissions given `state_dir`, preserving Unix execute
/// traversal on `data_dir` whenever `state_dir` is nested underneath it.
pub(crate) fn ensure_data_dir_for_state(
    data_dir: &Path,
    state_dir: &Path,
    trust: DirTrust,
) -> Result<(), String> {
    #[cfg(windows)]
    if trust == DirTrust::PrivilegedOwned {
        return ensure_protected_windows_shared_dir(data_dir, "DataDir");
    }
    if state_dir != data_dir && state_dir.starts_with(data_dir) {
        return ensure_dir_traversable_parent(data_dir, trust);
    }
    ensure_dir_secure(data_dir, false, trust)
}

/// Ensures `dir` exists safely without narrowing existing `0o711` or `0o755` permissions down to
/// `0o700` when a helper writes `0o600` files inside an already-initialized daemon directory.
pub(crate) fn ensure_existing_dir_trusted_or_private(
    dir: &Path,
    trust: DirTrust,
) -> Result<(), String> {
    let protected = trust == DirTrust::PrivilegedOwned;
    check_no_ancestor_symlinks(dir).map_err(|e| format!("{}: {e}", redact_path_label(dir)))?;
    match fs::symlink_metadata(dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            ensure_dir_secure(dir, false, trust)
        }
        Err(err) => Err(format!("stat {}: {err}", redact_path_label(dir))),
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return Err(format!(
                    "refusing symlink or non-directory at {}",
                    redact_path_label(dir)
                ));
            }
            let handle = open_nofollow_dir(dir)
                .map_err(|e| format!("open dir {}: {e}", redact_path_label(dir)))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;

                let mode = handle
                    .metadata()
                    .map_err(|e| format!("stat {}: {e}", redact_path_label(dir)))?
                    .permissions()
                    .mode();
                if (mode & 0o022) != 0 {
                    restrict_dir_mode_value(&handle, mode & !0o022 & 0o7777)
                        .map_err(|e| format!("chmod {}: {e}", redact_path_label(dir)))?;
                }
                verify_shared_unix_dir(&handle, dir)?;
            }
            verify_open_dir_trust(&handle, dir, protected)
                .map_err(|e| format!("verify dir {}: {e}", redact_path_label(dir)))
        }
    }
}

fn ensure_private_dir_with_mode(dir: &Path, unix_mode: u32, trust: DirTrust) -> Result<(), String> {
    let protected = trust == DirTrust::PrivilegedOwned;
    check_no_ancestor_symlinks(dir).map_err(|e| format!("{}: {e}", redact_path_label(dir)))?;
    create_private_dir_all(dir)
        .map_err(|e| format!("create private dir {}: {e}", redact_path_label(dir)))?;
    let handle = open_nofollow_dir(dir)
        .map_err(|e| format!("open private dir {}: {e}", redact_path_label(dir)))?;
    #[cfg(unix)]
    {
        restrict_dir_mode_value(&handle, unix_mode)
            .map_err(|e| format!("chmod {unix_mode:04o} {}: {e}", redact_path_label(dir)))?;
    }
    #[cfg(not(unix))]
    let _ = unix_mode;
    verify_open_dir_trust(&handle, dir, protected)
        .map_err(|e| format!("verify private dir {}: {e}", redact_path_label(dir)))
}

fn ensure_shared_readable_dir(dir: &Path, trust: DirTrust) -> Result<(), String> {
    #[cfg(windows)]
    if trust == DirTrust::PrivilegedOwned {
        return ensure_protected_windows_shared_dir(dir, "StateDir");
    }
    let protected = trust == DirTrust::PrivilegedOwned;
    check_no_ancestor_symlinks(dir).map_err(|e| format!("{}: {e}", redact_path_label(dir)))?;
    create_shared_dir_components(dir)?;
    let handle = open_nofollow_dir(dir)
        .map_err(|e| format!("open state dir {}: {e}", redact_path_label(dir)))?;
    #[cfg(unix)]
    {
        restrict_dir_mode_value(&handle, 0o755)
            .map_err(|e| format!("chmod 0755 {}: {e}", redact_path_label(dir)))?;
        verify_shared_unix_dir(&handle, dir)?;
    }
    verify_open_dir_trust(&handle, dir, protected)
        .map_err(|e| format!("verify state dir {}: {e}", redact_path_label(dir)))?;
    Ok(())
}

#[cfg(windows)]
fn ensure_protected_windows_shared_dir(dir: &Path, dir_id: &str) -> Result<(), String> {
    let ids = grdr_wire::windows_identity::DeclaredWindowsIdentities::embedded().map_err(|e| {
        format!(
            "declared Windows identities for {}: {e}",
            redact_path_label(dir)
        )
    })?;
    let readers = ids.dir_reader_sids(dir_id);
    grdr_peer_os::win_peer::ensure_protected_shared_dir(dir, &readers)
        .map_err(|e| format!("verify private dir {}: {e}", redact_path_label(dir)))
}

fn create_shared_dir_components(dir: &Path) -> Result<(), String> {
    let mut acc = PathBuf::new();
    for comp in dir.components() {
        acc.push(comp.as_os_str());
        if matches!(
            comp,
            Component::Prefix(_) | Component::RootDir | Component::CurDir
        ) {
            continue;
        }
        match fs::symlink_metadata(&acc) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return Err(format!(
                        "refusing symlink or non-directory at {}",
                        redact_path_label(&acc)
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                create_single_shared_dir(&acc)?;
            }
            Err(err) => {
                return Err(format!("stat {}: {err}", redact_path_label(&acc)));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn create_single_shared_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut b = fs::DirBuilder::new();
    b.mode(0o755);
    b.create(dir)
        .map_err(|e| format!("create {}: {e}", redact_path_label(dir)))
}

#[cfg(not(unix))]
fn create_single_shared_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir(dir).map_err(|e| format!("create {}: {e}", redact_path_label(dir)))
}

#[cfg(unix)]
fn verify_shared_unix_dir(handle: &fs::File, dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let meta = handle
        .metadata()
        .map_err(|e| format!("stat {}: {e}", redact_path_label(dir)))?;
    let uid = meta.uid();
    let mode = meta.permissions().mode();
    let my_uid = grdr_peer_os::unix_peer::current_effective_ids()
        .map(|ids| ids.0)
        .unwrap_or(u32::MAX);
    if uid != 0 && uid != my_uid {
        return Err(format!("foreign owner on {}", redact_path_label(dir)));
    }
    if (mode & 0o022) != 0 {
        return Err(format!(
            "group/world writable bit set on {}",
            redact_path_label(dir)
        ));
    }
    Ok(())
}

pub(crate) fn derive_device_id(key: &SigningKeypair) -> String {
    grdr_wire::device_request::device_id_for_key(&key.public_key_b64())
}

pub(crate) fn session_recorder_key(device_id: &str, session_id: &str) -> String {
    let digest = sha256_hex(format!("grdr.session.v1\0{device_id}\0{session_id}").as_bytes());
    let short = digest.get(..32).unwrap_or(&digest);
    format!("sess-{short}")
}

pub(crate) fn default_principal() -> crate::state::CallerPrincipal {
    #[cfg(unix)]
    let uid = grdr_peer_os::unix_peer::current_effective_ids().map(|ids| ids.0);
    #[cfg(not(unix))]
    let uid = None;
    #[cfg(windows)]
    let windows_sid = grdr_peer_os::win_peer::current_process_sid().ok();
    #[cfg(not(windows))]
    let windows_sid = None;
    crate::state::CallerPrincipal {
        uid,
        windows_sid,
        containment: crate::types::Containment::Standard,
        process_key: None,
        logon_session: None,
        peer_hold: None,
    }
}

pub(crate) fn local_caller_access(
    peer: &VerifiedPeer,
    expected_started_at_ticks: Option<u64>,
    win_elevated_admin: Option<bool>,
) -> LocalAccess {
    let my_uid = grdr_peer_os::unix_peer::current_effective_ids().map_or(u32::MAX, |ids| ids.0);
    #[cfg(windows)]
    let expected_win_sid = grdr_peer_os::win_peer::current_process_sid().ok();
    #[cfg(not(windows))]
    let expected_win_sid: Option<String> = None;

    let agent_lineage = match expected_started_at_ticks {
        Some(started_at) => {
            verify_live_peer_lineage(peer.pid(), Some(started_at)) != PeerLineageVerdict::Trusted
        }
        None => caller_has_agent_ancestry(peer.pid()),
    };
    let administrator_sids = crate::admin_accounts::trusted_administrator_sids();
    let claims = LocalCallerClaims {
        profile: peer.profile(),
        integrity_rid: peer.integrity_rid(),
        windows_sid: peer.windows_sid(),
        uid: peer.uid(),
        win_elevated_admin,
        trusted_administrator_sids: &administrator_sids,
    };
    local_caller_access_with_context(&claims, expected_win_sid.as_deref(), my_uid, agent_lineage)
}

/// The access a local caller gets: privileged administrators get everything, a protected-profile
/// caller outside any agent's process tree and containment boundary may step up, everyone else
/// reads status. A caller an agent started never gets more than read access.
pub(crate) fn local_caller_access_with_context(
    claims: &LocalCallerClaims<'_>,
    expected_win_sid: Option<&str>,
    daemon_uid: u32,
    agent_ancestry: bool,
) -> LocalAccess {
    if is_privileged_local_caller_with_context(claims, expected_win_sid, daemon_uid, agent_ancestry)
    {
        LocalAccess::Privileged
    } else if step_up_local_caller_allowed(claims, agent_ancestry) {
        LocalAccess::StepUp
    } else {
        LocalAccess::ReadOnly
    }
}

fn step_up_local_caller_allowed(claims: &LocalCallerClaims<'_>, agent_ancestry: bool) -> bool {
    if agent_ancestry || claims.profile != Profile::Protected {
        return false;
    }
    if crate::types::Containment::from_integrity_rid(claims.integrity_rid)
        == crate::types::Containment::Contained
    {
        return false;
    }
    claims.uid.is_some()
        || (claims.windows_sid.is_some_and(|sid| !sid.is_empty()) && claims.integrity_rid.is_some())
}

pub(crate) fn dispatch_access_and_recovery(
    state: &crate::state::DaemonState,
    access: LocalAccess,
    caller: &crate::state::CallerPrincipal,
) -> Option<DispatchContext> {
    let guard = state.inner.lock().ok()?;
    let protected_profile = guard.install_profile == InstallProfile::Protected;
    let recovery = guard.lifecycle.recovery_code().map(|code| {
        (
            code,
            guard
                .lifecycle
                .recovery_reason_string()
                .unwrap_or_else(|| "daemon is running in safe recovery mode".to_owned()),
        )
    });
    Some(DispatchContext {
        access: effective_local_access(access, caller, protected_profile),
        recovery,
    })
}

fn effective_local_access(
    access: LocalAccess,
    caller: &crate::state::CallerPrincipal,
    protected_profile: bool,
) -> LocalAccess {
    if matches!(caller.containment, crate::types::Containment::Contained)
        && (protected_profile || matches!(access, LocalAccess::StepUp))
    {
        LocalAccess::ReadOnly
    } else {
        access
    }
}

pub(crate) fn is_privileged_local_caller_with_context(
    claims: &LocalCallerClaims<'_>,
    expected_win_sid: Option<&str>,
    daemon_uid: u32,
    agent_ancestry: bool,
) -> bool {
    if agent_ancestry {
        return false;
    }
    if claims.integrity_rid.is_none() && claims.uid.is_none() {
        return false;
    }
    if claims.profile == Profile::Protected {
        if let Some(rid) = claims.integrity_rid {
            if rid < MIN_PROTECTED_LOCAL_ADMIN_INTEGRITY_RID {
                return false;
            }
            if let Some(sid) = claims.windows_sid
                && !is_protected_local_admin_sid(
                    sid,
                    expected_win_sid,
                    claims.win_elevated_admin,
                    claims.trusted_administrator_sids,
                )
            {
                return false;
            }
        }
        if let Some(uid) = claims.uid
            && uid != 0
            && uid != daemon_uid
        {
            return false;
        }
        return true;
    }

    if let Some(rid) = claims.integrity_rid {
        if rid < MIN_USER_LOCAL_ADMIN_INTEGRITY_RID {
            return false;
        }
        if expected_win_sid.is_none() || claims.windows_sid != expected_win_sid {
            return false;
        }
    }
    if let Some(uid) = claims.uid
        && uid != 0
        && uid != daemon_uid
    {
        return false;
    }
    true
}

pub(crate) fn is_protected_local_admin_sid(
    sid: &str,
    daemon_sid: Option<&str>,
    win_elevated_admin: Option<bool>,
    trusted_administrator_sids: &[String],
) -> bool {
    matches!(sid, "S-1-5-18")
        || trusted_administrator_sids
            .iter()
            .any(|trusted| trusted == sid)
        || daemon_sid.is_some_and(|d| d == sid)
        || win_elevated_admin == Some(true)
}

pub(crate) fn verify_private_dir_if_exists(dir: &Path) -> Result<(), String> {
    check_no_ancestor_symlinks(dir)
        .map_err(|e| format!("unsafe path {}: {e}", redact_path_label(dir)))?;
    match std::fs::symlink_metadata(dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("stat dir {}: {err}", redact_path_label(dir))),
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return Err(format!(
                    "refusing symlink or non-dir at {}",
                    redact_path_label(dir)
                ));
            }
        }
    }
    let handle =
        open_nofollow_dir(dir).map_err(|e| format!("open dir {}: {e}", redact_path_label(dir)))?;
    verify_open_dir_trust(&handle, dir, false)
        .map_err(|e| format!("untrusted dir {}: {e}", redact_path_label(dir)))
}

pub(crate) fn read_verified_private_text(path: &Path, max_bytes: u64) -> Result<String, String> {
    check_no_ancestor_symlinks(path)
        .map_err(|e| format!("unsafe path {}: {e}", redact_path_label(path)))?;
    let mut file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600)
        .map_err(|e| format!("open {}: {e}", redact_path_label(path)))?;
    verify_open_file_trust(&file, false)
        .map_err(|e| format!("trust check {}: {e}", redact_path_label(path)))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("metadata {}: {e}", redact_path_label(path)))?;
    if meta.len() > max_bytes {
        return Err(format!(
            "file {} exceeds {} byte cap",
            redact_path_label(path),
            max_bytes
        ));
    }
    let mut buf = String::new();
    (&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_string(&mut buf)
        .map_err(|e| format!("read {}: {e}", redact_path_label(path)))?;
    if u64::try_from(buf.len()).map_or(true, |len| len > max_bytes) {
        return Err(format!(
            "file {} grew past the {} byte cap while reading",
            redact_path_label(path),
            max_bytes
        ));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rid_500_is_trusted_only_under_a_trusted_domain_authority() {
        let trusted = vec!["S-1-5-21-11-22-33-500".to_owned()];
        assert!(is_protected_local_admin_sid(
            "S-1-5-21-11-22-33-500",
            None,
            None,
            &trusted
        ));
        for foreign in ["S-1-5-21-99-98-97-500", "S-1-5-80-500", "S-1-1-0-500"] {
            assert!(!is_protected_local_admin_sid(foreign, None, None, &trusted));
            assert!(!is_protected_local_admin_sid(
                foreign,
                None,
                Some(false),
                &[]
            ));
        }
        let foreign_admin = LocalCallerClaims {
            profile: Profile::Protected,
            integrity_rid: Some(0x3000),
            windows_sid: Some("S-1-5-21-99-98-97-500"),
            uid: None,
            win_elevated_admin: Some(false),
            trusted_administrator_sids: &trusted,
        };
        assert!(!is_privileged_local_caller_with_context(
            &foreign_admin,
            Some("S-1-5-18"),
            0,
            false
        ));
        let local_admin = LocalCallerClaims {
            windows_sid: Some("S-1-5-21-11-22-33-500"),
            ..foreign_admin
        };
        assert!(is_privileged_local_caller_with_context(
            &local_admin,
            Some("S-1-5-18"),
            0,
            false
        ));
    }

    #[test]
    fn protected_install_verifies_directories_with_protected_trust() {
        assert_eq!(
            DirTrust::for_profile(InstallProfile::Protected),
            DirTrust::PrivilegedOwned
        );
        assert_eq!(
            DirTrust::for_profile(InstallProfile::User),
            DirTrust::UserOwned
        );
        let dir = private_ephemeral_base_dir()
            .join(format!(".grdr-dir-trust-{}", uuid::Uuid::now_v7().simple()));
        ensure_dir_secure(&dir, false, DirTrust::UserOwned).expect("user-owned private dir");
        let as_privileged = ensure_dir_secure(&dir, false, DirTrust::PrivilegedOwned);
        let privileged_process = grdr_peer_os::unix_peer::current_effective_ids()
            .is_some_and(|ids| ids.0 == 0)
            || grdr_peer_os::windows_pid_is_elevated_admin(std::process::id()).unwrap_or(false);
        if !privileged_process {
            assert!(
                as_privileged.is_err(),
                "a user-owned dir fails privileged trust"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_empty_inherited_claims_non_root_missing_exe_and_medium_integrity() {
        let inherited_empty = LocalCallerClaims {
            profile: Profile::User,
            integrity_rid: None,
            windows_sid: None,
            uid: None,
            win_elevated_admin: None,
            trusted_administrator_sids: &[],
        };
        assert!(!is_privileged_local_caller_with_context(
            &inherited_empty,
            Some("S-1-5-21-9-9-9-1001"),
            1000,
            false
        ));

        let med_win = LocalCallerClaims {
            profile: Profile::Protected,
            integrity_rid: Some(0x2000),
            windows_sid: Some("S-1-5-32-544"),
            uid: None,
            win_elevated_admin: Some(true),
            trusted_administrator_sids: &[],
        };
        assert!(!is_privileged_local_caller_with_context(
            &med_win,
            Some("S-1-5-18"),
            0,
            false
        ));

        let non_elevated_admin_claim = LocalCallerClaims {
            profile: Profile::Protected,
            integrity_rid: Some(0x3000),
            windows_sid: Some("S-1-5-32-544"),
            uid: None,
            win_elevated_admin: Some(false),
            trusted_administrator_sids: &[],
        };
        assert!(!is_privileged_local_caller_with_context(
            &non_elevated_admin_claim,
            Some("S-1-5-18"),
            0,
            false
        ));

        let unknown_elevation_admin = LocalCallerClaims {
            profile: Profile::Protected,
            integrity_rid: Some(0x3000),
            windows_sid: Some("S-1-5-32-544"),
            uid: None,
            win_elevated_admin: None,
            trusted_administrator_sids: &[],
        };
        assert!(!is_privileged_local_caller_with_context(
            &unknown_elevation_admin,
            Some("S-1-5-18"),
            0,
            false
        ));

        let high_elevated = LocalCallerClaims {
            profile: Profile::Protected,
            integrity_rid: Some(0x3000),
            windows_sid: Some("S-1-5-21-9-9-9-1001"),
            uid: None,
            win_elevated_admin: Some(true),
            trusted_administrator_sids: &[],
        };
        assert!(is_privileged_local_caller_with_context(
            &high_elevated,
            Some("S-1-5-18"),
            0,
            false
        ));
        assert!(!is_privileged_local_caller_with_context(
            &high_elevated,
            Some("S-1-5-18"),
            0,
            true
        ));

        let user_wrong_sid = LocalCallerClaims {
            profile: Profile::User,
            integrity_rid: Some(0x2000),
            windows_sid: Some("S-1-5-21-9-9-9-1002"),
            uid: None,
            win_elevated_admin: None,
            trusted_administrator_sids: &[],
        };
        assert!(!is_privileged_local_caller_with_context(
            &user_wrong_sid,
            Some("S-1-5-21-9-9-9-1001"),
            1000,
            false
        ));
    }

    #[cfg(unix)]
    #[test]
    fn ensure_data_dir_for_state_and_existing_trusted_dir_preserve_traverse_and_shared_modes() {
        use std::os::unix::fs::PermissionsExt as _;

        let base = private_ephemeral_base_dir();
        let base = fs::canonicalize(&base).unwrap_or(base);
        let root = base.join(format!(
            "grdr-dir-guard-nested-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let data_dir = root.join("data");
        let nested_state = data_dir.join("state");

        ensure_data_dir_for_state(&data_dir, &nested_state, DirTrust::UserOwned)
            .expect("nested data_dir");
        ensure_dir_secure(&nested_state, true, DirTrust::UserOwned).expect("state_dir");
        assert_eq!(
            fs::symlink_metadata(&data_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o711
        );
        assert_eq!(
            fs::symlink_metadata(&nested_state)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );

        ensure_existing_dir_trusted_or_private(&data_dir, DirTrust::UserOwned)
            .expect("preserve 0o711 data_dir");
        ensure_existing_dir_trusted_or_private(&nested_state, DirTrust::UserOwned)
            .expect("preserve 0o755 state_dir");
        assert_eq!(
            fs::symlink_metadata(&data_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o711
        );
        assert_eq!(
            fs::symlink_metadata(&nested_state)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn protected_step_up_access_requires_identified_standard_non_agent_caller() {
        let protected_low = LocalCallerClaims {
            profile: Profile::Protected,
            integrity_rid: Some(0x1000),
            windows_sid: Some("S-1-5-21-9-9-9-1001"),
            uid: None,
            win_elevated_admin: Some(false),
            trusted_administrator_sids: &[],
        };
        assert_eq!(
            local_caller_access_with_context(&protected_low, Some("S-1-5-18"), 0, false),
            LocalAccess::ReadOnly
        );

        let protected_below_medium = LocalCallerClaims {
            integrity_rid: Some(0x1FFF),
            ..protected_low
        };
        assert_eq!(
            local_caller_access_with_context(&protected_below_medium, Some("S-1-5-18"), 0, false),
            LocalAccess::ReadOnly
        );

        let protected_medium = LocalCallerClaims {
            integrity_rid: Some(0x2000),
            ..protected_low
        };
        assert_eq!(
            local_caller_access_with_context(&protected_medium, Some("S-1-5-18"), 0, false),
            LocalAccess::StepUp
        );
        assert_eq!(
            local_caller_access_with_context(&protected_medium, Some("S-1-5-18"), 0, true),
            LocalAccess::ReadOnly
        );

        let protected_unix_user = LocalCallerClaims {
            profile: Profile::Protected,
            integrity_rid: None,
            windows_sid: None,
            uid: Some(1001),
            win_elevated_admin: None,
            trusted_administrator_sids: &[],
        };
        assert_eq!(
            local_caller_access_with_context(&protected_unix_user, None, 0, false),
            LocalAccess::StepUp
        );

        let protected_unidentified = LocalCallerClaims {
            profile: Profile::Protected,
            integrity_rid: None,
            windows_sid: None,
            uid: None,
            win_elevated_admin: None,
            trusted_administrator_sids: &[],
        };
        assert_eq!(
            local_caller_access_with_context(&protected_unidentified, Some("S-1-5-18"), 0, false),
            LocalAccess::ReadOnly
        );

        let user_low = LocalCallerClaims {
            profile: Profile::User,
            integrity_rid: Some(0x1000),
            windows_sid: Some("S-1-5-21-9-9-9-1001"),
            uid: None,
            win_elevated_admin: None,
            trusted_administrator_sids: &[],
        };
        assert_eq!(
            local_caller_access_with_context(&user_low, Some("S-1-5-21-9-9-9-1001"), 1000, false),
            LocalAccess::ReadOnly
        );
    }
}
