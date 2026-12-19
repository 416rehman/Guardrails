// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Authoritative daemon-owned install-mode record (`install-mode.json`).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use grdr_model::InstallProfile;
use grdr_model::enrolment::{
    INSTALL_MODE_RECORD_FILE, INSTALL_MODE_SCHEMA_VERSION, InstallModeRecord,
};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
    verify_open_dir_trust, verify_open_file_trust,
};
use grdr_wire::data_dirs::encode_install_mode_record;
use jiff::Timestamp;

const TMP_FILE_NAME: &str = "install-mode.json.tmp";

/// Persists `install-mode.json` in verified `state_dir`. Only `grdr-daemon` calls this.
pub(crate) fn write_install_mode_record(
    state_dir: &Path,
    install_profile: InstallProfile,
    device_id: &str,
    require_privileged_owner: bool,
) -> Result<PathBuf, String> {
    check_no_ancestor_symlinks(state_dir).map_err(|e| e.to_string())?;
    let dir_handle = open_nofollow_dir(state_dir).map_err(|e| e.to_string())?;
    verify_open_dir_trust(&dir_handle, state_dir, require_privileged_owner)
        .map_err(|e| e.to_string())?;

    let record = InstallModeRecord {
        schema_version: INSTALL_MODE_SCHEMA_VERSION.to_owned(),
        install_profile,
        device_id: device_id.to_owned(),
        daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
        updated_at: Timestamp::now(),
    };
    record.validate().map_err(str::to_owned)?;
    let bytes = encode_install_mode_record(&record)?;

    let target = state_dir.join(INSTALL_MODE_RECORD_FILE);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(format!(
            "refusing non-regular target at {}",
            target.display()
        ));
    }

    let tmp = state_dir.join(TMP_FILE_NAME);
    if let Ok(meta) = fs::symlink_metadata(&tmp)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(format!(
            "refusing non-regular staging file at {}",
            tmp.display()
        ));
    }

    let mut file = open_nofollow_file(&tmp, OpenNofollowAccess::TruncateCreate, 0o644)
        .map_err(|e| e.to_string())?;
    verify_open_file_trust(&file, require_privileged_owner).map_err(|e| e.to_string())?;
    file.write_all(&bytes)
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
    }
    file.sync_all()
        .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    drop(file);

    fs::rename(&tmp, &target).map_err(|e| format!("rename to {}: {e}", target.display()))?;
    sync_dir(state_dir);
    Ok(target)
}

#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(handle) = fs::File::open(dir) {
        let _ = handle.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

#[cfg(test)]
mod tests {
    use grdr_peer_os::fs_open::read_trusted_file_bounded;
    use grdr_wire::data_dirs::parse_install_mode_record;

    use super::*;

    fn scratch_dir(label: &str) -> PathBuf {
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
            "grdr-install-mode-{label}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        crate::dir_guard::ensure_dir_secure(&dir, true, crate::dir_guard::DirTrust::UserOwned)
            .expect("ensure_dir_secure");
        dir
    }

    #[test]
    fn writes_valid_install_mode_record_readable_with_trust_check() {
        let dir = scratch_dir("write");
        let path = write_install_mode_record(&dir, InstallProfile::Protected, "dev_123", false)
            .expect("write install-mode.json");
        let max_bytes = grdr_wire::data_dirs::install_mode_max_bytes().expect("limits");
        let bytes = read_trusted_file_bounded(&path, false, max_bytes).expect("read trusted file");
        let parsed = parse_install_mode_record(&bytes).expect("parse record");
        assert_eq!(parsed.schema_version, INSTALL_MODE_SCHEMA_VERSION);
        assert_eq!(parsed.install_profile, InstallProfile::Protected);
        assert_eq!(parsed.device_id, "dev_123");
        assert_eq!(parsed.daemon_version, env!("CARGO_PKG_VERSION"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_staging_or_target_file() {
        let dir = scratch_dir("sym");
        let decoy = dir.join("decoy.json");
        fs::write(&decoy, b"{}").unwrap();
        std::os::unix::fs::symlink(&decoy, dir.join(INSTALL_MODE_RECORD_FILE)).unwrap();

        let err = write_install_mode_record(&dir, InstallProfile::User, "dev_1", false)
            .expect_err("symlink target must fail");
        assert!(err.contains("non-regular target"));
        let _ = fs::remove_dir_all(&dir);
    }
}
