// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Verified package staging guard, platform matching, and error mapping for `grdr protect`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::enrol::EnrolCliError;
use crate::fs_safe::reject_symlinks_on_existing_prefixes;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPackagePlatform {
    Windows,
    MacOs,
    LinuxDeb,
    LinuxRpm,
}

#[derive(Debug)]
pub(crate) struct TempStagingGuard {
    pub dir: PathBuf,
}

#[derive(Debug)]
pub enum PendingProtectCommit {
    TufWatermarks(crate::airgap::verify_artefact_tuf::PendingTufWatermarks),
    AirgapState(crate::airgap::airgap_verify_flow::PendingAirgapState),
}

#[derive(Debug)]
pub struct VerifiedProtectPackage {
    pub installer_path: PathBuf,
    pub platform: HostPackagePlatform,
    pub package_sha256: String,
    pub source_label: &'static str,
    pub source_display: String,
    pub verification_detail: String,
    /// The release the package carries, when the verified source declares it.
    pub expected_version: Option<String>,
    pub pending_commit: Option<PendingProtectCommit>,
    pub(crate) _staging: Option<TempStagingGuard>,
}

impl PendingProtectCommit {
    pub fn commit(self) -> Result<(), EnrolCliError> {
        let res = match self {
            Self::TufWatermarks(pending) => pending.commit(),
            Self::AirgapState(pending) => pending.commit(),
        };
        res.map_err(map_airgap_err)
    }
}

impl HostPackagePlatform {
    #[must_use]
    pub fn current_candidates() -> &'static [Self] {
        #[cfg(windows)]
        {
            &[Self::Windows]
        }
        #[cfg(target_os = "macos")]
        {
            &[Self::MacOs]
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            if is_rpm_first_distro() {
                &[Self::LinuxRpm, Self::LinuxDeb]
            } else {
                &[Self::LinuxDeb, Self::LinuxRpm]
            }
        }
        #[cfg(not(any(windows, unix)))]
        {
            &[]
        }
    }

    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Windows => ".msi",
            Self::MacOs => ".pkg",
            Self::LinuxDeb => ".deb",
            Self::LinuxRpm => ".rpm",
        }
    }

    #[must_use]
    pub fn from_filename(name: &str) -> Option<Self> {
        let lower = name.to_ascii_lowercase();
        [Self::Windows, Self::MacOs, Self::LinuxDeb, Self::LinuxRpm]
            .into_iter()
            .find(|plat| lower.ends_with(plat.extension()))
    }
}

impl TempStagingGuard {
    pub(crate) fn create(label: &str) -> Result<Self, EnrolCliError> {
        let mut rnd = [0_u8; 16];
        grdr_crypto::fill_random(&mut rnd)
            .map_err(|e| verify_err(format!("generate random staging suffix: {e}")))?;
        let suffix = uuid::Builder::from_random_bytes(rnd).into_uuid().simple();
        let base = private_staging_base_dir();
        let dir = base.join(format!("grdr-protect-{label}-{suffix}"));
        reject_symlinks_on_existing_prefixes(&dir).map_err(verify_err)?;
        create_new_private_dir(&dir)
            .map_err(|e| verify_err(format!("create private staging dir: {e}")))?;
        Ok(Self { dir })
    }
}

fn create_new_private_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new()
            .recursive(false)
            .mode(0o700)
            .create(dir)
            .map_err(|e| e.to_string())
    }
    #[cfg(windows)]
    {
        fs::create_dir(dir).map_err(|e| e.to_string())?;
        if let Err(err) = grdr_peer_os::fs_open::restrict_windows_private_dir(dir) {
            let _ = fs::remove_dir(dir);
            return Err(err.to_string());
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::create_dir(dir).map_err(|e| e.to_string())
    }
}

fn private_staging_base_dir() -> PathBuf {
    #[cfg(unix)]
    let keys = ["XDG_RUNTIME_DIR", "HOME"];
    #[cfg(windows)]
    let keys = ["LOCALAPPDATA", "USERPROFILE"];
    #[cfg(any(unix, windows))]
    for key in keys {
        if let Some(val) = std::env::var_os(key) {
            let candidate = PathBuf::from(val);
            if candidate.is_absolute()
                && reject_symlinks_on_existing_prefixes(&candidate).is_ok()
                && grdr_peer_os::fs_open::open_nofollow_dir(&candidate)
                    .and_then(|dir| {
                        grdr_peer_os::fs_open::verify_open_dir_trust(&dir, &candidate, false)
                    })
                    .is_ok()
            {
                return candidate;
            }
        }
    }
    std::env::temp_dir()
}

impl Drop for TempStagingGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn is_rpm_first_distro() -> bool {
    let has_dpkg = Path::new("/usr/bin/dpkg").exists() || Path::new("/usr/bin/apt-get").exists();
    let has_rpm = Path::new("/usr/bin/rpm").exists() || Path::new("/usr/bin/dnf").exists();
    has_rpm && !has_dpkg
}

pub(crate) fn no_package_source_error() -> EnrolCliError {
    EnrolCliError::ProtectSourceUnavailable(
        "no system package source is available; provide one using: \
         (1) `--package <file>`, \
         (2) `--from <bundle directory>`, or \
         (3) configure an update source under `[updates]` in `install.toml`"
            .to_owned(),
    )
}

pub(crate) fn verify_err(err: impl ToString) -> EnrolCliError {
    EnrolCliError::ProtectVerificationFailed(err.to_string())
}

pub(crate) fn map_airgap_err(err: crate::airgap::AirgapCliError) -> EnrolCliError {
    if matches!(&err, crate::airgap::AirgapCliError::Io { denied: true, .. }) {
        return EnrolCliError::ProtectRefused {
            code: crate::enrol::CODE_ENROL_PROTECT_VERIFY,
            detail: err.to_string(),
        };
    }
    verify_err(err)
}

pub(crate) fn stage_verified_package(
    pkg_path: &Path,
    package_sha256: String,
    source_label: &'static str,
    source_display: String,
    verification_detail: String,
    staging: Option<TempStagingGuard>,
) -> Result<VerifiedProtectPackage, EnrolCliError> {
    let platform = matching_platform_for_file(pkg_path)?;
    let canonical = fs::canonicalize(pkg_path).map_err(verify_err)?;
    Ok(VerifiedProtectPackage {
        installer_path: canonical,
        platform,
        package_sha256,
        source_label,
        source_display,
        verification_detail,
        expected_version: None,
        pending_commit: None,
        _staging: staging,
    })
}

pub(crate) fn matching_platform_for_file(
    path: &Path,
) -> Result<HostPackagePlatform, EnrolCliError> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| verify_err("installer filename must be valid UTF-8"))?;
    let candidates = HostPackagePlatform::current_candidates();
    let Some(platform) = HostPackagePlatform::from_filename(name) else {
        return Err(verify_err(format!(
            "unsupported package `{name}`: expected {}",
            expected_extensions_label(candidates)
        )));
    };
    if !candidates.contains(&platform) {
        return Err(verify_err(format!(
            "package `{name}` does not match this operating system (expected {})",
            expected_extensions_label(candidates)
        )));
    }
    Ok(platform)
}

pub(crate) fn expected_extensions_label(candidates: &[HostPackagePlatform]) -> String {
    if candidates.is_empty() {
        return "a native package".to_owned();
    }
    candidates
        .iter()
        .map(|p| format!("`*{}`", p.extension()))
        .collect::<Vec<_>>()
        .join(" or ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_new_private_dir_refuses_existing_directory() {
        let dir = crate::fs_safe::private_test_base_dir().join(format!(
            "grdr-stage-exists-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        create_new_private_dir(&dir).expect("first create must succeed");
        assert!(
            create_new_private_dir(&dir).is_err(),
            "existing directory must be refused instead of reused"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
