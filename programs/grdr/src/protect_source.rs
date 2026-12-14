// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! System package resolution and offline verification for `grdr protect`.

use std::fs;
use std::path::{Path, PathBuf};

use grdr_update::canonical_sha256;
use jiff::Timestamp;

use crate::airgap::airgap_update_import::{ImportSource, classify_source};
use crate::airgap::verify_artefact::{
    VerifyArtefactRequest, embedded_release_identity, verify_artefact_offline_deferred,
};
use crate::airgap::verify_artefact_tuf::{
    VerifyArtefactTufInputs, load_pinned_tuf_root, verify_tuf_targets_chain,
};
use crate::airgap_limits::airgap_limits;
use crate::enrol::{EnrolCliError, ProtectOptions, verify_protect_bundle_extracted};
use crate::fs_safe::{
    atomic_write_bytes, ensure_safe_dir_all, is_regular_file_nofollow, read_bounded_regular,
    reject_symlinks_on_existing_prefixes,
};
use crate::protect_tuf::{
    load_protect_install_config, resolve_effective_tuf_pin_and_state_dir,
    resolve_from_configured_update_source, verify_package_in_tuf_mirror,
};

const DEPLOY_SIGSTORE_TRUSTED_ROOT: &str =
    include_str!("../../../deploy/release/sigstore/trusted_root.json");
const SIGSTORE_BUNDLE_SUFFIX: &str = ".sigstore.json";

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
    pub pending_commit: Option<PendingProtectCommit>,
    _staging: Option<TempStagingGuard>,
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
        let base = private_staging_base_dir();
        let dir = base.join(format!(
            "grdr-protect-{label}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        reject_symlinks_on_existing_prefixes(&dir).map_err(verify_err)?;
        ensure_safe_dir_all(&dir, true)
            .map_err(|e| verify_err(format!("create private staging dir: {e}")))?;
        Ok(Self { dir })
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
    if matches!(
        &err,
        crate::airgap::AirgapCliError::Io { detail, .. }
            if crate::enrol_state::is_permission_denied_detail(detail)
    ) {
        return EnrolCliError::ProtectRefused {
            code: "GRDR-ENROL-0007",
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
        pending_commit: None,
        _staging: staging,
    })
}

pub(crate) fn resolve_verified_protect_package(
    opts: &ProtectOptions,
) -> Result<VerifiedProtectPackage, EnrolCliError> {
    if opts.package.is_some() && opts.from.is_some() {
        return Err(EnrolCliError::Invalid(
            "pass either `--package <file>` or `--from <bundle directory>`, not both".to_owned(),
        ));
    }
    if let Some(pkg) = opts.package.as_deref() {
        return verify_explicit_package(pkg, opts);
    }
    if let Some(from) = opts.from.as_deref() {
        return verify_from_source(from, opts);
    }
    resolve_from_configured_update_source(opts)
}

pub(crate) fn check_regular_non_symlink(path: &Path, label: &str) -> Result<(), EnrolCliError> {
    reject_symlinks_on_existing_prefixes(path).map_err(verify_err)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| verify_err(format!("{label} `{}` is unreadable: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(verify_err(format!(
            "{label} `{}` must be a regular file (symlinks are refused)",
            path.display()
        )));
    }
    Ok(())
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

fn sibling_sigstore_bundle(package: &Path) -> Option<PathBuf> {
    let mut os = package.as_os_str().to_os_string();
    os.push(SIGSTORE_BUNDLE_SUFFIX);
    let candidate = PathBuf::from(os);
    if is_regular_file_nofollow(&candidate).ok() == Some(true) {
        Some(candidate)
    } else {
        None
    }
}

fn verify_explicit_package(
    package: &Path,
    opts: &ProtectOptions,
) -> Result<VerifiedProtectPackage, EnrolCliError> {
    check_regular_non_symlink(package, "--package")?;
    let _ = matching_platform_for_file(package)?;
    let limits = airgap_limits().map_err(verify_err)?;
    let artefact_bytes =
        read_bounded_regular(package, limits.max_artefact_bytes).map_err(verify_err)?;
    let package_sha256 = canonical_sha256(&artefact_bytes);

    let sigstore_bundle = opts
        .bundle
        .clone()
        .or_else(|| sibling_sigstore_bundle(package));

    let cfg = load_protect_install_config(opts.state_dir.as_deref());
    let (resolved_state_dir, effective_pin) = resolve_effective_tuf_pin_and_state_dir(opts, &cfg)?;
    let tuf = VerifyArtefactTufInputs {
        tuf_root: opts.root.as_deref().or(cfg.project_root_path.as_deref()),
        expected_root_fingerprint: effective_pin.as_deref(),
        tuf_timestamp: opts.tuf_timestamp.as_deref(),
        tuf_snapshot: opts.tuf_snapshot.as_deref(),
        tuf_targets: opts.tuf_targets.as_deref(),
        tuf_state_dir: Some(resolved_state_dir.as_path()),
        ..VerifyArtefactTufInputs::default()
    };

    if let Some(bundle_path) = sigstore_bundle.as_deref() {
        check_regular_non_symlink(bundle_path, "Sigstore bundle")?;
        let identity = embedded_release_identity().map_err(verify_err)?;
        let (_guard, trusted_root_path, trusted_root_sha) = match opts.trusted_root.as_deref() {
            Some(explicit_root) => (
                None,
                explicit_root.to_path_buf(),
                opts.trusted_root_sha256.clone(),
            ),
            None => {
                let stage = TempStagingGuard::create("sigstore-root")?;
                let root_file = stage.dir.join("trusted_root.json");
                atomic_write_bytes(&root_file, DEPLOY_SIGSTORE_TRUSTED_ROOT.as_bytes(), false)
                    .map_err(verify_err)?;
                let sha = canonical_sha256(DEPLOY_SIGSTORE_TRUSTED_ROOT.as_bytes());
                (Some(stage), root_file, Some(sha))
            }
        };
        let (report, pending_wm) = verify_artefact_offline_deferred(&VerifyArtefactRequest {
            artefact: package,
            bundle: bundle_path,
            trusted_root: &trusted_root_path,
            trusted_root_sha256: trusted_root_sha.as_deref(),
            release_manifest: None,
            tuf: &tuf,
            platform_sig: opts.platform_sig.as_deref(),
            identity: &identity,
            require_platform_signature: opts.platform_sig.is_some(),
        })
        .map_err(map_airgap_err)?;

        let mut pkg = stage_verified_package(
            package,
            report.artefact_sha256,
            "package file",
            package.display().to_string(),
            format!("sigstore ({})", bundle_path.display()),
            None,
        )?;
        pkg.pending_commit = pending_wm.map(PendingProtectCommit::TufWatermarks);
        return Ok(pkg);
    }

    if let (Some(root_path), Some(targets_path)) = (tuf.tuf_root, tuf.tuf_targets) {
        let now = Timestamp::now();
        let pinned = load_pinned_tuf_root(root_path, tuf.expected_root_fingerprint, now)
            .map_err(map_airgap_err)?;
        let chain = verify_tuf_targets_chain(
            targets_path,
            &pinned,
            &tuf,
            &artefact_bytes,
            &package_sha256,
            now,
        )
        .map_err(map_airgap_err)?;
        let mut pkg = stage_verified_package(
            package,
            package_sha256,
            "package file",
            package.display().to_string(),
            "tuf target digest".to_owned(),
            None,
        )?;
        pkg.pending_commit = chain
            .pending_watermarks
            .map(PendingProtectCommit::TufWatermarks);
        return Ok(pkg);
    }

    Err(verify_err(format!(
        "cannot verify `{}` offline without `<package>.sigstore.json` (or `--bundle`) or a pinned TUF targets chain (`--root` / `--expected-fingerprint` / `--tuf-targets`)",
        package.display()
    )))
}

pub(crate) fn verify_from_source(
    from: &Path,
    opts: &ProtectOptions,
) -> Result<VerifiedProtectPackage, EnrolCliError> {
    reject_symlinks_on_existing_prefixes(from).map_err(verify_err)?;
    let meta = fs::symlink_metadata(from).map_err(|e| {
        verify_err(format!(
            "--from source `{}` is unreadable: {e}",
            from.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(verify_err(format!(
            "symlinks are forbidden for --from protect source `{}`",
            from.display()
        )));
    }

    if let Ok(source_kind) = classify_source(from) {
        return match source_kind {
            ImportSource::Bundle(bundle_path) => {
                verify_package_in_airgap_bundle(&bundle_path, opts)
            }
            ImportSource::Mirror(mirror_source) => {
                verify_package_in_tuf_mirror(&mirror_source, opts)
            }
        };
    }

    if meta.is_dir() {
        return verify_package_in_flat_directory(from, opts);
    }

    Err(verify_err(format!(
        "`{}` is neither a verified bundle archive, a TUF bundle directory, nor a signed package directory",
        from.display()
    )))
}

fn verify_package_in_airgap_bundle(
    bundle_path: &Path,
    opts: &ProtectOptions,
) -> Result<VerifiedProtectPackage, EnrolCliError> {
    let cfg = load_protect_install_config(opts.state_dir.as_deref());
    let (resolved_state_dir, effective_pin) = resolve_effective_tuf_pin_and_state_dir(opts, &cfg)?;
    let staging = TempStagingGuard::create("bundle-extract")?;
    let (bundle_id, entries, pending_airgap) = verify_protect_bundle_extracted(
        bundle_path,
        opts.root.as_deref().or(cfg.project_root_path.as_deref()),
        effective_pin.as_deref(),
        Some(resolved_state_dir.as_path()),
        opts.accept_terms.as_deref(),
        &staging.dir,
    )?;
    let chosen = pick_host_package_from_relative_paths(
        entries.iter().map(String::as_str),
        HostPackagePlatform::current_candidates(),
    )?;
    let installer_path = staging.dir.join(&chosen);
    check_regular_non_symlink(&installer_path, "extracted package")?;
    let limits = airgap_limits().map_err(verify_err)?;
    let bytes =
        read_bounded_regular(&installer_path, limits.max_artefact_bytes).map_err(verify_err)?;
    let mut pkg = stage_verified_package(
        &installer_path,
        canonical_sha256(&bytes),
        "offline bundle",
        bundle_path.display().to_string(),
        format!("airgap bundle `{bundle_id}`"),
        Some(staging),
    )?;
    pkg.pending_commit = pending_airgap.map(PendingProtectCommit::AirgapState);
    Ok(pkg)
}

fn verify_package_in_flat_directory(
    dir: &Path,
    opts: &ProtectOptions,
) -> Result<VerifiedProtectPackage, EnrolCliError> {
    let mut entries = Vec::new();
    for item in fs::read_dir(dir).map_err(verify_err)? {
        let entry = item.map_err(verify_err)?;
        let path = entry.path();
        if is_regular_file_nofollow(&path).ok() == Some(true)
            && let Some(name) = path.file_name().and_then(|s| s.to_str())
        {
            entries.push(name.to_owned());
        }
    }
    entries.sort();
    let chosen = pick_host_package_from_relative_paths(
        entries.iter().map(String::as_str),
        HostPackagePlatform::current_candidates(),
    )?;
    verify_explicit_package(&dir.join(chosen), opts)
}

fn pick_host_package_from_relative_paths<'a>(
    paths: impl Iterator<Item = &'a str>,
    candidates: &[HostPackagePlatform],
) -> Result<String, EnrolCliError> {
    let mut all: Vec<(HostPackagePlatform, String)> = paths
        .filter_map(|rel| {
            let plat = HostPackagePlatform::from_filename(rel)?;
            candidates.contains(&plat).then(|| (plat, rel.to_owned()))
        })
        .collect();
    if all.is_empty() {
        return Err(verify_err(format!(
            "bundle contains no system package for this operating system ({})",
            expected_extensions_label(candidates)
        )));
    }
    for wanted in candidates {
        let mut matches: Vec<String> = all
            .iter()
            .filter(|(plat, _)| plat == wanted)
            .map(|(_, rel)| rel.clone())
            .collect();
        matches.sort();
        match matches.as_slice() {
            [only] => return Ok(only.clone()),
            [] => {}
            _ => {
                return Err(verify_err(format!(
                    "bundle contains multiple `{}` packages; pass `--package <file>` to select one",
                    wanted.extension()
                )));
            }
        }
    }
    all.sort_by(|a, b| a.1.cmp(&b.1));
    all.into_iter()
        .next()
        .map(|(_, rel)| rel)
        .ok_or_else(|| verify_err("no matching installer package found"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_staging_guard_creates_private_directory_inside_trusted_base() {
        let staging = TempStagingGuard::create("unit").expect("create private staging dir");
        assert!(staging.dir.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::symlink_metadata(&staging.dir)
                .expect("stat staging dir")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "staging dir must be 0700 private mode");
        }
        let handle = grdr_peer_os::fs_open::open_nofollow_dir(&staging.dir).expect("open nofollow");
        grdr_peer_os::fs_open::verify_open_dir_trust(&handle, &staging.dir, false)
            .expect("staging dir must satisfy directory trust check");
    }
}
