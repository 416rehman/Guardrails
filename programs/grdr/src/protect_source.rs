// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! System package resolution and offline verification for `grdr protect`.

#[path = "protect_source_stage.rs"]
mod stage;

use std::fs;
use std::path::{Path, PathBuf};

use grdr_update::canonical_sha256;
use jiff::Timestamp;

pub use self::stage::{HostPackagePlatform, VerifiedProtectPackage};
pub(crate) use self::stage::{
    PendingProtectCommit, TempStagingGuard, expected_extensions_label, map_airgap_err,
    no_package_source_error, stage_verified_package, verify_err,
};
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
    atomic_write_bytes, is_regular_file_nofollow, read_bounded_regular,
    reject_symlinks_on_existing_prefixes,
};
use crate::protect_tuf::{
    load_protect_install_config, resolve_effective_tuf_pin_and_state_dir,
    resolve_from_configured_update_source, validate_binary_target_descriptor,
    verify_package_in_tuf_mirror,
};

const DEPLOY_SIGSTORE_TRUSTED_ROOT: &str =
    include_str!("../../../deploy/release/sigstore/trusted_root.json");
const SIGSTORE_BUNDLE_SUFFIX: &str = ".sigstore.json";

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
    let platform = self::stage::matching_platform_for_file(package)?;
    let file_name = package
        .file_name()
        .ok_or_else(|| verify_err("installer path missing filename"))?;
    let limits = airgap_limits().map_err(verify_err)?;
    let artefact_bytes =
        read_bounded_regular(package, limits.max_artefact_bytes).map_err(verify_err)?;
    let staging = TempStagingGuard::create("pkg")?;
    let staged_package = staging.dir.join(file_name);
    atomic_write_bytes(&staged_package, &artefact_bytes, false).map_err(verify_err)?;
    let staged_bytes =
        read_bounded_regular(&staged_package, limits.max_artefact_bytes).map_err(verify_err)?;
    let package_sha256 = canonical_sha256(&staged_bytes);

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
            artefact: &staged_package,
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
            &staged_package,
            report.artefact_sha256,
            "package file",
            package.display().to_string(),
            format!("sigstore ({})", bundle_path.display()),
            Some(staging),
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
            &staged_bytes,
            &package_sha256,
            now,
        )
        .map_err(map_airgap_err)?;
        let (target_rel, desc) =
            validate_binary_target_descriptor(&chain.targets.signed, &package_sha256, platform)?;
        let mut pkg = stage_verified_package(
            &staged_package,
            package_sha256,
            "package file",
            package.display().to_string(),
            format!("TUF verified target `{target_rel}`"),
            Some(staging),
        )?;
        pkg.expected_version = Some(desc.version);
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
    use crate::fs_safe::ensure_safe_dir_all;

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

    #[test]
    fn explicit_package_and_flat_dir_stage_into_private_dir_isolated_from_post_verify_writes() {
        use std::collections::BTreeMap;

        use grdr_crypto::SigningKeypair;
        use grdr_update::{
            PackKind, SignerClass, SnapshotMetadata, SnapshotTargetRef, TargetDescriptor,
            TargetsMetadata, TimestampMetadata, TufRole, TufRootKind, sign_metadata,
        };

        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-toctou-{}", uuid::Uuid::now_v7().simple()));
        let _ = fs::remove_dir_all(&dir);
        ensure_safe_dir_all(&dir, false).unwrap();

        let ext = HostPackagePlatform::current_candidates()[0].extension();
        let pkg_name = format!("grdr-agent-{}{ext}", std::env::consts::ARCH);
        let verified_bytes = b"verified-installer-payload".to_vec();
        let pkg_sha = canonical_sha256(&verified_bytes);
        let pkg_path = dir.join(&pkg_name);
        fs::write(&pkg_path, &verified_bytes).unwrap();

        let key = SigningKeypair::generate().unwrap();
        let exp =
            Timestamp::from_second(Timestamp::now().as_second().saturating_add(86_400)).unwrap();
        let root = crate::airgap::airgap_s31_extended::mk_s31_root(TufRootKind::Project, &key, exp)
            .unwrap();
        let targets = sign_metadata(
            TargetsMetadata {
                role: TufRole::Binaries,
                version: 1,
                expires: exp,
                targets: BTreeMap::from([(
                    format!("packages/{pkg_name}"),
                    TargetDescriptor {
                        role: TufRole::Binaries,
                        pack_kind: PackKind::Binary,
                        signer_class: SignerClass::ProjectBinaries,
                        version: env!("CARGO_PKG_VERSION").to_owned(),
                        generation: 1,
                        sha256: pkg_sha.clone(),
                        length: u64::try_from(verified_bytes.len()).unwrap(),
                    },
                )]),
            },
            &[&key],
        )
        .unwrap();
        let targets_raw = serde_json::to_vec(&targets.signed).unwrap();
        let snap = sign_metadata(
            SnapshotMetadata {
                version: 1,
                expires: exp,
                meta: BTreeMap::from([(
                    TufRole::Binaries,
                    SnapshotTargetRef {
                        version: 1,
                        sha256: canonical_sha256(&targets_raw),
                        length: u64::try_from(targets_raw.len()).unwrap(),
                    },
                )]),
                published_unix_s: None,
            },
            &[&key],
        )
        .unwrap();
        let snap_raw = serde_json::to_vec(&snap.signed).unwrap();
        let ts = sign_metadata(
            TimestampMetadata {
                version: 1,
                expires: exp,
                snapshot: SnapshotTargetRef {
                    version: 1,
                    sha256: canonical_sha256(&snap_raw),
                    length: u64::try_from(snap_raw.len()).unwrap(),
                },
            },
            &[&key],
        )
        .unwrap();
        let root_path = dir.join("root.json");
        let ts_path = dir.join("timestamp.json");
        let snap_path = dir.join("snapshot.json");
        let targets_path = dir.join("targets.json");
        fs::write(&root_path, serde_json::to_vec(&root).unwrap()).unwrap();
        fs::write(&ts_path, serde_json::to_vec(&ts).unwrap()).unwrap();
        fs::write(&snap_path, serde_json::to_vec(&snap).unwrap()).unwrap();
        fs::write(&targets_path, serde_json::to_vec(&targets).unwrap()).unwrap();

        let state_dir = dir.join("state");
        let fp = crate::airgap::airgap_bundle_tuf::root_fingerprint(&root.signed).unwrap();
        let opts = ProtectOptions {
            root: Some(root_path),
            expected_fingerprint: Some(fp),
            tuf_timestamp: Some(ts_path),
            tuf_snapshot: Some(snap_path),
            tuf_targets: Some(targets_path),
            state_dir: Some(state_dir),
            ..ProtectOptions::default()
        };
        let verified = verify_explicit_package(&pkg_path, &opts)
            .expect("explicit package must verify via private staging copy");
        assert_ne!(
            verified.installer_path,
            fs::canonicalize(&pkg_path).unwrap(),
            "installer_path must be privately staged, not original caller path"
        );
        assert_eq!(verified.package_sha256, pkg_sha);
        assert_eq!(
            verified.expected_version.as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        fs::write(&pkg_path, b"mutated-after-verification").unwrap();
        assert_eq!(
            fs::read(&verified.installer_path).unwrap(),
            verified_bytes,
            "post-verification mutation of original file must not alter staged installer bytes"
        );

        fs::write(&pkg_path, &verified_bytes).unwrap();
        let flat = verify_package_in_flat_directory(&dir, &opts)
            .expect("flat directory verify must also stage into private directory");
        assert_ne!(flat.installer_path, fs::canonicalize(&pkg_path).unwrap());
        fs::write(&pkg_path, b"mutated-after-flat-verify").unwrap();
        assert_eq!(
            fs::read(&flat.installer_path).unwrap(),
            verified_bytes,
            "post-verification mutation must not alter flat-directory staged installer bytes"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn explicit_package_refuses_non_binary_tuf_targets_role() {
        use std::collections::BTreeMap;

        use grdr_crypto::SigningKeypair;
        use grdr_update::{
            PackKind, SignerClass, SnapshotMetadata, SnapshotTargetRef, TargetDescriptor,
            TargetsMetadata, TimestampMetadata, TufRole, TufRootKind, sign_metadata,
        };

        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-tuf-role-{}", uuid::Uuid::now_v7().simple()));
        let _ = fs::remove_dir_all(&dir);
        ensure_safe_dir_all(&dir, false).unwrap();

        let ext = HostPackagePlatform::current_candidates()[0].extension();
        let pkg_name = format!("grdr-agent-{}{ext}", std::env::consts::ARCH);
        let bytes = b"signed-as-content-not-binary".to_vec();
        let pkg_sha = canonical_sha256(&bytes);
        let pkg_path = dir.join(&pkg_name);
        fs::write(&pkg_path, &bytes).unwrap();

        let key = SigningKeypair::generate().unwrap();
        let exp =
            Timestamp::from_second(Timestamp::now().as_second().saturating_add(86_400)).unwrap();
        let root = crate::airgap::airgap_s31_extended::mk_s31_root(TufRootKind::Project, &key, exp)
            .unwrap();
        let targets = sign_metadata(
            TargetsMetadata {
                role: TufRole::Targets,
                version: 1,
                expires: exp,
                targets: BTreeMap::from([(
                    format!("packages/{pkg_name}"),
                    TargetDescriptor {
                        role: TufRole::Targets,
                        pack_kind: PackKind::SchemaPolicy,
                        signer_class: SignerClass::ProjectContent,
                        version: env!("CARGO_PKG_VERSION").to_owned(),
                        generation: 1,
                        sha256: pkg_sha,
                        length: u64::try_from(bytes.len()).unwrap(),
                    },
                )]),
            },
            &[&key],
        )
        .unwrap();
        let targets_raw = serde_json::to_vec(&targets.signed).unwrap();
        let snap = sign_metadata(
            SnapshotMetadata {
                version: 1,
                expires: exp,
                meta: BTreeMap::from([(
                    TufRole::Targets,
                    SnapshotTargetRef {
                        version: 1,
                        sha256: canonical_sha256(&targets_raw),
                        length: u64::try_from(targets_raw.len()).unwrap(),
                    },
                )]),
                published_unix_s: None,
            },
            &[&key],
        )
        .unwrap();
        let snap_raw = serde_json::to_vec(&snap.signed).unwrap();
        let ts = sign_metadata(
            TimestampMetadata {
                version: 1,
                expires: exp,
                snapshot: SnapshotTargetRef {
                    version: 1,
                    sha256: canonical_sha256(&snap_raw),
                    length: u64::try_from(snap_raw.len()).unwrap(),
                },
            },
            &[&key],
        )
        .unwrap();
        let root_path = dir.join("root.json");
        let ts_path = dir.join("timestamp.json");
        let snap_path = dir.join("snapshot.json");
        let targets_path = dir.join("targets.json");
        fs::write(&root_path, serde_json::to_vec(&root).unwrap()).unwrap();
        fs::write(&ts_path, serde_json::to_vec(&ts).unwrap()).unwrap();
        fs::write(&snap_path, serde_json::to_vec(&snap).unwrap()).unwrap();
        fs::write(&targets_path, serde_json::to_vec(&targets).unwrap()).unwrap();

        let fp = crate::airgap::airgap_bundle_tuf::root_fingerprint(&root.signed).unwrap();
        let opts = ProtectOptions {
            root: Some(root_path),
            expected_fingerprint: Some(fp),
            tuf_timestamp: Some(ts_path),
            tuf_snapshot: Some(snap_path),
            tuf_targets: Some(targets_path),
            state_dir: Some(dir.join("state")),
            ..ProtectOptions::default()
        };
        let err = verify_explicit_package(&pkg_path, &opts)
            .expect_err("Targets/SchemaPolicy/ProjectContent must not authorise a system package");
        assert!(matches!(err, EnrolCliError::ProtectVerificationFailed(_)));
        let _ = fs::remove_dir_all(&dir);
    }
}
