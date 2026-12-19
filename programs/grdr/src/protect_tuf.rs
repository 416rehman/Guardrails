// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! TUF mirror and configured update-source resolution for `grdr protect`.

#[path = "protect_tuf_origin.rs"]
mod origin;

use std::fs;
use std::path::{Path, PathBuf};

use grdr_crypto::constant_time_eq;
use grdr_ports::dist::load_embedded_dist_manifest;
use grdr_update::tuf_client::sync_tuf_metadata;
use grdr_update::{RootMetadata, SignedMetadata, TimestampMetadata, UpdateTrust, canonical_sha256};
use jiff::Timestamp;

use grdr_wire::install_settings::UpdateSourcesPresence;

use self::origin::{
    LocalTufOrigin, ProtectTufOrigin, RemoteTufOrigin, SnapshotLayoutPolicy,
    build_target_candidates, pick_tuf_package_descriptor,
};
use crate::airgap::airgap_bundle_tuf::root_fingerprint;
use crate::airgap::verify_artefact_tuf::{
    PendingTufWatermarks, PinnedTufRoot, check_watermarks, load_pinned_tuf_root, load_watermarks,
};
use crate::airgap_limits::airgap_limits;
use crate::enrol::{EnrolCliError, ProtectOptions};
use crate::enrol_state::{load_enrolment_root_pins, resolve_state_dir_readonly};
use crate::fs_safe::{
    atomic_write_bytes, ensure_safe_dir_all, reject_symlinks_on_existing_prefixes,
};
use crate::protect_http::{PinnedRemoteOrigin, validate_and_pin_remote_origin};
use crate::protect_source::{
    PendingProtectCommit, TempStagingGuard, VerifiedProtectPackage, map_airgap_err,
    no_package_source_error, stage_verified_package, verify_err,
};
use crate::tar_archive::{read_tar_file, validate_archive_rel_path};
use crate::version::LocalInstallConfig;

const DEPLOY_INITIAL_TUF_ROOT: &str = include_str!("../../../deploy/release/tuf/1.root.json");

struct ParsedRootMetadata {
    meta: SignedMetadata<RootMetadata>,
    fingerprint: String,
    raw: Vec<u8>,
}

pub(crate) fn verify_package_in_tuf_mirror(
    source: &Path,
    opts: &ProtectOptions,
) -> Result<VerifiedProtectPackage, EnrolCliError> {
    reject_symlinks_on_existing_prefixes(source).map_err(verify_err)?;
    let meta = fs::symlink_metadata(source).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            EnrolCliError::ProtectSourceUnavailable(format!(
                "update source `{}` does not exist: {e}",
                source.display()
            ))
        } else {
            verify_err(e)
        }
    })?;
    let cfg = load_protect_install_config(opts.state_dir.as_deref());
    if meta.is_file() {
        let staging = TempStagingGuard::create("tuf")?;
        let entries = read_tar_file(source).map_err(verify_err)?;
        let limits = airgap_limits().map_err(verify_err)?;
        let mut total_bytes = 0u64;
        for entry in entries {
            validate_archive_rel_path(&entry.path).map_err(verify_err)?;
            let entry_len = u64::try_from(entry.bytes.len()).unwrap_or(u64::MAX);
            total_bytes = total_bytes
                .checked_add(entry_len)
                .ok_or_else(|| verify_err("mirror archive size overflow"))?;
            if total_bytes > limits.max_reassembled_archive_bytes {
                return Err(verify_err("mirror archive exceeds size bound"));
            }
            let dest = staging.dir.join(&entry.path);
            if let Some(parent) = dest.parent() {
                ensure_safe_dir_all(parent, true).map_err(verify_err)?;
            }
            atomic_write_bytes(&dest, &entry.bytes, false).map_err(verify_err)?;
        }
        let local_origin = LocalTufOrigin::new(&staging.dir);
        return verify_tuf_origin_package(&local_origin, opts, &cfg);
    }
    if meta.is_dir() {
        let local_origin = LocalTufOrigin::new(source);
        return verify_tuf_origin_package(&local_origin, opts, &cfg);
    }
    Err(verify_err(format!(
        "TUF mirror source `{}` must be a directory or archive",
        source.display()
    )))
}

pub(crate) fn resolve_from_configured_update_source(
    opts: &ProtectOptions,
) -> Result<VerifiedProtectPackage, EnrolCliError> {
    let cfg = load_protect_install_config(opts.state_dir.as_deref());
    resolve_from_configured_update_source_with(opts, &cfg, |origin_url, cfg, opts| {
        validate_and_pin_remote_origin(origin_url, opts, cfg)
    })
}

fn resolve_from_configured_update_source_with<F>(
    opts: &ProtectOptions,
    cfg: &LocalInstallConfig,
    mut pin_remote: F,
) -> Result<VerifiedProtectPackage, EnrolCliError>
where
    F: FnMut(
        &str,
        &LocalInstallConfig,
        &ProtectOptions,
    ) -> Result<PinnedRemoteOrigin, EnrolCliError>,
{
    if cfg.updates_enabled == Some(false)
        || cfg.update_authority == Some(crate::version::UpdateAuthorityKind::Managed)
    {
        return Err(no_package_source_error());
    }
    let sources = if cfg.update_sources_presence == UpdateSourcesPresence::Explicit {
        if cfg.update_sources.is_empty() {
            return Err(no_package_source_error());
        }
        cfg.update_sources.clone()
    } else if !cfg.update_sources.is_empty() {
        cfg.update_sources.clone()
    } else {
        embedded_tuf_origins_from_dist()?
    };

    let mut last_unavailable: Option<EnrolCliError> = None;
    for raw_entry in sources {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            return Err(EnrolCliError::Invalid(
                "updates.sources contains an empty entry".to_owned(),
            ));
        }
        match resolve_single_configured_source(entry, cfg, opts, &mut pin_remote) {
            Ok(pkg) => return Ok(pkg),
            Err(
                err @ (EnrolCliError::ProtectSourceUnavailable(_)
                | EnrolCliError::ProtectUnreachable { .. }),
            ) => {
                last_unavailable = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_unavailable.unwrap_or_else(no_package_source_error))
}

pub(crate) fn load_protect_install_config(state_dir: Option<&Path>) -> LocalInstallConfig {
    crate::version::load_local_install_config_for_protect(
        crate::cli_term::detect_install_profile(),
        state_dir,
    )
}

pub(crate) fn resolve_effective_tuf_pin_and_state_dir(
    opts: &ProtectOptions,
    cfg: &LocalInstallConfig,
) -> Result<(PathBuf, Option<String>), EnrolCliError> {
    let state_dir = resolve_state_dir_readonly(opts.state_dir.as_deref())?;
    let enrolled = load_enrolment_root_pins(&state_dir)?;
    let pin = agree_root_fingerprints(&[
        (
            "CLI --expected-fingerprint",
            opts.expected_fingerprint.as_deref(),
        ),
        (
            "install.toml updates.root_fingerprint",
            cfg.updates_root_fingerprint.as_deref(),
        ),
        (
            "enrolled project_root_fingerprint",
            enrolled.project_root_fingerprint.as_deref(),
        ),
    ])?;
    Ok((state_dir, pin))
}

fn resolve_single_configured_source<F>(
    entry: &str,
    cfg: &LocalInstallConfig,
    opts: &ProtectOptions,
    pin_remote: &mut F,
) -> Result<VerifiedProtectPackage, EnrolCliError>
where
    F: FnMut(
        &str,
        &LocalInstallConfig,
        &ProtectOptions,
    ) -> Result<PinnedRemoteOrigin, EnrolCliError>,
{
    let sources_cfg_path = cfg
        .update_sources_config_path
        .as_deref()
        .or(cfg.config_path.as_deref());
    if let Some(dir_raw) = entry.strip_prefix("dir:") {
        let trimmed = dir_raw.trim();
        if trimmed.is_empty() {
            return Err(EnrolCliError::Invalid(
                "updates.sources `dir:` entry must specify a path".to_owned(),
            ));
        }
        let resolved = resolve_dir_entry_path(trimmed, sources_cfg_path);
        return verify_dir_update_source(&resolved, opts, cfg);
    }
    if !entry.contains("://") {
        let resolved = resolve_dir_entry_path(entry, sources_cfg_path);
        return verify_dir_update_source(&resolved, opts, cfg);
    }
    let pinned = pin_remote(entry, cfg, opts)?;
    let remote_origin = RemoteTufOrigin::new(pinned, entry);
    verify_tuf_origin_package(&remote_origin, opts, cfg)
}

fn resolve_dir_entry_path(raw: &str, config_path: Option<&str>) -> PathBuf {
    let candidate = Path::new(raw);
    if candidate.is_relative()
        && let Some(cfg_file) = config_path
        && let Some(parent) = Path::new(cfg_file).parent()
    {
        return parent.join(candidate);
    }
    candidate.to_path_buf()
}

fn verify_dir_update_source(
    dir: &Path,
    opts: &ProtectOptions,
    cfg: &LocalInstallConfig,
) -> Result<VerifiedProtectPackage, EnrolCliError> {
    reject_symlinks_on_existing_prefixes(dir).map_err(verify_err)?;
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            EnrolCliError::ProtectSourceUnavailable(format!(
                "configured update directory `{}` does not exist",
                dir.display()
            ))
        } else {
            verify_err(format!("inspect `{}`: {e}", dir.display()))
        }
    })?;
    if !meta.is_dir() {
        return Err(verify_err(format!(
            "configured update directory `{}` is not a directory",
            dir.display()
        )));
    }
    let local_origin = LocalTufOrigin::new(dir);
    verify_tuf_origin_package(&local_origin, opts, cfg)
}

fn agree_root_fingerprints(
    sources: &[(&str, Option<&str>)],
) -> Result<Option<String>, EnrolCliError> {
    let mut agreed: Option<(&str, String)> = None;
    for (label, raw) in sources {
        let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let norm = val.to_ascii_lowercase();
        match &agreed {
            None => agreed = Some((*label, norm)),
            Some((prev_label, prev_fp)) => {
                if !constant_time_eq(prev_fp.as_bytes(), norm.as_bytes()) {
                    return Err(verify_err(format!(
                        "TUF root fingerprint conflict between {prev_label} and {label}"
                    )));
                }
            }
        }
    }
    Ok(agreed.map(|(_, fp)| fp))
}

fn embedded_tuf_origins_from_dist() -> Result<Vec<String>, EnrolCliError> {
    let manifest = load_embedded_dist_manifest().map_err(verify_err)?;
    let mut entries = manifest.update_sources;
    entries.sort_by_key(|s| s.priority);
    let uris: Vec<String> = entries
        .into_iter()
        .map(|s| s.uri.trim().to_owned())
        .filter(|u| !u.is_empty())
        .collect();
    if uris.is_empty() {
        return Err(no_package_source_error());
    }
    Ok(uris)
}

fn verify_tuf_origin_package(
    origin: &dyn ProtectTufOrigin,
    opts: &ProtectOptions,
    cfg: &LocalInstallConfig,
) -> Result<VerifiedProtectPackage, EnrolCliError> {
    let limits = airgap_limits().map_err(verify_err)?;
    let now = Timestamp::now();
    let (state_dir, expected_fp) = resolve_effective_tuf_pin_and_state_dir(opts, cfg)?;
    let max_meta_usize = usize::try_from(limits.max_meta_json_bytes).unwrap_or(usize::MAX);
    let initial_root = resolve_initial_tuf_root(
        origin,
        opts,
        cfg,
        expected_fp.as_deref(),
        max_meta_usize,
        now,
    )?;

    let snapshot_policy = match (
        initial_root.metadata.signed.consistent_snapshot,
        cfg.consistent_snapshots,
    ) {
        (Some(root_val), Some(cfg_val)) if root_val != cfg_val => {
            return Err(verify_err(format!(
                "install.toml consistent_snapshots ({cfg_val}) conflicts with TUF root consistent_snapshot ({root_val})"
            )));
        }
        (_, Some(true)) | (Some(true), None) => SnapshotLayoutPolicy::StrictConsistent,
        (_, Some(false)) | (Some(false), None) => SnapshotLayoutPolicy::Unprefixed,
        (None, None) => SnapshotLayoutPolicy::AutoDetect,
    };
    origin.set_snapshot_policy(snapshot_policy);
    let sync_consistent = !matches!(snapshot_policy, SnapshotLayoutPolicy::Unprefixed);

    let mut trust = UpdateTrust::new(initial_root.metadata.clone(), now).map_err(verify_err)?;
    let synced = sync_tuf_metadata(&mut trust, origin, now, sync_consistent)
        .map_err(|err| origin.take_last_error().unwrap_or_else(|| verify_err(err)))?;

    let final_pinned = if synced.rotated_roots > 0 {
        let rotated_bytes = origin
            .take_latest_rotated_root()
            .ok_or_else(|| verify_err("rotated TUF root metadata bytes missing after rotation"))?;
        let rotated_meta: SignedMetadata<RootMetadata> = serde_json::from_slice(&rotated_bytes)
            .map_err(|e| verify_err(format!("parse rotated TUF root: {e}")))?;
        if rotated_meta.signed.version != trust.project_root().version {
            return Err(verify_err("rotated TUF root version mismatch"));
        }
        let fp = root_fingerprint(&rotated_meta.signed).map_err(verify_err)?;
        PinnedTufRoot {
            metadata: rotated_meta,
            file_sha256: canonical_sha256(&rotated_bytes),
            fingerprint: fp,
        }
    } else {
        initial_root
    };

    let ts_raw = origin.take_captured_timestamp().ok_or_else(|| {
        verify_err(format!(
            "{} `{}` did not yield timestamp metadata",
            origin.origin_label(),
            origin.origin_display()
        ))
    })?;
    let ts_meta: SignedMetadata<TimestampMetadata> =
        serde_json::from_slice(&ts_raw).map_err(|e| verify_err(format!("parse timestamp: {e}")))?;

    let wm = load_watermarks(&state_dir).map_err(map_airgap_err)?;
    check_watermarks(
        &wm,
        &final_pinned,
        &ts_meta,
        &synced.snapshot,
        &synced.targets,
    )
    .map_err(verify_err)?;
    if let Some(ref binaries) = synced.binaries {
        check_watermarks(&wm, &final_pinned, &ts_meta, &synced.snapshot, binaries)
            .map_err(verify_err)?;
    }

    let (target_rel, desc) =
        pick_tuf_package_descriptor(synced.binaries.as_ref().map(|b| &b.signed.targets))?;
    let target_version = desc.version.clone();
    validate_archive_rel_path(&target_rel).map_err(verify_err)?;
    let target_candidates =
        build_target_candidates(&target_rel, &desc.sha256, snapshot_policy).map_err(verify_err)?;
    let pkg_bytes = origin.read_target_candidates(
        &target_candidates,
        &desc.sha256,
        desc.length,
        limits.max_artefact_bytes,
    )?;

    let staging = TempStagingGuard::create("tuf-pkg")?;
    let file_name = Path::new(&target_rel)
        .file_name()
        .ok_or_else(|| verify_err("TUF package path missing filename"))?;
    let pkg_dest = staging.dir.join(file_name);
    atomic_write_bytes(&pkg_dest, &pkg_bytes, false).map_err(verify_err)?;

    let pending_wm = PendingTufWatermarks::new(
        state_dir,
        final_pinned,
        ts_meta,
        synced.snapshot,
        synced.targets,
        synced.binaries,
    );
    let mut pkg = stage_verified_package(
        &pkg_dest,
        desc.sha256,
        origin.origin_label(),
        origin.origin_display().to_owned(),
        format!("TUF verified target `{target_rel}`"),
        Some(staging),
    )?;
    pkg.expected_version = Some(target_version);
    pkg.pending_commit = Some(PendingProtectCommit::TufWatermarks(pending_wm));
    Ok(pkg)
}

fn resolve_initial_tuf_root(
    origin: &dyn ProtectTufOrigin,
    opts: &ProtectOptions,
    cfg: &LocalInstallConfig,
    expected_fp: Option<&str>,
    max_meta_usize: usize,
    now: Timestamp,
) -> Result<PinnedTufRoot, EnrolCliError> {
    if let Some(explicit) = opts.root.as_deref().or(cfg.project_root_path.as_deref()) {
        return load_pinned_tuf_root(explicit, expected_fp, now).map_err(map_airgap_err);
    }

    let embedded_meta: SignedMetadata<RootMetadata> = serde_json::from_str(DEPLOY_INITIAL_TUF_ROOT)
        .map_err(|e| verify_err(format!("parse embedded initial TUF root: {e}")))?;
    let embedded_fp = root_fingerprint(&embedded_meta.signed).map_err(verify_err)?;
    let embedded_sha = canonical_sha256(DEPLOY_INITIAL_TUF_ROOT.as_bytes());
    let origin_root = parse_optional_root(origin.read_root_json_opt(max_meta_usize)?)?;

    if let Some(pin) = expected_fp {
        if constant_time_eq(embedded_fp.as_bytes(), pin.as_bytes()) {
            if let Some(ref root) = origin_root
                && root.meta.signed.version <= embedded_meta.signed.version
                && !constant_time_eq(root.fingerprint.as_bytes(), pin.as_bytes())
            {
                return Err(verify_err(format!(
                    "TUF root fingerprint mismatch on `tuf/root.json`: expected {pin}, got {}",
                    root.fingerprint
                )));
            }
            return Ok(PinnedTufRoot {
                metadata: embedded_meta,
                file_sha256: embedded_sha,
                fingerprint: embedded_fp,
            });
        }
        let Some(root) = origin_root else {
            return Err(verify_err(format!(
                "TUF root fingerprint mismatch: embedded root `{embedded_fp}` != expected `{pin}` and {} provides no `tuf/root.json`",
                origin.origin_label()
            )));
        };
        if !constant_time_eq(root.fingerprint.as_bytes(), pin.as_bytes()) {
            return Err(verify_err(format!(
                "TUF root fingerprint mismatch on {} `tuf/root.json`: expected {pin}, got {}",
                origin.origin_label(),
                root.fingerprint
            )));
        }
        return Ok(PinnedTufRoot {
            metadata: root.meta,
            file_sha256: canonical_sha256(&root.raw),
            fingerprint: root.fingerprint,
        });
    }

    if let Some(root) = origin_root
        && root.meta.signed.version <= embedded_meta.signed.version
        && !constant_time_eq(root.fingerprint.as_bytes(), embedded_fp.as_bytes())
    {
        return Err(verify_err(format!(
            "unpinned `tuf/root.json` ({}) differs from embedded TUF root ({embedded_fp}); pass `--expected-fingerprint`",
            root.fingerprint
        )));
    }
    Ok(PinnedTufRoot {
        metadata: embedded_meta,
        file_sha256: embedded_sha,
        fingerprint: embedded_fp,
    })
}

fn parse_optional_root(
    bytes: Option<Vec<u8>>,
) -> Result<Option<ParsedRootMetadata>, EnrolCliError> {
    let Some(raw) = bytes else {
        return Ok(None);
    };
    let meta: SignedMetadata<RootMetadata> = serde_json::from_slice(&raw)
        .map_err(|e| verify_err(format!("parse `tuf/root.json`: {e}")))?;
    let fingerprint = root_fingerprint(&meta.signed).map_err(verify_err)?;
    Ok(Some(ParsedRootMetadata {
        meta,
        fingerprint,
        raw,
    }))
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    use super::origin::{capture_origin_err, record_captured_metadata};
    use super::*;
    use grdr_crypto::SigningKeypair;
    use grdr_update::mirror::consistent_target_path;
    use grdr_update::tuf_client::TufOriginReader;
    use grdr_update::{
        SnapshotMetadata, SnapshotTargetRef, TargetDescriptor, TargetsMetadata, TufRole,
        TufRootKind, UpdateError, sign_metadata,
    };

    struct MemTufRepo {
        files: BTreeMap<String, Vec<u8>>,
        snapshot_policy: Cell<SnapshotLayoutPolicy>,
        captured_ts: RefCell<Option<Vec<u8>>>,
        captured_root: RefCell<Option<Vec<u8>>>,
        last_error: RefCell<Option<EnrolCliError>>,
    }

    impl TufOriginReader for MemTufRepo {
        fn read_metadata(
            &self,
            rel_path: &str,
            max_bytes: usize,
        ) -> Result<Option<Vec<u8>>, UpdateError> {
            *self.last_error.borrow_mut() = None;
            let found = capture_origin_err(
                &self.last_error,
                self::origin::read_metadata_with_fallbacks(
                    rel_path,
                    self.snapshot_policy.get(),
                    |probe| Ok(self.files.get(probe).cloned()),
                    || self.read_root_json_opt(max_bytes),
                ),
            )?;
            record_captured_metadata(rel_path, &found, &self.captured_ts, &self.captured_root);
            Ok(found)
        }

        fn read_target(
            &self,
            rel_path: &str,
            expected_sha256: &str,
            expected_len: u64,
        ) -> Result<Vec<u8>, UpdateError> {
            *self.last_error.borrow_mut() = None;
            let cands =
                build_target_candidates(rel_path, expected_sha256, self.snapshot_policy.get())?;
            capture_origin_err(
                &self.last_error,
                self.read_target_candidates(&cands, expected_sha256, expected_len, expected_len),
            )
        }
    }

    impl ProtectTufOrigin for MemTufRepo {
        fn set_snapshot_policy(&self, policy: SnapshotLayoutPolicy) {
            self.snapshot_policy.set(policy);
        }

        fn origin_label(&self) -> &'static str {
            "TUF origin"
        }

        fn origin_display(&self) -> &str {
            "https://updates.example.test/tuf"
        }

        fn read_root_json_opt(&self, _max_bytes: usize) -> Result<Option<Vec<u8>>, EnrolCliError> {
            Ok(self
                .files
                .get("tuf/root.json")
                .or_else(|| self.files.get("root.json"))
                .cloned())
        }

        fn read_target_candidates(
            &self,
            candidates: &[String],
            expected_sha256: &str,
            expected_len: u64,
            max_bytes: u64,
        ) -> Result<Vec<u8>, EnrolCliError> {
            if expected_len > max_bytes {
                return Err(verify_err("size limit"));
            }
            for cand in candidates {
                if let Some(bytes) = self.files.get(cand) {
                    self::origin::verify_descriptor_digest_len(
                        cand,
                        expected_sha256,
                        expected_len,
                        bytes,
                    )?;
                    return Ok(bytes.clone());
                }
            }
            Err(verify_err("missing target"))
        }

        fn take_captured_timestamp(&self) -> Option<Vec<u8>> {
            self.captured_ts.borrow_mut().take()
        }

        fn take_latest_rotated_root(&self) -> Option<Vec<u8>> {
            self.captured_root.borrow_mut().take()
        }

        fn take_last_error(&self) -> Option<EnrolCliError> {
            self.last_error.borrow_mut().take()
        }
    }

    fn build_mem_repo(
        pkg_name: &str,
        payload: &[u8],
        rotate_v2: bool,
    ) -> (MemTufRepo, String, String) {
        let k1 = SigningKeypair::generate().unwrap();
        let k2 = SigningKeypair::generate().unwrap();
        let exp =
            Timestamp::from_second(Timestamp::now().as_second().saturating_add(86_400)).unwrap();
        let r1 = crate::airgap::airgap_s31_extended::mk_s31_root(TufRootKind::Project, &k1, exp)
            .unwrap();
        let r1_fp = root_fingerprint(&r1.signed).unwrap();

        let mut files = BTreeMap::new();
        files.insert("tuf/root.json".to_owned(), serde_json::to_vec(&r1).unwrap());

        let signer_key = if rotate_v2 {
            let mut r2_inner =
                crate::airgap::airgap_s31_extended::mk_s31_root(TufRootKind::Project, &k2, exp)
                    .unwrap()
                    .signed;
            r2_inner.version = 2;
            let r2 = sign_metadata(r2_inner, &[&k1, &k2]).unwrap();
            files.insert(
                "tuf/2.root.json".to_owned(),
                serde_json::to_vec(&r2).unwrap(),
            );
            &k2
        } else {
            &k1
        };

        let sha = canonical_sha256(payload);
        let rel = format!("packages/{pkg_name}");
        let consistent = consistent_target_path(&rel, &sha).unwrap();
        files.insert(format!("targets/{consistent}"), payload.to_vec());

        let mut map = BTreeMap::new();
        map.insert(
            rel,
            TargetDescriptor {
                role: TufRole::Binaries,
                pack_kind: grdr_update::PackKind::Binary,
                signer_class: grdr_update::SignerClass::ProjectBinaries,
                version: env!("CARGO_PKG_VERSION").to_owned(),
                generation: 1,
                sha256: sha.clone(),
                length: u64::try_from(payload.len()).unwrap(),
            },
        );
        let targets = sign_metadata(
            TargetsMetadata {
                role: TufRole::Targets,
                version: 1,
                expires: exp,
                targets: BTreeMap::new(),
            },
            &[signer_key],
        )
        .unwrap();
        let binaries = sign_metadata(
            TargetsMetadata {
                role: TufRole::Binaries,
                version: 1,
                expires: exp,
                targets: map,
            },
            &[signer_key],
        )
        .unwrap();
        let mut snap_meta = BTreeMap::new();
        for (role, signed) in [
            (
                TufRole::Targets,
                serde_json::to_vec(&targets.signed).unwrap(),
            ),
            (
                TufRole::Binaries,
                serde_json::to_vec(&binaries.signed).unwrap(),
            ),
        ] {
            snap_meta.insert(
                role,
                SnapshotTargetRef {
                    version: 1,
                    sha256: canonical_sha256(&signed),
                    length: u64::try_from(signed.len()).unwrap(),
                },
            );
        }
        let snap = sign_metadata(
            SnapshotMetadata {
                version: 1,
                expires: exp,
                meta: snap_meta,
                published_unix_s: None,
            },
            &[signer_key],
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
            &[signer_key],
        )
        .unwrap();
        files.insert(
            "tuf/targets.json".to_owned(),
            serde_json::to_vec(&targets).unwrap(),
        );
        files.insert(
            "tuf/binaries.json".to_owned(),
            serde_json::to_vec(&binaries).unwrap(),
        );
        files.insert(
            "tuf/snapshot.json".to_owned(),
            serde_json::to_vec(&snap).unwrap(),
        );
        files.insert(
            "tuf/timestamp.json".to_owned(),
            serde_json::to_vec(&ts).unwrap(),
        );

        (
            MemTufRepo {
                files,
                snapshot_policy: Cell::new(SnapshotLayoutPolicy::AutoDetect),
                captured_ts: RefCell::new(None),
                captured_root: RefCell::new(None),
                last_error: RefCell::new(None),
            },
            r1_fp,
            sha,
        )
    }

    #[test]
    fn remote_tuf_enforces_pin_rejects_conflicts_and_supports_root_rotation_and_consistent_targets()
    {
        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-protect-tuf-pin-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        ensure_safe_dir_all(&dir, false).unwrap();
        let ext = crate::protect_source::HostPackagePlatform::current_candidates()[0].extension();
        let (repo, root_fp, pkg_sha) = build_mem_repo(
            &format!("grdr-remote-{}{ext}", std::env::consts::ARCH),
            b"consistent-payload",
            true,
        );

        let mismatch_err = verify_tuf_origin_package(
            &repo,
            &ProtectOptions {
                expected_fingerprint: Some("0".repeat(64)),
                state_dir: Some(dir.clone()),
                ..ProtectOptions::default()
            },
            &LocalInstallConfig::default(),
        )
        .expect_err("wrong fingerprint on remote tuf/root.json must fail");
        assert!(matches!(
            mismatch_err,
            EnrolCliError::ProtectVerificationFailed(_)
        ));

        let embedded_only_repo = MemTufRepo {
            files: repo
                .files
                .iter()
                .filter(|(k, _)| k.as_str() != "tuf/root.json")
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            snapshot_policy: Cell::new(SnapshotLayoutPolicy::AutoDetect),
            captured_ts: RefCell::new(None),
            captured_root: RefCell::new(None),
            last_error: RefCell::new(None),
        };
        let fallback_bypass_err = verify_tuf_origin_package(
            &embedded_only_repo,
            &ProtectOptions {
                expected_fingerprint: Some("0".repeat(64)),
                state_dir: Some(dir.clone()),
                ..ProtectOptions::default()
            },
            &LocalInstallConfig::default(),
        )
        .expect_err("DEPLOY_INITIAL_TUF_ROOT fallback must not bypass mismatched pin");
        assert!(matches!(
            fallback_bypass_err,
            EnrolCliError::ProtectVerificationFailed(_)
        ));

        crate::enrol_state::write_enrolled_record_for_tests(&dir, Some(&"a".repeat(64)), None);
        let conflict_err = verify_tuf_origin_package(
            &repo,
            &ProtectOptions {
                expected_fingerprint: Some(root_fp.clone()),
                state_dir: Some(dir.clone()),
                ..ProtectOptions::default()
            },
            &LocalInstallConfig::default(),
        )
        .expect_err("CLI fingerprint conflicting with enrolled pin must fail");
        assert!(matches!(
            conflict_err,
            EnrolCliError::ProtectVerificationFailed(_)
        ));

        crate::enrol_state::write_enrolled_record_for_tests(&dir, Some(&root_fp), None);
        let ok = verify_tuf_origin_package(
            &repo,
            &ProtectOptions {
                state_dir: Some(dir.clone()),
                ..ProtectOptions::default()
            },
            &LocalInstallConfig::default(),
        )
        .expect("rotated remote root with consistent target and enrolled pin must verify");
        assert_eq!(ok.package_sha256, pkg_sha);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_updates_sources_list_with_dir_entries_and_fallback() {
        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-protect-sources-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mirror = dir.join("local-mirror");
        ensure_safe_dir_all(&mirror, false).unwrap();

        let ext = crate::protect_source::HostPackagePlatform::current_candidates()[0].extension();
        let payload = b"dir-source-installer";
        let (mem, root_fp, pkg_sha) = build_mem_repo(
            &format!("grdr-dir-{}{ext}", std::env::consts::ARCH),
            payload,
            false,
        );
        for (rel, bytes) in mem.files {
            let dest = mirror.join(&rel);
            ensure_safe_dir_all(dest.parent().unwrap(), false).unwrap();
            fs::write(dest, bytes).unwrap();
        }

        let state_dir = dir.join("state");
        ensure_safe_dir_all(&state_dir, false).unwrap();
        fs::write(
            state_dir.join("install.toml"),
            format!(
                "[updates]\nenabled = true\nsources = [\n  \"dir:{}\",\n  \"dir:{}\"\n]\n",
                dir.join("absent-mirror")
                    .display()
                    .to_string()
                    .replace('\\', "\\\\"),
                mirror.display().to_string().replace('\\', "\\\\"),
            ),
        )
        .unwrap();

        let verified = resolve_from_configured_update_source(&ProtectOptions {
            state_dir: Some(state_dir),
            expected_fingerprint: Some(root_fp),
            ..ProtectOptions::default()
        })
        .expect("updates.sources list with missing primary + valid dir: fallback must verify");
        assert_eq!(verified.package_sha256, pkg_sha);

        let _ = fs::remove_dir_all(&dir);
    }

    fn write_mem_repo_to_dir(mem: &MemTufRepo, dir: &Path) {
        for (rel, bytes) in &mem.files {
            let dest = dir.join(rel);
            ensure_safe_dir_all(dest.parent().unwrap(), false).unwrap();
            fs::write(dest, bytes).unwrap();
        }
    }

    #[test]
    fn project_root_with_unreachable_https_source_preserves_error_and_fails_over() {
        let dir = crate::fs_safe::private_test_base_dir().join(format!(
            "grdr-protect-unreach-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mirror = dir.join("fallback-mirror");
        ensure_safe_dir_all(&mirror, false).unwrap();

        let ext = crate::protect_source::HostPackagePlatform::current_candidates()[0].extension();
        let (mem, root_fp, pkg_sha) = build_mem_repo(
            &format!("grdr-unreach-{}{ext}", std::env::consts::ARCH),
            b"fallback-ok",
            false,
        );
        let root_file = dir.join("project-root.json");
        fs::write(&root_file, &mem.files["tuf/root.json"]).unwrap();
        write_mem_repo_to_dir(&mem, &mirror);

        let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = probe_listener.local_addr().unwrap();
        drop(probe_listener);

        let dummy_ca = rcgen::generate_simple_self_signed(vec!["updates.example.test".to_owned()])
            .expect("generate test cert");
        let ca_der = dummy_ca.cert.der().to_vec();

        let cfg = LocalInstallConfig {
            updates_enabled: Some(true),
            updates_root_fingerprint: Some(root_fp.clone()),
            project_root_path: Some(root_file.clone()),
            update_sources: vec![
                format!("https://updates.example.test:{}/tuf", closed_addr.port()),
                format!("dir:{}", mirror.display()),
            ],
            ..LocalInstallConfig::default()
        };
        let opts = ProtectOptions {
            root: Some(root_file.clone()),
            expected_fingerprint: Some(root_fp.clone()),
            state_dir: Some(dir.join("absent-state")),
            ..ProtectOptions::default()
        };
        let verified = resolve_from_configured_update_source_with(&opts, &cfg, |url, _, _| {
            PinnedRemoteOrigin::for_test_tls_on_loopback(
                url.to_owned(),
                "updates.example.test",
                closed_addr,
                &ca_der,
            )
        })
        .expect("unreachable HTTPS primary with project_root must fail over to dir: mirror");
        assert_eq!(verified.package_sha256, pkg_sha);
        assert!(
            !dir.join("absent-state").exists(),
            "read-only verification must not create absent state_dir"
        );

        let no_fallback_cfg = LocalInstallConfig {
            update_sources: vec![format!(
                "https://updates.example.test:{}/tuf",
                closed_addr.port()
            )],
            ..cfg
        };
        let unreach_err =
            resolve_from_configured_update_source_with(&opts, &no_fallback_cfg, |url, _, _| {
                PinnedRemoteOrigin::for_test_tls_on_loopback(
                    url.to_owned(),
                    "updates.example.test",
                    closed_addr,
                    &ca_der,
                )
            })
            .expect_err("sole unreachable HTTPS source must fail with ProtectUnreachable");
        assert!(
            matches!(unreach_err, EnrolCliError::ProtectUnreachable { .. }),
            "expected ProtectUnreachable, got {unreach_err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn project_root_with_https_redirect_preserves_protect_refused_without_failover() {
        use std::io::{Read as _, Write as _};
        use std::sync::Arc;

        let dir = crate::fs_safe::private_test_base_dir().join(format!(
            "grdr-protect-redir-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mirror = dir.join("fallback-mirror");
        ensure_safe_dir_all(&mirror, false).unwrap();

        let ext = crate::protect_source::HostPackagePlatform::current_candidates()[0].extension();
        let (mem, root_fp, _pkg_sha) = build_mem_repo(
            &format!("grdr-redir-{}{ext}", std::env::consts::ARCH),
            b"redirect-fallback",
            false,
        );
        let root_file = dir.join("project-root.json");
        fs::write(&root_file, &mem.files["tuf/root.json"]).unwrap();
        write_mem_repo_to_dir(&mem, &mirror);

        let certified = rcgen::generate_simple_self_signed(vec!["updates.example.test".to_owned()])
            .expect("generate loopback TLS cert");
        let ca_der = certified.cert.der().to_vec();
        let key_der =
            rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("TLS versions")
                .with_no_client_auth()
                .with_single_cert(
                    vec![rustls_pki_types::CertificateDer::from(ca_der.clone())],
                    rustls_pki_types::PrivateKeyDer::Pkcs8(key_der),
                )
                .expect("server cert"),
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for _ in 0..8 {
                let Ok((mut tcp, _)) = listener.accept() else {
                    break;
                };
                let conn = rustls::ServerConnection::new(Arc::clone(&srv_cfg)).unwrap();
                let mut stream = rustls::StreamOwned::new(conn, &mut tcp);
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.starts_with("GET /tuf/tuf/timestamp.json")
                    || req.starts_with("GET /tuf/timestamp.json")
                {
                    "HTTP/1.1 302 Found\r\nLocation: https://evil.example/ts.json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                if req.contains("timestamp.json") {
                    break;
                }
            }
        });

        let cfg = LocalInstallConfig {
            updates_enabled: Some(true),
            updates_root_fingerprint: Some(root_fp.clone()),
            project_root_path: Some(root_file.clone()),
            update_sources: vec![
                format!("https://updates.example.test:{}/tuf", addr.port()),
                format!("dir:{}", mirror.display()),
            ],
            ..LocalInstallConfig::default()
        };
        let opts = ProtectOptions {
            root: Some(root_file),
            expected_fingerprint: Some(root_fp),
            state_dir: Some(dir.join("absent-state")),
            ..ProtectOptions::default()
        };
        let err = resolve_from_configured_update_source_with(&opts, &cfg, |url, _, _| {
            PinnedRemoteOrigin::for_test_tls_on_loopback(
                url.to_owned(),
                "updates.example.test",
                addr,
                &ca_der,
            )
        })
        .expect_err("HTTP redirect on TUF metadata must abort with ProtectRefused");
        assert!(
            matches!(err, EnrolCliError::ProtectRefused { .. }),
            "expected ProtectRefused (must not flatten or fail over), got {err:?}"
        );

        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn user_writable_install_toml_cannot_choose_the_trust_anchor_for_protect() {
        let dir = crate::fs_safe::private_test_base_dir().join(format!(
            "grdr-protect-anchor-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        ensure_safe_dir_all(&dir, false).unwrap();
        fs::write(
            dir.join("install.toml"),
            "[updates]\nenabled = false\nroot_fingerprint = \"fp_attacker\"\nproject_root = \"attacker-root.json\"\n",
        )
        .unwrap();
        let cfg = load_protect_install_config(Some(&dir));
        assert_eq!(cfg.updates_root_fingerprint, None);
        assert_eq!(cfg.project_root_path, None);
        assert_eq!(
            cfg.updates_enabled,
            Some(false),
            "non-anchor keys still apply"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unset_updates_enabled_falls_back_to_embedded_sources() {
        let cfg = LocalInstallConfig::default();
        assert_eq!(cfg.updates_enabled, None);
        let mut tried = 0_u32;
        let err = resolve_from_configured_update_source_with(
            &ProtectOptions::default(),
            &cfg,
            |_, _, _| {
                tried += 1;
                Err(EnrolCliError::ProtectSourceUnavailable(
                    "offline".to_owned(),
                ))
            },
        )
        .expect_err("every embedded source is unavailable");
        assert!(
            tried > 0,
            "embedded dist sources were never consulted: {err:?}"
        );
    }

    #[test]
    fn disabled_updates_or_empty_explicit_sources_offer_no_source() {
        let off = LocalInstallConfig {
            updates_enabled: Some(false),
            ..LocalInstallConfig::default()
        };
        let empty = LocalInstallConfig {
            update_sources_presence: UpdateSourcesPresence::Explicit,
            ..LocalInstallConfig::default()
        };
        for cfg in [off, empty] {
            let err = resolve_from_configured_update_source_with(
                &ProtectOptions::default(),
                &cfg,
                |_, _, _| panic!("no source may be contacted"),
            )
            .expect_err("no source");
            assert_eq!(err.to_string(), no_package_source_error().to_string());
        }
    }

    #[test]
    fn relative_dir_source_resolves_against_defining_config_path_across_merged_files() {
        let dir = crate::fs_safe::private_test_base_dir().join(format!(
            "grdr-protect-relsrc-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        let user_dir = dir.join("user");
        let sys_dir = dir.join("sys");
        let sys_mirror = sys_dir.join("mirror");
        ensure_safe_dir_all(&user_dir, false).unwrap();
        ensure_safe_dir_all(&sys_mirror, false).unwrap();

        let ext = crate::protect_source::HostPackagePlatform::current_candidates()[0].extension();
        let (mem, root_fp, pkg_sha) = build_mem_repo(
            &format!("grdr-relcfg-{}{ext}", std::env::consts::ARCH),
            b"relative-sys-dir",
            false,
        );
        write_mem_repo_to_dir(&mem, &sys_mirror);

        let user_cfg = user_dir.join("install.toml");
        let sys_cfg = sys_dir.join("install.toml");
        let cfg = LocalInstallConfig {
            config_path: Some(user_cfg.display().to_string()),
            updates_enabled: Some(true),
            updates_root_fingerprint: Some(root_fp),
            update_sources: vec!["dir:./mirror".to_owned()],
            update_sources_config_path: Some(sys_cfg.display().to_string()),
            ..LocalInstallConfig::default()
        };
        let opts = ProtectOptions {
            state_dir: Some(dir.join("absent-state")),
            ..ProtectOptions::default()
        };
        let verified = resolve_from_configured_update_source_with(&opts, &cfg, |url, c, o| {
            validate_and_pin_remote_origin(url, o, c)
        })
        .expect("relative dir:./mirror must resolve relative to update_sources_config_path");
        assert_eq!(verified.package_sha256, pkg_sha);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn explicit_empty_update_sources_disables_dist_fallback_and_persists_binaries_and_consistent_policy()
     {
        let dir = crate::fs_safe::private_test_base_dir().join(format!(
            "grdr-protect-bin-wm-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        ensure_safe_dir_all(&dir, false).unwrap();

        let empty_cfg = LocalInstallConfig {
            updates_enabled: Some(true),
            update_sources_presence: UpdateSourcesPresence::Explicit,
            update_sources: vec![],
            ..LocalInstallConfig::default()
        };
        let empty_err = resolve_from_configured_update_source_with(
            &ProtectOptions::default(),
            &empty_cfg,
            |_, _, _| panic!("dist fallback must not run when updates.sources = []"),
        )
        .expect_err("explicit empty updates.sources = [] must fail without dist fallback");
        assert!(matches!(
            empty_err,
            EnrolCliError::ProtectSourceUnavailable(_)
        ));

        // Unprefixed repo cannot satisfy strict consistent_snapshots = Some(true).
        let ext = crate::protect_source::HostPackagePlatform::current_candidates()[0].extension();
        let pkg_name = format!("grdr-bin-{}{ext}", std::env::consts::ARCH);
        let (unprefixed_repo, unprefixed_fp, _) =
            build_mem_repo(&pkg_name, b"unprefixed-payload", false);
        let strict_cfg = LocalInstallConfig {
            consistent_snapshots: Some(true),
            ..LocalInstallConfig::default()
        };
        let strict_err = verify_tuf_origin_package(
            &unprefixed_repo,
            &ProtectOptions {
                expected_fingerprint: Some(unprefixed_fp),
                state_dir: Some(dir.join("strict-state")),
                ..ProtectOptions::default()
            },
            &strict_cfg,
        )
        .expect_err("strict consistent_snapshots=true must refuse unprefixed fallback");
        assert!(matches!(
            strict_err,
            EnrolCliError::ProtectVerificationFailed(_)
        ));

        // Build consistent-snapshot repo with binaries.json v2 and verify PendingProtectCommit
        // persists TufRole::Binaries watermarks to block subsequent downgrade to v1.
        let k = SigningKeypair::generate().unwrap();
        let exp =
            Timestamp::from_second(Timestamp::now().as_second().saturating_add(86_400)).unwrap();
        let mut root_inner =
            crate::airgap::airgap_s31_extended::mk_s31_root(TufRootKind::Project, &k, exp)
                .unwrap()
                .signed;
        root_inner.consistent_snapshot = Some(true);
        let root_meta = sign_metadata(root_inner, &[&k]).unwrap();
        let root_fp = root_fingerprint(&root_meta.signed).unwrap();

        let make_consistent_repo = |bin_ver: u64, payload: &[u8]| -> MemTufRepo {
            let mut files = BTreeMap::new();
            files.insert(
                "tuf/root.json".to_owned(),
                serde_json::to_vec(&root_meta).unwrap(),
            );
            let sha = canonical_sha256(payload);
            let rel = format!("binaries/{pkg_name}");
            let consistent_tgt = consistent_target_path(&rel, &sha).unwrap();
            files.insert(format!("targets/{consistent_tgt}"), payload.to_vec());

            let targets = sign_metadata(
                TargetsMetadata {
                    role: TufRole::Targets,
                    version: 1,
                    expires: exp,
                    targets: BTreeMap::new(),
                },
                &[&k],
            )
            .unwrap();
            let binaries = sign_metadata(
                TargetsMetadata {
                    role: TufRole::Binaries,
                    version: bin_ver,
                    expires: exp,
                    targets: BTreeMap::from([(
                        rel,
                        TargetDescriptor {
                            role: TufRole::Binaries,
                            pack_kind: grdr_update::PackKind::Binary,
                            signer_class: grdr_update::SignerClass::ProjectBinaries,
                            version: env!("CARGO_PKG_VERSION").to_owned(),
                            generation: bin_ver,
                            sha256: sha,
                            length: u64::try_from(payload.len()).unwrap(),
                        },
                    )]),
                },
                &[&k],
            )
            .unwrap();
            let targets_raw = serde_json::to_vec(&targets.signed).unwrap();
            let binaries_raw = serde_json::to_vec(&binaries.signed).unwrap();
            let targets_sha = canonical_sha256(&targets_raw);
            let binaries_sha = canonical_sha256(&binaries_raw);
            let snap = sign_metadata(
                SnapshotMetadata {
                    version: bin_ver,
                    expires: exp,
                    meta: BTreeMap::from([
                        (
                            TufRole::Targets,
                            SnapshotTargetRef {
                                version: 1,
                                sha256: targets_sha.clone(),
                                length: u64::try_from(targets_raw.len()).unwrap(),
                            },
                        ),
                        (
                            TufRole::Binaries,
                            SnapshotTargetRef {
                                version: bin_ver,
                                sha256: binaries_sha.clone(),
                                length: u64::try_from(binaries_raw.len()).unwrap(),
                            },
                        ),
                    ]),
                    published_unix_s: None,
                },
                &[&k],
            )
            .unwrap();
            let snap_raw = serde_json::to_vec(&snap.signed).unwrap();
            let snap_sha = canonical_sha256(&snap_raw);
            let ts = sign_metadata(
                TimestampMetadata {
                    version: bin_ver,
                    expires: exp,
                    snapshot: SnapshotTargetRef {
                        version: bin_ver,
                        sha256: snap_sha.clone(),
                        length: u64::try_from(snap_raw.len()).unwrap(),
                    },
                },
                &[&k],
            )
            .unwrap();
            files.insert(
                format!("tuf/{targets_sha}.targets.json"),
                serde_json::to_vec(&targets).unwrap(),
            );
            files.insert(
                format!("tuf/{binaries_sha}.binaries.json"),
                serde_json::to_vec(&binaries).unwrap(),
            );
            files.insert(
                format!("tuf/{snap_sha}.snapshot.json"),
                serde_json::to_vec(&snap).unwrap(),
            );
            files.insert(
                "tuf/timestamp.json".to_owned(),
                serde_json::to_vec(&ts).unwrap(),
            );
            MemTufRepo {
                files,
                snapshot_policy: Cell::new(SnapshotLayoutPolicy::AutoDetect),
                captured_ts: RefCell::new(None),
                captured_root: RefCell::new(None),
                last_error: RefCell::new(None),
            }
        };

        let state_dir = dir.join("bin-wm-state");
        let v2_repo = make_consistent_repo(2, b"binary-v2-payload");
        let verified_v2 = verify_tuf_origin_package(
            &v2_repo,
            &ProtectOptions {
                expected_fingerprint: Some(root_fp.clone()),
                state_dir: Some(state_dir.clone()),
                ..ProtectOptions::default()
            },
            &strict_cfg,
        )
        .expect("strict consistent v2 repo with binaries.json must verify");
        verified_v2
            .pending_commit
            .expect("pending watermarks")
            .commit()
            .expect("commit watermarks");

        let wm = load_watermarks(&state_dir).expect("reload watermarks");
        assert_eq!(wm.role_versions.get(&TufRole::Targets), Some(&1));
        assert_eq!(wm.role_versions.get(&TufRole::Binaries), Some(&2));

        let v1_downgrade = make_consistent_repo(1, b"binary-v1-payload");
        let rollback_err = verify_tuf_origin_package(
            &v1_downgrade,
            &ProtectOptions {
                expected_fingerprint: Some(root_fp.clone()),
                state_dir: Some(state_dir.clone()),
                ..ProtectOptions::default()
            },
            &strict_cfg,
        )
        .expect_err("binaries.json downgrade from v2 to v1 must fail with rollback");
        assert!(matches!(
            rollback_err,
            EnrolCliError::ProtectVerificationFailed(_)
        ));

        let conflict_cfg = LocalInstallConfig {
            consistent_snapshots: Some(false),
            ..LocalInstallConfig::default()
        };
        let conflict_err = verify_tuf_origin_package(
            &v2_repo,
            &ProtectOptions {
                expected_fingerprint: Some(root_fp),
                state_dir: Some(state_dir),
                ..ProtectOptions::default()
            },
            &conflict_cfg,
        )
        .expect_err("conflicting install.toml consistent_snapshots must fail");
        assert!(matches!(
            conflict_err,
            EnrolCliError::ProtectVerificationFailed(_)
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
