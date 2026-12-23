// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Air-gap OCI-layout / POSIX tar bundle construction helpers.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use grdr_update::{
    AirgapArtifact, AirgapBundleEntry, AirgapBundleManifest, RolloutHaltEntry, YankRecord,
    canonical_sha256,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_bundle_online::{
    airgap_targets, load_online_signers, merge_targets_signatures,
};
use crate::airgap::airgap_bundle_sign::{
    BuildSigning, assemble_manifest_dsse, load_pinned_project_root,
};
use crate::airgap::airgap_bundle_tuf::build_signed_tuf_chain;
pub use crate::airgap::airgap_bundle_tuf::root_fingerprint;
use crate::airgap::airgap_org_policy::{
    OrgPolicyInput, OrgPolicySummary, load_verified_org_policy,
};
use crate::airgap::airgap_policy::{
    ArtefactClass, BundleTransferKind, DependenciesLockFile, ExtendedBundleDescriptor,
    PATH_BUNDLE_EXTENDED, PATH_DEPS_LOCK, PATH_RELEASE_MANIFEST, PATH_ROLLOUT_JSON,
    PATH_TRUSTED_ROOT, PATH_UPGRADE_PATH, PATH_YANKS_JSON, UpgradePathMetadata,
    collect_scoped_files, split_archive_to_parts, validate_dependencies_and_generate_notices,
    validate_real_dir,
};
use crate::airgap_limits::{airgap_limits, product_name};
use crate::airgap_oci::read_oci_layout;
use crate::airgap_pack::read_verified_pack_files;
use crate::fs_safe::{atomic_write_bytes, read_bounded_regular};
use crate::tar_archive::{TarEntry, encode_tar};

pub const PATH_OCI_LAYOUT: &str = "oci-layout";
pub const PATH_INDEX_JSON: &str = "index.json";
pub const PATH_MANIFEST_JSON: &str = "meta/airgap-manifest.json";
pub const PATH_MANIFEST_DSSE: &str = "meta/airgap-manifest.dsse.json";
pub const PATH_PROJECT_ROOT: &str = "meta/project-root.json";
pub const PATH_TUF_TIMESTAMP: &str = "meta/tuf/timestamp.json";
pub const PATH_TUF_SNAPSHOT: &str = "meta/tuf/snapshot.json";
pub const PATH_TUF_TARGETS: &str = "meta/tuf/targets.json";
pub const PATH_NOTICES: &str = "THIRD-PARTY-NOTICES";
pub const PATH_TERMS: &str = "terms.txt";
pub const OCI_LAYOUT_BYTES: &[u8] = br#"{"imageLayoutVersion":"1.0.0"}"#;
const SECONDS_PER_DAY: i64 = 86_400;

#[derive(Debug, Clone)]
pub struct AirgapBuildRequest<'a> {
    pub packs_dir: &'a Path,
    pub out: &'a Path,
    pub bundle_id: &'a str,
    pub version: &'a str,
    pub tuf_version: u64,
    pub expires_days: i64,
    pub halted_releases: &'a [RolloutHaltEntry],
    /// Fixed build time: the manifest is a pure function of the inputs, so every custodian and
    /// the rebuilder reproduce the same bytes before signing.
    pub created_at: Timestamp,
    pub signing: BuildSigning<'a>,
}

#[derive(Debug, Clone)]
pub struct AirgapFullBuildRequest<'a> {
    pub base: AirgapBuildRequest<'a>,
    pub binaries_dir: Option<&'a Path>,
    pub images_dir: Option<&'a Path>,
    pub charts_dir: Option<&'a Path>,
    pub apt_dir: Option<&'a Path>,
    pub rpm_dir: Option<&'a Path>,
    pub docs_dir: Option<&'a Path>,
    pub terraform_dir: Option<&'a Path>,
    pub models_dir: Option<&'a Path>,
    pub csaf_dir: Option<&'a Path>,
    pub sources_dir: Option<&'a Path>,
    /// An OCI Image Layout directory: its blobs and image descriptors join the bundle's layout.
    pub oci_layout_dir: Option<&'a Path>,
    pub org_policy: Option<OrgPolicyInput<'a>>,
    pub sbom_path: Option<&'a Path>,
    pub vex_path: Option<&'a Path>,
    pub dependencies_lock_path: Option<&'a Path>,
    pub release_manifest_path: Option<&'a Path>,
    pub trusted_root_path: Option<&'a Path>,
    pub rollout_path: Option<&'a Path>,
    pub platforms: &'a [String],
    pub delta_from_version: Option<&'a str>,
    pub delta_from_manifest_sha256: Option<&'a str>,
    pub minimum_base_version: Option<&'a str>,
    pub security_floor: Option<&'a str>,
    pub yanked_releases: &'a [YankRecord],
    pub split_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgapBuildSummary {
    pub bundle_id: String,
    pub bundle_version: String,
    pub root_fingerprint: String,
    pub manifest_sha256: String,
    pub entries_count: usize,
    pub out: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parts_manifest: Option<String>,
    pub parts_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_policy: Option<OrgPolicySummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedManifest {
    pub manifest_path: String,
    pub manifest_sha256: String,
    pub targets_path: String,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AirgapBuildOutcome {
    Staged(StagedManifest),
    Built(AirgapBuildSummary),
}

impl AirgapBuildOutcome {
    pub fn built(self) -> Result<AirgapBuildSummary, AirgapCliError> {
        match self {
            Self::Built(summary) => Ok(summary),
            Self::Staged(staged) => Err(AirgapCliError::InvalidInput(format!(
                "bundle staged at {} only; sign it and build again with --project-root",
                staged.manifest_path
            ))),
        }
    }
}

/// Writes the manifest and the `targets` metadata the custodians sign.
fn stage_manifest(
    base: &AirgapBuildRequest<'_>,
    manifest_bytes: &[u8],
    manifest_sha256: String,
    targets: &grdr_update::TargetsMetadata,
) -> Result<AirgapBuildOutcome, AirgapCliError> {
    let path = PathBuf::from(format!("{}.manifest.json", base.out.display()));
    atomic_write_bytes(&path, manifest_bytes, false).map_err(|e| io_err(&path, &e.to_string()))?;
    let targets_path = PathBuf::from(format!("{}.targets.json", base.out.display()));
    let targets_bytes = serde_json::to_vec_pretty(targets).map_err(bad_input)?;
    atomic_write_bytes(&targets_path, &targets_bytes, false)
        .map_err(|e| io_err(&targets_path, &e.to_string()))?;
    Ok(AirgapBuildOutcome::Staged(StagedManifest {
        manifest_path: path.display().to_string(),
        manifest_sha256,
        targets_path: targets_path.display().to_string(),
        created_at: base.created_at,
    }))
}

pub fn build_full_airgap_tar(
    req: &AirgapFullBuildRequest<'_>,
) -> Result<AirgapBuildOutcome, AirgapCliError> {
    let base = &req.base;
    let pack_files = read_verified_pack_files(base.packs_dir)?;
    let mut assets = Vec::new();
    let mut classes = BTreeSet::from([ArtefactClass::Packs, ArtefactClass::TufMetadata]);

    let optional_dirs: [(&str, Option<&Path>, ArtefactClass); 10] = [
        ("binaries", req.binaries_dir, ArtefactClass::Binaries),
        ("images", req.images_dir, ArtefactClass::Images),
        ("charts", req.charts_dir, ArtefactClass::Charts),
        ("packages/apt", req.apt_dir, ArtefactClass::AptPackages),
        ("packages/rpm", req.rpm_dir, ArtefactClass::RpmPackages),
        ("docs", req.docs_dir, ArtefactClass::Docs),
        ("terraform", req.terraform_dir, ArtefactClass::Terraform),
        ("models", req.models_dir, ArtefactClass::Models),
        ("csaf", req.csaf_dir, ArtefactClass::Csaf),
        ("sources", req.sources_dir, ArtefactClass::Sources),
    ];
    let mut has_extended = !req.platforms.is_empty()
        || !req.yanked_releases.is_empty()
        || req.delta_from_manifest_sha256.is_some()
        || req.minimum_base_version.is_some()
        || req.security_floor.is_some();

    for (prefix, maybe_dir, class) in optional_dirs {
        if let Some(dir) = maybe_dir {
            validate_real_dir(dir, prefix)?;
            let before = assets.len();
            collect_scoped_files(dir, dir, prefix, req.platforms, &mut assets, 0)?;
            if assets.len() > before {
                classes.insert(class);
                has_extended = true;
            }
        }
    }

    let mut image_descriptors = Vec::new();
    if let Some(dir) = req.oci_layout_dir {
        let layout = read_oci_layout(dir)?;
        if !layout.blobs.is_empty() {
            classes.insert(ArtefactClass::Images);
            has_extended = true;
        }
        assets.extend(layout.blobs);
        image_descriptors = layout.descriptors;
    }

    let mut org_policy = None;
    if let Some(input) = &req.org_policy {
        let (artifacts, summary) = load_verified_org_policy(input)?;
        assets.extend(artifacts);
        classes.insert(ArtefactClass::OrgPolicy);
        has_extended = true;
        org_policy = Some(summary);
    }

    let optional_files: [(&str, Option<&Path>, ArtefactClass); 6] = [
        ("sbom/cyclonedx.json", req.sbom_path, ArtefactClass::Sbom),
        ("vex/openvex.json", req.vex_path, ArtefactClass::Vex),
        (
            PATH_DEPS_LOCK,
            req.dependencies_lock_path,
            ArtefactClass::TufMetadata,
        ),
        (
            PATH_RELEASE_MANIFEST,
            req.release_manifest_path,
            ArtefactClass::TufMetadata,
        ),
        (
            PATH_TRUSTED_ROOT,
            req.trusted_root_path,
            ArtefactClass::TufMetadata,
        ),
        (
            PATH_ROLLOUT_JSON,
            req.rollout_path,
            ArtefactClass::TufMetadata,
        ),
    ];
    for (target_path, maybe_file, class) in optional_files {
        if let Some(src) = maybe_file {
            let bytes = read_bounded_regular(src, airgap_limits()?.max_asset_file_bytes)
                .map_err(|e| io_err(src, &e.to_string()))?;
            assets.push(AirgapArtifact {
                path: target_path.into(),
                bytes,
            });
            classes.insert(class);
            has_extended = true;
        }
    }

    let (notices_txt, terms_txt) = resolve_notices_and_terms(req, &assets)?;
    let notices_sha = canonical_sha256(notices_txt.as_bytes());
    let terms_sha = canonical_sha256(terms_txt.as_bytes());

    assets.extend([
        AirgapArtifact {
            path: PATH_OCI_LAYOUT.into(),
            bytes: OCI_LAYOUT_BYTES.to_vec(),
        },
        AirgapArtifact {
            path: PATH_NOTICES.into(),
            bytes: notices_txt.into_bytes(),
        },
        AirgapArtifact {
            path: PATH_TERMS.into(),
            bytes: terms_txt.into_bytes(),
        },
    ]);
    if has_extended {
        append_extended_meta(req, classes, notices_sha, terms_sha, &mut assets)?;
    }

    let created_at = base.created_at;
    let expires = Timestamp::from_second(
        created_at
            .as_second()
            .saturating_add(base.expires_days.max(1).saturating_mul(SECONDS_PER_DAY)),
    )
    .map_err(|e| AirgapCliError::InvalidInput(format!("bundle expiry: {e}")))?;

    let mut manifest_entries = Vec::with_capacity(pack_files.len().saturating_add(assets.len()));
    let mut tar_entries = Vec::with_capacity(manifest_entries.capacity());
    for pack_file in pack_files {
        tar_entries.push(TarEntry {
            path: pack_file.entry.path.clone(),
            bytes: pack_file.bytes,
        });
        manifest_entries.push(pack_file.entry);
    }
    for asset in assets {
        manifest_entries.push(AirgapBundleEntry {
            path: asset.path.clone(),
            pack_id: "grdr.bundle".into(),
            version: base.version.to_owned(),
            sha256: canonical_sha256(&asset.bytes),
            length: u64::try_from(asset.bytes.len()).unwrap_or(u64::MAX),
        });
        tar_entries.push(TarEntry {
            path: asset.path,
            bytes: asset.bytes,
        });
    }
    manifest_entries.sort_by(|a, b| a.path.cmp(&b.path));

    let manifest = AirgapBundleManifest {
        bundle_id: base.bundle_id.to_owned(),
        bundle_version: base.version.to_owned(),
        created_at,
        entries: manifest_entries,
        halted_releases: base.halted_releases.to_vec(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(bad_input)?;
    let manifest_sha = canonical_sha256(&manifest_bytes);
    let targets = airgap_targets(base.version, base.tuf_version, &manifest_bytes, expires)?;
    let BuildSigning::Assemble(assemble) = base.signing else {
        return stage_manifest(base, &manifest_bytes, manifest_sha, &targets);
    };
    let project = load_pinned_project_root(
        assemble.project_root,
        assemble.expected_root_fingerprint,
        created_at,
    )?;
    let dsse = assemble_manifest_dsse(
        &project,
        &manifest_bytes,
        assemble.manifest_signatures,
        created_at,
    )?;
    let dsse_bytes = serde_json::to_vec_pretty(&dsse).map_err(bad_input)?;
    let signed_targets =
        merge_targets_signatures(&targets, assemble.targets_signatures, &project.root.signed)?;
    let online = load_online_signers(assemble.tuf_keys, &project.root.signed)?;
    let (ts_json, snap_json, targets_json) =
        build_signed_tuf_chain(&signed_targets, &online, expires)?;
    let root_fp = project.fingerprint;
    let root_json = project.root_json;
    let payload_type = grdr_update::airgap_manifest_payload_type()?;
    let mut index_manifests = vec![serde_json::json!({
        "mediaType": payload_type,
        "digest": format!("sha256:{manifest_sha}"),
        "size": manifest_bytes.len(),
        "annotations": {
            "org.guardrails.airgap.bundle_id": base.bundle_id,
            "org.guardrails.airgap.bundle_version": base.version,
            "org.guardrails.airgap.root_fingerprint": root_fp,
        }
    })];
    index_manifests.extend(image_descriptors);
    let index_json = serde_json::to_vec_pretty(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": index_manifests,
    }))
    .map_err(bad_input)?;

    tar_entries.extend([
        TarEntry {
            path: PATH_INDEX_JSON.into(),
            bytes: index_json,
        },
        TarEntry {
            path: crate::airgap_oci::blob_path(&manifest_sha),
            bytes: manifest_bytes.clone(),
        },
        TarEntry {
            path: PATH_MANIFEST_JSON.into(),
            bytes: manifest_bytes,
        },
        TarEntry {
            path: PATH_MANIFEST_DSSE.into(),
            bytes: dsse_bytes,
        },
        TarEntry {
            path: PATH_PROJECT_ROOT.into(),
            bytes: root_json,
        },
        TarEntry {
            path: PATH_TUF_TIMESTAMP.into(),
            bytes: ts_json,
        },
        TarEntry {
            path: PATH_TUF_SNAPSHOT.into(),
            bytes: snap_json,
        },
        TarEntry {
            path: PATH_TUF_TARGETS.into(),
            bytes: targets_json,
        },
    ]);
    tar_entries.sort_by(|a, b| a.path.cmp(&b.path));
    let tar_bytes = encode_tar(&tar_entries).map_err(bad_input)?;
    atomic_write_bytes(base.out, &tar_bytes, false)
        .map_err(|e| io_err(base.out, &e.to_string()))?;

    let (parts_manifest, parts_count) = match req.split_bytes {
        Some(chunk_bytes) => {
            let (pm, pm_path) = split_archive_to_parts(
                &tar_bytes,
                base.out,
                chunk_bytes,
                base.bundle_id,
                base.version,
            )?;
            (Some(pm_path.display().to_string()), pm.parts.len())
        }
        None => (None, 0),
    };

    Ok(AirgapBuildOutcome::Built(AirgapBuildSummary {
        bundle_id: base.bundle_id.to_owned(),
        bundle_version: base.version.to_owned(),
        root_fingerprint: root_fp,
        manifest_sha256: manifest_sha,
        entries_count: manifest.entries.len(),
        out: base.out.display().to_string(),
        parts_manifest,
        parts_count,
        org_policy,
    }))
}

fn resolve_notices_and_terms(
    req: &AirgapFullBuildRequest<'_>,
    files: &[AirgapArtifact],
) -> Result<(String, String), AirgapCliError> {
    if let Some(lock_item) = files.iter().find(|f| f.path == PATH_DEPS_LOCK) {
        let deps: DependenciesLockFile =
            serde_json::from_slice(&lock_item.bytes).map_err(bad_input)?;
        let source_paths: BTreeSet<String> = files
            .iter()
            .filter(|f| f.path.starts_with("sources/"))
            .map(|f| f.path.clone())
            .collect();
        return validate_dependencies_and_generate_notices(
            &deps,
            &source_paths,
            req.base.bundle_id,
            req.base.version,
        );
    }
    Ok((
        format!("{} (Apache-2.0).\n", product_name()?),
        format!(
            "bundle_id={}\nversion={}\nlicense=Apache-2.0\nnotices={PATH_NOTICES}\n",
            req.base.bundle_id, req.base.version
        ),
    ))
}

fn append_extended_meta(
    req: &AirgapFullBuildRequest<'_>,
    classes: BTreeSet<ArtefactClass>,
    notices_sha256: String,
    terms_sha256: String,
    files: &mut Vec<AirgapArtifact>,
) -> Result<(), AirgapCliError> {
    let bundle_kind = match req.delta_from_manifest_sha256 {
        Some(base_sha) => BundleTransferKind::Delta {
            base_version: req.delta_from_version.unwrap_or("unknown").to_owned(),
            base_manifest_sha256: base_sha.to_owned(),
        },
        None => BundleTransferKind::Full,
    };
    let upgrade_path = UpgradePathMetadata {
        from_version: req.delta_from_version.map(ToOwned::to_owned),
        to_version: req.base.version.to_owned(),
        minimum_base_version: req.minimum_base_version.map(ToOwned::to_owned),
        requires_delta_base_sha256: req.delta_from_manifest_sha256.map(ToOwned::to_owned),
        allowed_platforms: req.platforms.to_vec(),
    };
    let extended = ExtendedBundleDescriptor {
        bundle_kind,
        platforms: req.platforms.to_vec(),
        included_classes: classes.into_iter().collect(),
        yanked_releases: req.yanked_releases.to_vec(),
        upgrade_path: upgrade_path.clone(),
        security_floor: req.security_floor.map(ToOwned::to_owned),
        notices_sha256,
        terms_sha256,
    };
    files.push(AirgapArtifact {
        path: PATH_UPGRADE_PATH.into(),
        bytes: serde_json::to_vec_pretty(&upgrade_path).map_err(bad_input)?,
    });
    files.push(AirgapArtifact {
        path: PATH_BUNDLE_EXTENDED.into(),
        bytes: serde_json::to_vec_pretty(&extended).map_err(bad_input)?,
    });
    if !req.yanked_releases.is_empty() {
        files.push(AirgapArtifact {
            path: PATH_YANKS_JSON.into(),
            bytes: serde_json::to_vec_pretty(req.yanked_releases).map_err(bad_input)?,
        });
    }
    Ok(())
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}

fn bad_input(err: impl ToString) -> AirgapCliError {
    AirgapCliError::InvalidInput(err.to_string())
}
