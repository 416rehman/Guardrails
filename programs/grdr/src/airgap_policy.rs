// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Extended air-gap policies: copyleft/redistributability checks, notice/terms
//! generation, OpenVEX CVE filtering, delta/upgrade metadata, and FAT32 split parts.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use grdr_crypto::Sha256Hasher;
use grdr_update::{
    AirgapArtifact, UpdateError, YankRecord, canonical_sha256, target_matches_platforms,
};
use serde::{Deserialize, Serialize};

use crate::airgap::AirgapCliError;
use crate::airgap_limits::{airgap_limits, product_name};
use crate::fs_safe::{
    atomic_write_bytes, open_regular_read, read_bounded_regular,
    reject_symlinks_on_existing_prefixes,
};
use crate::tar_archive::validate_archive_rel_path;

pub const PATH_BUNDLE_EXTENDED: &str = "meta/bundle-extended.json";
pub const PATH_UPGRADE_PATH: &str = "meta/upgrade-path.json";
pub const PATH_RELEASE_MANIFEST: &str = "meta/release-manifest.json";
pub const PATH_TRUSTED_ROOT: &str = "meta/sigstore-trusted-root.json";
pub const PATH_ROLLOUT_JSON: &str = "meta/rollout.json";
pub const PATH_YANKS_JSON: &str = "meta/yanks.json";
pub const PATH_DEPS_LOCK: &str = "meta/dependencies.lock.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgapArchiveLimits {
    pub max_part_bytes: u64,
    pub max_parts_count: usize,
    pub max_archive_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyleftCategory {
    Permissive,
    WeakCopyleft,
    StrongCopyleft,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedDependency {
    pub name: String,
    pub version: String,
    pub license: String,
    pub redistributable: bool,
    pub copyleft_category: CopyleftCategory,
    pub source_tarball: Option<String>,
    pub copyright_notice: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependenciesLockFile {
    pub schema: String,
    pub dependencies: Vec<LockedDependency>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexStatus {
    NotAffected,
    Affected,
    Fixed,
    UnderInvestigation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenVexStatement {
    pub vulnerability_id: String,
    pub product_id: String,
    pub status: VexStatus,
    pub justification: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenVexDocument {
    pub document_id: String,
    pub statements: Vec<OpenVexStatement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexExposureReport {
    pub suppressed_cves: Vec<String>,
    pub active_affected_cves: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtefactClass {
    Packs,
    Binaries,
    Images,
    Charts,
    AptPackages,
    RpmPackages,
    Docs,
    Terraform,
    Models,
    Sbom,
    Vex,
    Csaf,
    Sources,
    TufMetadata,
    OrgPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BundleTransferKind {
    Full,
    Delta {
        base_version: String,
        base_manifest_sha256: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradePathMetadata {
    pub from_version: Option<String>,
    pub to_version: String,
    pub minimum_base_version: Option<String>,
    pub requires_delta_base_sha256: Option<String>,
    pub allowed_platforms: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtendedBundleDescriptor {
    pub bundle_kind: BundleTransferKind,
    pub platforms: Vec<String>,
    pub included_classes: Vec<ArtefactClass>,
    pub yanked_releases: Vec<YankRecord>,
    pub upgrade_path: UpgradePathMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_floor: Option<String>,
    pub notices_sha256: String,
    pub terms_sha256: String,
}

impl AirgapArchiveLimits {
    pub fn from_limits() -> Result<Self, AirgapCliError> {
        let limits = airgap_limits()?;
        Ok(Self {
            max_part_bytes: limits.max_part_bytes,
            max_parts_count: limits.max_parts_count,
            max_archive_bytes: limits.max_reassembled_archive_bytes,
        })
    }
}

pub fn validate_dependencies_and_generate_notices(
    deps_lock: &DependenciesLockFile,
    present_source_paths: &BTreeSet<String>,
    bundle_id: &str,
    version: &str,
) -> Result<(String, String), AirgapCliError> {
    let mut by_license: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for dep in &deps_lock.dependencies {
        if !dep.redistributable {
            return Err(AirgapCliError::InvalidInput(format!(
                "GRDR-AIRGAP-0002: dependency `{}@{}` ({}) is marked non-redistributable",
                dep.name, dep.version, dep.license
            )));
        }
        let needs_source = matches!(
            dep.copyleft_category,
            CopyleftCategory::WeakCopyleft | CopyleftCategory::StrongCopyleft
        );
        if needs_source {
            let Some(src_path) = dep.source_tarball.as_deref() else {
                return Err(AirgapCliError::InvalidInput(format!(
                    "GRDR-AIRGAP-0002: copyleft dependency `{}@{}` ({}) requires source tarball path",
                    dep.name, dep.version, dep.license
                )));
            };
            if !present_source_paths.contains(src_path) {
                return Err(UpdateError::ArtifactIntegrity {
                    target: src_path.to_owned(),
                    detail: format!(
                        "copyleft source archive missing for `{}@{}`",
                        dep.name, dep.version
                    ),
                }
                .into());
            }
        }
        let notice = dep.copyright_notice.as_deref().unwrap_or("");
        let line = if notice.is_empty() {
            format!("  - {} {}", dep.name, dep.version)
        } else {
            format!("  - {} {} ({})", dep.name, dep.version, notice)
        };
        by_license
            .entry(dep.license.clone())
            .or_default()
            .push(line);
    }

    let mut notices = format!("{} Air-Gap Bundle Notices (Apache-2.0)\n", product_name()?);
    for (lic, mut items) in by_license {
        items.sort();
        notices.push_str("\n[License: ");
        notices.push_str(&lic);
        notices.push_str("]\n");
        for item in items {
            notices.push_str(&item);
            notices.push('\n');
        }
    }
    let notices_sha = canonical_sha256(notices.as_bytes());
    let terms = format!(
        "bundle_id={bundle_id}\nversion={version}\nlicense=Apache-2.0\nnotices=THIRD-PARTY-NOTICES\nnotices_sha256={notices_sha}\n"
    );
    Ok((notices, terms))
}

/// Evaluate OpenVEX vulnerability status fail-closed: any `Affected` or `UnderInvestigation` status
/// prevents suppression even if a trailing `NotAffected` or `Fixed` statement exists.
#[must_use]
pub fn evaluate_openvex_exposure(doc: &OpenVexDocument, known_cves: &[&str]) -> VexExposureReport {
    let mut suppressed = BTreeSet::new();
    let mut affected = BTreeSet::new();
    for cve in known_cves {
        let mut saw_any = false;
        let mut has_active_risk = false;
        let mut all_mitigated = true;
        for st in &doc.statements {
            if st.vulnerability_id != *cve {
                continue;
            }
            saw_any = true;
            match st.status {
                VexStatus::Affected | VexStatus::UnderInvestigation => {
                    has_active_risk = true;
                    all_mitigated = false;
                }
                VexStatus::NotAffected | VexStatus::Fixed => {}
            }
        }
        if saw_any && !has_active_risk && all_mitigated {
            suppressed.insert((*cve).to_owned());
        } else {
            affected.insert((*cve).to_owned());
        }
    }
    VexExposureReport {
        suppressed_cves: suppressed.into_iter().collect(),
        active_affected_cves: affected.into_iter().collect(),
    }
}

pub fn validate_real_dir(dir: &Path, label: &str) -> Result<(), AirgapCliError> {
    reject_symlinks_on_existing_prefixes(dir).map_err(|e| policy_io_err(dir, &e.to_string()))?;
    let meta = fs::symlink_metadata(dir).map_err(|e| policy_io_err(dir, &e.to_string()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(policy_io_err(
            dir,
            &format!("{label} must be a real non-symlink directory"),
        ));
    }
    Ok(())
}

pub fn collect_scoped_files(
    root: &Path,
    dir: &Path,
    prefix: &str,
    platforms: &[String],
    out: &mut Vec<AirgapArtifact>,
    depth: usize,
) -> Result<(), AirgapCliError> {
    if depth > 12 {
        return Err(AirgapCliError::InvalidInput(
            "directory depth exceeded 12".into(),
        ));
    }
    let mut children: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| policy_io_err(dir, &e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| policy_io_err(dir, &e.to_string()))?
        .into_iter()
        .map(|e| e.path())
        .collect();
    children.sort();
    for path in children {
        let meta = fs::symlink_metadata(&path).map_err(|e| policy_io_err(&path, &e.to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(policy_io_err(
                &path,
                "symlinks forbidden in bundle source directories",
            ));
        }
        if meta.is_dir() {
            collect_scoped_files(root, &path, prefix, platforms, out, depth.saturating_add(1))?;
        } else if meta.is_file() {
            let limits = airgap_limits()?;
            if out.len() >= limits.max_pack_files || meta.len() > limits.max_asset_file_bytes {
                return Err(AirgapCliError::InvalidInput(
                    "bundle asset count or size limit exceeded".into(),
                ));
            }
            let rel = path
                .strip_prefix(root)
                .map_err(|e| policy_io_err(&path, &e.to_string()))?;
            let rel_posix = format!("{prefix}/{}", rel.to_string_lossy().replace('\\', "/"));
            if !target_matches_platforms(&rel_posix, platforms) {
                continue;
            }
            validate_archive_rel_path(&rel_posix)
                .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
            let bytes = read_bounded_regular(&path, limits.max_asset_file_bytes)
                .map_err(|e| policy_io_err(&path, &e.to_string()))?;
            out.push(AirgapArtifact {
                path: rel_posix,
                bytes,
            });
        }
    }
    Ok(())
}

fn policy_io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}

#[path = "airgap_policy_parts.rs"]
mod parts;
pub use parts::{PartsPlan, load_parts_plan, parts_integrity_error, split_archive_to_parts};
