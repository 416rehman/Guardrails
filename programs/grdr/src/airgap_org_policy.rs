// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! An organisation's signed policy repository inside an air-gap bundle: read it from a directory
//! or a server export, check it against the organisation keys the operator pins, and carry it
//! under `org-policy/` so `grdr airgap verify --extract` writes the repository back out.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use grdr_core::policy::{
    PolicyDelta, PolicyTree, VerifiedOrgBundle, classify_policy_change, verify_org_bundle,
};
use grdr_model::{KeyPurpose, PolicyPack, TrustedKeyInfo};
use grdr_update::AirgapArtifact;
use serde::{Deserialize, Serialize};

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_org_policy_stream::PolicyReadLimits;
pub use crate::airgap::airgap_org_policy_stream::read_embedded_org_policy;
use crate::airgap::airgap_policy::validate_real_dir;
#[cfg(test)]
use crate::airgap_verify::load_parsed_tar_bundle;
use crate::fs_safe::{atomic_write_bytes, is_symlink_or_reparse, read_bounded_regular};
use crate::tar_archive::validate_archive_rel_path;

pub const ORG_POLICY_PREFIX: &str = "org-policy/";
const VCS_DIR: &str = ".git";
const MAX_POLICY_WALK_DEPTH: usize = 12;
pub const IMPORT_REQUEST_FILE: &str = "org-policy.import.json";

/// Where the policy repository comes from.
#[derive(Debug, Clone, Copy)]
pub enum OrgPolicySource<'a> {
    /// A checked-out or extracted repository directory.
    Directory(&'a Path),
    /// The JSON a server's `GET /v1/policy-bundle` returns.
    ServerExport(&'a Path),
}

#[derive(Debug, Clone, Copy)]
pub struct OrgPolicyInput<'a> {
    pub source: OrgPolicySource<'a>,
    pub trusted: &'a [TrustedKeyInfo],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgPolicySummary {
    pub organisation_id: String,
    pub revision: u64,
    pub effective_hash: String,
    pub signer_key_id: String,
    pub pack_count: usize,
    /// How the policy differs from the baseline it was compared with, when one was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<PolicyDelta>,
}

/// A bundle's policy as the report to print and the request body that imports it.
pub struct EmbeddedOrgPolicy {
    pub summary: OrgPolicySummary,
    pub packs: Vec<PolicyPack>,
    pub import_request: Vec<u8>,
}

#[derive(Deserialize)]
struct ServerExport {
    files: BTreeMap<String, String>,
}

impl From<VerifiedOrgBundle> for OrgPolicySummary {
    fn from(bundle: VerifiedOrgBundle) -> Self {
        Self {
            organisation_id: bundle.manifest.organisation_id,
            revision: bundle.manifest.revision,
            effective_hash: bundle.manifest.effective_hash,
            signer_key_id: bundle.signer_key_id,
            pack_count: bundle.packs.len(),
            change: None,
        }
    }
}

pub fn parse_org_trust_keys(specs: &[String]) -> Result<Vec<TrustedKeyInfo>, AirgapCliError> {
    specs
        .iter()
        .map(|spec| {
            let key = TrustedKeyInfo::parse_pinned(spec).map_err(|e| {
                AirgapCliError::InvalidInput(format!("--org-trust-key `{spec}`: {e}"))
            })?;
            if key.allows(KeyPurpose::PolicyBundle) {
                Ok(key)
            } else {
                Err(AirgapCliError::InvalidInput(format!(
                    "--org-trust-key `{}` is not pinned for the policy-bundle purpose",
                    key.key_id
                )))
            }
        })
        .collect()
}

/// The policy source the build flags name, if any.
pub fn policy_input<'a>(
    dir: Option<&'a Path>,
    server_export: Option<&'a Path>,
    trusted: &'a [TrustedKeyInfo],
) -> Option<OrgPolicyInput<'a>> {
    let source = match (dir, server_export) {
        (Some(dir), _) => OrgPolicySource::Directory(dir),
        (None, Some(file)) => OrgPolicySource::ServerExport(file),
        (None, None) => return None,
    };
    Some(OrgPolicyInput { source, trusted })
}

/// What the bundle at `bundle` carries, after the same verification `grdr airgap verify` runs,
/// with the request that imports it on a server.
#[cfg(test)]
pub fn bundle_org_policy(
    bundle: &Path,
    trusted: &[TrustedKeyInfo],
) -> Result<Option<EmbeddedOrgPolicy>, AirgapCliError> {
    let parsed = load_parsed_tar_bundle(bundle)?;
    let tree = read_embedded_org_policy(&parsed)?;
    let Some(verified) = verify_embedded_org_policy(&tree, trusted)? else {
        return Ok(None);
    };
    build_embedded_org_policy(tree, verified).map(Some)
}

/// Converts an already-verified embedded policy tree into the summary and import request body.
pub fn build_embedded_org_policy(
    tree: PolicyTree,
    verified: VerifiedOrgBundle,
) -> Result<EmbeddedOrgPolicy, AirgapCliError> {
    let files = tree
        .into_iter()
        .map(|(path, bytes)| {
            String::from_utf8(bytes)
                .map(|text| (path.clone(), text))
                .map_err(|_| AirgapCliError::InvalidInput(format!("`{path}` is not text")))
        })
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    let import_request = serde_json::to_vec_pretty(&serde_json::json!({ "files": files }))
        .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    let packs = verified.packs.clone();
    Ok(EmbeddedOrgPolicy {
        summary: OrgPolicySummary::from(verified),
        packs,
        import_request,
    })
}

/// Reads the repository, refuses it unless a pinned organisation key signed it, and returns its
/// files as bundle entries together with what they carry.
pub fn load_verified_org_policy(
    input: &OrgPolicyInput<'_>,
) -> Result<(Vec<AirgapArtifact>, OrgPolicySummary), AirgapCliError> {
    let tree = match input.source {
        OrgPolicySource::Directory(dir) => read_policy_dir(dir)?,
        OrgPolicySource::ServerExport(file) => read_server_export(file)?,
    };
    let mut seen_folded = BTreeSet::new();
    for path in tree.keys() {
        validate_archive_rel_path(&format!("{ORG_POLICY_PREFIX}{path}"))
            .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
        if !seen_folded.insert(path.to_ascii_lowercase()) {
            return Err(AirgapCliError::InvalidInput(format!(
                "case-colliding policy repository entry `{path}`"
            )));
        }
    }
    let summary = OrgPolicySummary::from(verify_tree(&tree, input.trusted)?);
    let artifacts = tree
        .into_iter()
        .map(|(path, bytes)| AirgapArtifact {
            path: format!("{ORG_POLICY_PREFIX}{path}"),
            bytes,
        })
        .collect();
    Ok((artifacts, summary))
}

/// Verifies the repository an air-gap bundle carries; `None` when it carries none.
pub fn verify_embedded_org_policy(
    tree: &PolicyTree,
    trusted: &[TrustedKeyInfo],
) -> Result<Option<VerifiedOrgBundle>, AirgapCliError> {
    if tree.is_empty() {
        return Ok(None);
    }
    if trusted.is_empty() {
        return Err(AirgapCliError::InvalidInput(
            "the bundle carries an organisation policy; pin the organisation key with --org-trust-key to verify it"
                .into(),
        ));
    }
    verify_tree(tree, trusted).map(Some)
}

fn verify_tree(
    tree: &PolicyTree,
    trusted: &[TrustedKeyInfo],
) -> Result<VerifiedOrgBundle, AirgapCliError> {
    verify_org_bundle(tree, trusted).map_err(|e| AirgapCliError::InvalidInput(e.to_string()))
}

fn read_server_export(file: &Path) -> Result<PolicyTree, AirgapCliError> {
    let limits = PolicyReadLimits::from_embedded()?;
    let raw = read_bounded_regular(file, limits.max_file_bytes)
        .map_err(|e| io_err(file, &e.to_string()))?;
    let export: ServerExport = serde_json::from_slice(&raw)
        .map_err(|e| AirgapCliError::InvalidInput(format!("{}: {e}", file.display())))?;
    let mut tree = PolicyTree::new();
    let mut remaining_bytes = limits.max_total_bytes;
    for (path, text) in export.files {
        if tree.len() >= limits.max_files {
            return Err(AirgapCliError::InvalidInput(format!(
                "the policy repository has more than {} files",
                limits.max_files
            )));
        }
        let bytes = text.into_bytes();
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if len > limits.max_file_bytes || len > remaining_bytes {
            return Err(AirgapCliError::InvalidInput(format!(
                "`{path}` exceeds policy repository byte limit"
            )));
        }
        remaining_bytes = remaining_bytes.saturating_sub(len);
        tree.insert(path, bytes);
    }
    Ok(tree)
}

fn read_policy_dir(root: &Path) -> Result<PolicyTree, AirgapCliError> {
    validate_real_dir(root, "--policy-dir")?;
    let limits = PolicyReadLimits::from_embedded()?;
    let mut remaining_bytes = limits.max_total_bytes;
    let mut tree = PolicyTree::new();
    let mut pending = vec![(root.to_path_buf(), 0_usize)];
    while let Some((dir, depth)) = pending.pop() {
        let mut entries = fs::read_dir(&dir)
            .and_then(|iter| iter.collect::<Result<Vec<_>, _>>())
            .map_err(|e| io_err(&dir, &e.to_string()))?;
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|e| io_err(&path, &e.to_string()))?;
            if is_symlink_or_reparse(&meta) {
                return Err(io_err(
                    &path,
                    "symlinks and reparse points are not allowed in a policy repository",
                ));
            }
            if dir == root && meta.is_dir() && path.file_name().is_some_and(|name| name == VCS_DIR)
            {
                continue;
            }
            if meta.is_dir() {
                if depth >= MAX_POLICY_WALK_DEPTH {
                    return Err(AirgapCliError::InvalidInput(
                        "policy repository directory nesting exceeds limit".into(),
                    ));
                }
                pending.push((path, depth.saturating_add(1)));
                continue;
            }
            if !meta.is_file() {
                return Err(io_err(
                    &path,
                    "only regular files are allowed in a policy repository",
                ));
            }
            if tree.len() >= limits.max_files {
                return Err(AirgapCliError::InvalidInput(format!(
                    "the policy repository has more than {} files",
                    limits.max_files
                )));
            }
            let relative = path
                .strip_prefix(root)
                .map_err(|e| io_err(&path, &e.to_string()))?;
            let rel_str = relative.to_str().ok_or_else(|| {
                AirgapCliError::InvalidInput(format!(
                    "policy repository path `{}` is not valid UTF-8",
                    relative.display()
                ))
            })?;
            let rel = if cfg!(windows) {
                rel_str.replace('\\', "/")
            } else {
                rel_str.to_owned()
            };
            validate_archive_rel_path(&format!("{ORG_POLICY_PREFIX}{rel}"))
                .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
            let meta_len = meta.len();
            if meta_len > limits.max_file_bytes || meta_len > remaining_bytes {
                return Err(AirgapCliError::InvalidInput(format!(
                    "`{rel}` exceeds policy repository byte limit"
                )));
            }
            let bound = limits.max_file_bytes.min(remaining_bytes);
            let bytes =
                read_bounded_regular(&path, bound).map_err(|e| io_err(&path, &e.to_string()))?;
            let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            remaining_bytes = remaining_bytes.checked_sub(actual_len).ok_or_else(|| {
                AirgapCliError::InvalidInput(format!(
                    "the policy repository exceeds {} bytes",
                    limits.max_total_bytes
                ))
            })?;
            tree.insert(rel, bytes);
        }
    }
    Ok(tree)
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}

/// Writes the request body that imports a verified policy next to the extracted files.
pub fn write_import_request(
    extract_dir: &Path,
    policy: &EmbeddedOrgPolicy,
) -> Result<PathBuf, AirgapCliError> {
    let path = extract_dir.join(IMPORT_REQUEST_FILE);
    atomic_write_bytes(&path, &policy.import_request, false)
        .map_err(|e| io_err(&path, &e.to_string()))?;
    Ok(path)
}

/// Reads how the policy a bundle carries differs from the one already running, given as a
/// repository the same organisation keys signed.
pub fn compare_with_baseline(
    policy: &mut EmbeddedOrgPolicy,
    baseline_dir: &Path,
    trusted: &[TrustedKeyInfo],
) -> Result<(), AirgapCliError> {
    let baseline = verify_tree(&read_policy_dir(baseline_dir)?, trusted)?;
    policy.summary.change = Some(classify_policy_change(&baseline.packs, &policy.packs));
    Ok(())
}
