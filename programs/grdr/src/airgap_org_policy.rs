// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! An organisation's signed policy repository inside an air-gap bundle: read it from a directory
//! or a server export, check it against the organisation keys the operator pins, and carry it
//! under `org-policy/` so `grdr airgap verify --extract` writes the repository back out.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use grdr_core::policy::{
    PolicyDelta, PolicyTree, VerifiedOrgBundle, classify_policy_change, verify_org_bundle,
};
use grdr_model::{KeyPurpose, PolicyPack, TrustedKeyInfo};
use grdr_update::AirgapArtifact;
use serde::{Deserialize, Serialize};

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_policy::validate_real_dir;
use crate::airgap_limits::airgap_limits;
use crate::airgap_stream::{MemberReader, MemberSink, replay_members};
use crate::airgap_verify::ParsedTarBundle;
#[cfg(test)]
use crate::airgap_verify::load_parsed_tar_bundle;
use crate::fs_safe::{atomic_write_bytes, read_bounded_regular};

pub const ORG_POLICY_PREFIX: &str = "org-policy/";
const VCS_DIR: &str = ".git";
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

/// Streams only `org-policy/` members from a parsed bundle, bounded by `airgap.max_pack_files`
/// and `airgap.max_asset_file_bytes`, and verifies each member against its scanned digest.
pub fn read_embedded_org_policy(parsed: &ParsedTarBundle) -> Result<PolicyTree, AirgapCliError> {
    if !parsed
        .artifacts
        .iter()
        .any(|artifact| artifact.path.starts_with(ORG_POLICY_PREFIX))
    {
        return Ok(PolicyTree::new());
    }
    let limits = airgap_limits()?;
    let mut sink = OrgPolicySink {
        tree: PolicyTree::new(),
        max_files: limits.max_pack_files,
        max_file_bytes: limits.max_asset_file_bytes,
    };
    replay_members(&parsed.source, &parsed.artifacts, &mut sink)?;
    Ok(sink.tree)
}

struct OrgPolicySink {
    tree: PolicyTree,
    max_files: usize,
    max_file_bytes: u64,
}

impl MemberSink for OrgPolicySink {
    fn wants(&self, path: &str) -> bool {
        path.starts_with(ORG_POLICY_PREFIX)
    }

    fn accept(&mut self, member: &mut MemberReader<'_>) -> Result<(), AirgapCliError> {
        let member_path = member.path().to_owned();
        let Some(rel) = member_path.strip_prefix(ORG_POLICY_PREFIX) else {
            return Ok(());
        };
        if rel.is_empty() {
            return Err(AirgapCliError::InvalidInput(
                "empty path under org-policy/ in bundle".into(),
            ));
        }
        if self.tree.len() >= self.max_files {
            return Err(AirgapCliError::InvalidInput(format!(
                "the policy repository has more than {} files",
                self.max_files
            )));
        }
        let mut bytes = Vec::new();
        member
            .take(self.max_file_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| io_err(Path::new(&member_path), &e.to_string()))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > self.max_file_bytes {
            return Err(AirgapCliError::InvalidInput(format!(
                "`{member_path}` exceeds {} bytes",
                self.max_file_bytes
            )));
        }
        member.verify_complete()?;
        if self.tree.contains_key(rel) {
            return Err(AirgapCliError::InvalidInput(format!(
                "duplicate policy repository entry `{rel}`"
            )));
        }
        self.tree.insert(rel.to_owned(), bytes);
        Ok(())
    }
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
    let raw = read_bounded_regular(file, airgap_limits()?.max_asset_file_bytes)
        .map_err(|e| io_err(file, &e.to_string()))?;
    let export: ServerExport = serde_json::from_slice(&raw)
        .map_err(|e| AirgapCliError::InvalidInput(format!("{}: {e}", file.display())))?;
    Ok(export
        .files
        .into_iter()
        .map(|(path, text)| (path, text.into_bytes()))
        .collect())
}

fn read_policy_dir(root: &Path) -> Result<PolicyTree, AirgapCliError> {
    validate_real_dir(root, "--policy-dir")?;
    let limits = airgap_limits()?;
    let mut tree = PolicyTree::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let entries = fs::read_dir(&dir).map_err(|e| io_err(&dir, &e.to_string()))?;
        for entry in entries {
            let path = entry.map_err(|e| io_err(&dir, &e.to_string()))?.path();
            if path.file_name().is_some_and(|name| name == VCS_DIR) {
                continue;
            }
            let meta = fs::symlink_metadata(&path).map_err(|e| io_err(&path, &e.to_string()))?;
            if meta.file_type().is_symlink() {
                return Err(io_err(
                    &path,
                    "symlinks are not allowed in a policy repository",
                ));
            }
            if meta.is_dir() {
                pending.push(path);
                continue;
            }
            if tree.len() >= limits.max_pack_files {
                return Err(AirgapCliError::InvalidInput(format!(
                    "the policy repository has more than {} files",
                    limits.max_pack_files
                )));
            }
            let rel = path
                .strip_prefix(root)
                .map_err(|e| io_err(&path, &e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = read_bounded_regular(&path, limits.max_asset_file_bytes)
                .map_err(|e| io_err(&path, &e.to_string()))?;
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
