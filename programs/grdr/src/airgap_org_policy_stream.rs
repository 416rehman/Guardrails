// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Bounded streaming reader for `org-policy/` members inside an air-gap bundle.

use std::collections::BTreeSet;
use std::io::Read as _;

use grdr_core::policy::PolicyTree;
use grdr_schema::limits::load_embedded_limits;

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_org_policy::ORG_POLICY_PREFIX;
use crate::airgap_stream::{BundleSource, MemberReader, MemberSink, replay_members};
use crate::airgap_verify::{ParsedTarBundle, allowed_non_artifact_paths};
use crate::tar_archive::validate_archive_rel_path;

const ORG_POLICY_DIR: &str = "org-policy";
const BYTES_PER_MIB: u64 = 1_048_576;

#[derive(Debug, Clone, Copy)]
pub(super) struct PolicyReadLimits {
    pub(super) max_files: usize,
    pub(super) max_file_bytes: u64,
    pub(super) max_total_bytes: u64,
}

impl PolicyReadLimits {
    pub(super) fn from_embedded() -> Result<Self, AirgapCliError> {
        let limits =
            load_embedded_limits().map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
        Ok(Self {
            max_files: limits.airgap.max_pack_files,
            max_file_bytes: limits.airgap.max_asset_file_bytes,
            max_total_bytes: u64::from(limits.packs.max_pack_bundle_mb)
                .saturating_mul(BYTES_PER_MIB),
        })
    }
}

/// Streams only `org-policy/` members from a parsed bundle, bounded by `airgap.max_pack_files`,
/// `airgap.max_asset_file_bytes`, and `packs.max_pack_bundle_mb`. Rejects case-aliased prefixes
/// and verifies each member against its scanned digest before accepting its bytes.
pub fn read_embedded_org_policy(parsed: &ParsedTarBundle) -> Result<PolicyTree, AirgapCliError> {
    let limits = PolicyReadLimits::from_embedded()?;
    read_embedded_org_policy_with_limits(parsed, limits)
}

fn is_org_policy_alias(path: &str) -> bool {
    path.split('/')
        .next()
        .is_some_and(|seg| seg.eq_ignore_ascii_case(ORG_POLICY_DIR))
}

fn precheck_org_policy_artifacts(
    parsed: &ParsedTarBundle,
    limits: PolicyReadLimits,
) -> Result<usize, AirgapCliError> {
    let mut matched = 0_usize;
    let mut total_bytes = 0_u64;
    let mut seen = BTreeSet::new();
    for artifact in &parsed.artifacts {
        if !is_org_policy_alias(&artifact.path) {
            continue;
        }
        let Some(rel) = artifact.path.strip_prefix(ORG_POLICY_PREFIX) else {
            return Err(AirgapCliError::InvalidInput(format!(
                "non-canonical organisation policy path `{}` in bundle",
                artifact.path
            )));
        };
        if rel.is_empty() {
            return Err(AirgapCliError::InvalidInput(
                "empty path under org-policy/ in bundle".into(),
            ));
        }
        if !seen.insert(rel) {
            return Err(AirgapCliError::InvalidInput(format!(
                "duplicate policy repository entry `{rel}`"
            )));
        }
        if matched >= limits.max_files {
            return Err(AirgapCliError::InvalidInput(format!(
                "the policy repository has more than {} files",
                limits.max_files
            )));
        }
        if artifact.length > limits.max_file_bytes {
            return Err(AirgapCliError::InvalidInput(format!(
                "`{}` exceeds {} bytes",
                artifact.path, limits.max_file_bytes
            )));
        }
        total_bytes = total_bytes.checked_add(artifact.length).ok_or_else(|| {
            AirgapCliError::InvalidInput(format!(
                "the policy repository exceeds {} bytes",
                limits.max_total_bytes
            ))
        })?;
        if total_bytes > limits.max_total_bytes {
            return Err(AirgapCliError::InvalidInput(format!(
                "the policy repository exceeds {} bytes",
                limits.max_total_bytes
            )));
        }
        matched = matched.saturating_add(1);
    }
    Ok(matched)
}

pub(super) fn read_embedded_org_policy_with_limits(
    parsed: &ParsedTarBundle,
    limits: PolicyReadLimits,
) -> Result<PolicyTree, AirgapCliError> {
    if precheck_org_policy_artifacts(parsed, limits)? == 0 {
        return Ok(PolicyTree::new());
    }
    let mut sink = OrgPolicySink::new(&parsed.source, limits);
    let allowed_extra = allowed_non_artifact_paths(&parsed.manifest_sha256);
    replay_members(&parsed.source, &parsed.artifacts, &allowed_extra, &mut sink)?;
    Ok(sink.tree)
}

pub(super) struct OrgPolicySink<'a> {
    source: &'a BundleSource,
    tree: PolicyTree,
    limits: PolicyReadLimits,
    total_bytes: u64,
}

impl<'a> OrgPolicySink<'a> {
    pub(super) fn new(source: &'a BundleSource, limits: PolicyReadLimits) -> Self {
        Self {
            source,
            tree: PolicyTree::new(),
            limits,
            total_bytes: 0,
        }
    }
}

impl MemberSink for OrgPolicySink<'_> {
    fn wants(&self, path: &str) -> bool {
        is_org_policy_alias(path)
    }

    fn accept(&mut self, member: &mut MemberReader<'_>) -> Result<(), AirgapCliError> {
        let member_path = member.path().to_owned();
        validate_archive_rel_path(&member_path)
            .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
        let Some(rel) = member_path.strip_prefix(ORG_POLICY_PREFIX) else {
            return Err(AirgapCliError::InvalidInput(format!(
                "non-canonical organisation policy path `{member_path}` in bundle"
            )));
        };
        if rel.is_empty() {
            return Err(AirgapCliError::InvalidInput(
                "empty path under org-policy/ in bundle".into(),
            ));
        }
        if self.tree.len() >= self.limits.max_files {
            return Err(AirgapCliError::InvalidInput(format!(
                "the policy repository has more than {} files",
                self.limits.max_files
            )));
        }
        let expected_len = member.expected().length;
        let remaining = self.limits.max_total_bytes.saturating_sub(self.total_bytes);
        if expected_len > self.limits.max_file_bytes || expected_len > remaining {
            return Err(AirgapCliError::InvalidInput(format!(
                "`{member_path}` exceeds policy repository byte limit"
            )));
        }
        let mut bytes = Vec::new();
        member
            .take(expected_len.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| self.source.read_error(e))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != expected_len {
            return Err(AirgapCliError::InvalidInput(format!(
                "`{member_path}` length changed while reading policy repository"
            )));
        }
        member.verify_complete()?;
        if self.tree.contains_key(rel) {
            return Err(AirgapCliError::InvalidInput(format!(
                "duplicate policy repository entry `{rel}`"
            )));
        }
        self.total_bytes = self.total_bytes.checked_add(expected_len).ok_or_else(|| {
            AirgapCliError::InvalidInput(format!(
                "the policy repository exceeds {} bytes",
                self.limits.max_total_bytes
            ))
        })?;
        self.tree.insert(rel.to_owned(), bytes);
        Ok(())
    }
}
