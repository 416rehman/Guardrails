// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::verify_bytes;
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_POLICY_DENIED};
use grdr_model::{
    AuditEntry, Finding, PolicyPack, PolicyRule, SignatureStatus, SigningKeypairExt as _,
    TrustedKeyInfo, verify_pack,
};
use grdr_proto::common::{CollectionKind, ErrorClass};
use jiff::Timestamp;
use uuid::Uuid;

use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};
use crate::store::AppState;
use crate::store::kv::etag_mismatch;

use super::diff::{compute_effective_hash, is_reserved_base_pack, validate_candidate_rule};
use super::diff_classify::locked_rule_unchanged;
use super::types::{GitopsBinding, GitopsBundle};

pub(crate) const BUNDLE_SIGNING_DOMAIN: &str = "grdr.gitops.bundle.v1";

/// The fields a bundle signature covers: version, source repo and commit, and the pack hash.
pub(crate) fn bundle_signing_payload(bundle: &GitopsBundle) -> Vec<u8> {
    serde_json::to_vec(&(
        &bundle.schema,
        bundle.version,
        &bundle.repo_url,
        &bundle.commit,
        &bundle.effective_hash,
    ))
    .unwrap_or_default()
}

/// Accepts a bundle only when it is newer than the last reconciled one, comes from the bound
/// repository and carries a signature from one of the binding's configured signers.
pub(crate) fn verify_bundle_envelope(
    binding: &GitopsBinding,
    signers: &[TrustedKeyInfo],
    bundle: &GitopsBundle,
) -> Result<(), ApiError> {
    if bundle.repo_url != binding.repo_url || bundle.commit.trim().is_empty() {
        return Err(failed_precondition(
            "BUNDLE_BINDING_MISMATCH",
            "Bundle repository or commit does not match the GitOps binding.",
        ));
    }
    if bundle.version <= binding.bundle_version {
        return Err(failed_precondition(
            "BUNDLE_VERSION_STALE",
            "Bundle version is not newer than the last reconciled bundle.",
        ));
    }
    let signer = signers
        .iter()
        .find(|s| s.key_id == bundle.key_id)
        .ok_or_else(|| {
            untrusted_bundle("Bundle signer is not configured on the GitOps binding.")
        })?;
    verify_bytes(
        &signer.public_key_b64,
        BUNDLE_SIGNING_DOMAIN,
        &bundle_signing_payload(bundle),
        &bundle.signature_b64,
    )
    .map_err(|_| untrusted_bundle("Bundle signature failed verification."))
}

fn untrusted_bundle(message: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::PermissionDenied,
        grdr_code: CODE_POLICY_DENIED.into(),
        reason: "UNTRUSTED_BUNDLE_SIGNATURE".into(),
        class: ErrorClass::Permission,
        message: message.into(),
        fix: "Sign the bundle with a key configured on the GitOps binding.".into(),
        metadata: BTreeMap::new(),
    })
}

pub(crate) fn verify_reconcile_packs(
    current_packs: &[PolicyPack],
    incoming_packs: &[PolicyPack],
    trusted_keys: &[TrustedKeyInfo],
) -> Result<(), ApiError> {
    let incoming_by_id: BTreeMap<&str, &PolicyPack> =
        incoming_packs.iter().map(|p| (p.id.as_str(), p)).collect();
    for pack in incoming_packs {
        if is_reserved_base_pack(&pack.id) {
            return Err(invalid_arg(
                "RESERVED_PACK_ID",
                "Bundle cannot target reserved `grdr.base` pack.",
            ));
        }
        if verify_pack(pack, trusted_keys) != SignatureStatus::Verified {
            return Err(ApiError::new(ApiErrorInner {
                code: ConnectCode::PermissionDenied,
                grdr_code: CODE_POLICY_DENIED.into(),
                reason: "UNTRUSTED_BUNDLE_SIGNATURE".into(),
                class: ErrorClass::Permission,
                message: format!(
                    "PolicyPack `{}` failed Ed25519 signature verification.",
                    pack.id
                ),
                fix: "Reconcile a bundle whose packs are signed by a configured signer.".into(),
                metadata: BTreeMap::new(),
            }));
        }
        for rule in &pack.rules {
            if let Err(msg) = validate_candidate_rule(&pack.id, rule) {
                return Err(invalid_arg(
                    "BUNDLE_LINT_FAILED",
                    &format!("{}: {msg}", rule.id),
                ));
            }
        }
    }
    for current in current_packs {
        let locked_rules: Vec<&PolicyRule> = current.rules.iter().filter(|r| r.locked).collect();
        if locked_rules.is_empty() {
            continue;
        }
        let Some(next_pack) = incoming_by_id.get(current.id.as_str()) else {
            return Err(failed_precondition(
                "LOCKED_PACK_MISSING",
                &format!("Locked baseline pack `{}` cannot be removed.", current.id),
            ));
        };
        let next_rules: BTreeMap<&str, &PolicyRule> =
            next_pack.rules.iter().map(|r| (r.id.as_str(), r)).collect();
        for locked in locked_rules {
            let Some(next_rule) = next_rules.get(locked.id.as_str()) else {
                return Err(failed_precondition(
                    "RULE_LOCKED",
                    &format!(
                        "Locked rule `{}` cannot be removed by reconcile.",
                        locked.id
                    ),
                ));
            };
            if !locked_rule_unchanged(locked, next_rule) {
                return Err(failed_precondition(
                    "RULE_LOCKED",
                    &format!(
                        "Locked rule `{}` cannot be modified by reconcile.",
                        locked.id
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Replaces the policy packs when they still hash to `expected_before`, signs them, and writes
/// packs, finding and audit entry to the durable store. In-memory state is restored when the
/// write fails, so memory and storage never disagree.
pub async fn apply_packs_to_store(
    app_state: &AppState,
    mut next_packs: Vec<PolicyPack>,
    expected_before: Option<&str>,
    actor: &str,
    summary: &str,
    drift_finding: Option<Finding>,
) -> Result<(), ApiError> {
    for pack in &mut next_packs {
        app_state.signing_key.sign_pack(pack).map_err(|e| {
            ApiError::from_coded(grdr_model::CodedError::new(
                grdr_model::error::CODE_STORE_IO,
                format!("Signing policy pack `{}` failed: {e}", pack.id),
                "Check the server signing key and retry.",
            ))
        })?;
    }
    let mut store = app_state.inner.write().await;
    if let Some(expected) = expected_before
        && compute_effective_hash(&store.packs)? != expected
    {
        return Err(etag_mismatch(
            "Policy packs changed since this change was checked; re-check and apply again.",
        ));
    }
    let previous_packs = std::mem::replace(&mut store.packs, next_packs);
    let previous_findings = store.findings.clone();
    let previous_audit = store.audit.clone();
    if let Some(finding) = drift_finding {
        store.findings.insert(0, finding);
    }
    store.audit.insert(
        0,
        AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: Timestamp::now(),
            kind: "policy.gitops.applied".into(),
            actor: actor.to_owned(),
            summary: summary.to_owned(),
            target: "policy".into(),
        },
    );
    if let Err(err) = app_state.persist_store(&store) {
        store.packs = previous_packs;
        store.findings = previous_findings;
        store.audit = previous_audit;
        return Err(ApiError::from_coded(err));
    }
    drop(store);
    app_state.bump_revision(CollectionKind::Packs);
    app_state.bump_revision(CollectionKind::AuditEvents);
    app_state.bump_revision(CollectionKind::Findings);
    Ok(())
}

/// Appends one audit entry and writes it durably; the in-memory list is restored on failure.
pub async fn append_audit_entry(
    app_state: &AppState,
    actor: &str,
    kind: &str,
    summary: &str,
) -> Result<(), ApiError> {
    let mut store = app_state.inner.write().await;
    let previous = store.audit.clone();
    store.audit.insert(
        0,
        AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: Timestamp::now(),
            kind: kind.to_owned(),
            actor: actor.to_owned(),
            summary: summary.to_owned(),
            target: "policy".into(),
        },
    );
    if let Err(err) = app_state.persist_store(&store) {
        store.audit = previous;
        return Err(ApiError::from_coded(err));
    }
    drop(store);
    app_state.bump_revision(CollectionKind::AuditEvents);
    Ok(())
}

pub(crate) fn not_found_change(id: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::NotFound,
        grdr_code: CODE_NOT_FOUND.into(),
        reason: "POLICY_CHANGE_NOT_FOUND".into(),
        class: ErrorClass::NotFound,
        message: format!("PolicyChange `{id}` does not exist."),
        fix: "Verify policy change identifier.".into(),
        metadata: BTreeMap::new(),
    })
}

pub(crate) fn failed_precondition(reason: &str, message: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::FailedPrecondition,
        grdr_code: CODE_CONFLICT.into(),
        reason: reason.into(),
        class: ErrorClass::Conflict,
        message: message.into(),
        fix: "Satisfy precondition before retrying.".into(),
        metadata: BTreeMap::new(),
    })
}

pub(crate) fn invalid_arg(reason: &str, message: &str) -> ApiError {
    ApiError::invalid_argument(
        CODE_INVALID_INPUT,
        reason,
        message,
        "Check request fields and try again.",
    )
}
