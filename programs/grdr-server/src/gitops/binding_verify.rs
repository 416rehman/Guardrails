// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use grdr_crypto::verify_bytes;
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_POLICY_DENIED};
use grdr_model::{
    Finding, FindingClass, FindingLifecycle, FindingSeverity, PolicyAuditSource, PolicyPack,
    PolicyRule, SignatureStatus, TrustedKeyInfo, verify_pack,
};
use grdr_proto::common::{CollectionKind, ErrorClass};
use jiff::Timestamp;
use uuid::Uuid;

use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};
use crate::store::RuleAuthor;
use crate::store::kv::etag_mismatch;
use crate::store::policy_ops::policy_subject_required;
use crate::store::{AppState, OperatorAuditRecord};

use super::audit::PolicyApplyAudit;
use super::diff::{compute_effective_hash, is_reserved_base_pack, validate_candidate_rule};
use super::diff_classify::locked_rule_unchanged;
use super::types::{GitopsBinding, GitopsBundle};

pub(crate) const BUNDLE_SIGNING_DOMAIN: &str = "grdr.gitops.bundle.v1";

/// The tenant audit actor for a policy change made from the operator plane. It names the
/// plane, never an operator, so tenant audit carries no operator identity.
pub const OPERATOR_GITOPS_ACTOR: &str = "operator:gitops";

/// Who changed the policy packs, and what each audit log records about it.
#[derive(Debug, Clone, Copy)]
pub enum PackChange<'a> {
    /// A console PolicyChange: tenant audit entries naming the proposer, author, and approver.
    Console {
        org_id: &'a str,
        actor: &'a str,
        author: &'a str,
        author_sponsor: Option<&'a str>,
        approver: Option<&'a str>,
        source: PolicyAuditSource,
        source_ref: Option<&'a str>,
        change_id: &'a str,
        summary: &'a str,
    },
    /// An operator GitOps change: the operator ledger names the operators; the tenant audit
    /// names only `OPERATOR_GITOPS_ACTOR` and records rule diffs with no operator identity.
    /// An EditAnyway `bypass` also raises a drift Finding.
    Operator {
        operators: &'a str,
        source: PolicyAuditSource,
        source_ref: Option<&'a str>,
        change_id: &'a str,
        operator_summary: &'a str,
        tenant_summary: &'a str,
        bypass: bool,
    },
}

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
    let missing: Vec<&str> = [("repoUrl", &bundle.repo_url), ("commit", &bundle.commit)]
        .into_iter()
        .filter(|(_, value)| value.trim().is_empty())
        .map(|(field, _)| field)
        .collect();
    if !missing.is_empty() {
        return Err(failed_precondition(
            "BUNDLE_SOURCE_MISSING",
            &format!(
                "The bundle does not name its {}. The Console export leaves them empty: the pipeline that signs the bundle sets the bound repository and the commit it built from.",
                missing.join(" and ")
            ),
        ));
    }
    if bundle.repo_url != binding.repo_url {
        return Err(failed_precondition(
            "BUNDLE_BINDING_MISMATCH",
            "Bundle repository does not match the GitOps binding.",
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

/// Replaces the policy packs when they still hash to `expected_before`, signs them, and records
/// the change atomically alongside audit entries and optional drift finding. An operator change
/// is written to the operator ledger first (write-ahead); if the tenant write then fails, memory
/// is restored and the ledger gets an abort entry, so disk, memory, and both audit logs agree.
pub async fn apply_packs_to_store(
    app_state: &AppState,
    mut next_packs: Vec<PolicyPack>,
    expected_before: Option<&str>,
    change: PackChange<'_>,
) -> Result<(), ApiError> {
    match &change {
        PackChange::Console { actor, .. } if actor.trim().is_empty() => {
            return Err(policy_subject_required().into());
        }
        PackChange::Operator { operators, .. } if operators.trim().is_empty() => {
            return Err(policy_subject_required().into());
        }
        _ => {}
    }
    let mut store = app_state.inner.write().await;
    let console_org = match &change {
        PackChange::Console { org_id, .. } => Some((*org_id).to_owned()),
        PackChange::Operator { .. } => None,
    };
    let before_packs = match console_org.as_deref() {
        Some(org_id) => store.packs_for(org_id).to_vec(),
        None => store.packs.clone(),
    };
    let before = compute_effective_hash(&before_packs)?;
    if let Some(expected) = expected_before
        && before != expected
    {
        return Err(etag_mismatch(
            "Policy packs changed since this change was checked; re-check and apply again.",
        ));
    }
    for pack in &mut next_packs {
        app_state.sign_published_pack(pack)?;
    }
    let audit_spec = match &change {
        PackChange::Console {
            org_id,
            actor,
            approver,
            source,
            source_ref,
            change_id,
            summary,
            ..
        } => PolicyApplyAudit {
            org_id: Some(org_id),
            actor,
            approver: *approver,
            source: *source,
            source_ref: *source_ref,
            change_id,
            summary,
        },
        PackChange::Operator {
            source,
            source_ref,
            change_id,
            tenant_summary,
            ..
        } => PolicyApplyAudit {
            org_id: None,
            actor: OPERATOR_GITOPS_ACTOR,
            approver: None,
            source: *source,
            source_ref: *source_ref,
            change_id,
            summary: tenant_summary,
        },
    };
    let mut entries = audit_spec.entries(&before_packs, &next_packs)?;
    if entries.is_empty() {
        entries.push(audit_spec.fallback_entry("policy"));
    }
    let removed_pack_ids: Vec<String> = before_packs
        .iter()
        .filter(|old| !next_packs.iter().any(|pack| pack.id == old.id))
        .map(|pack| pack.id.clone())
        .collect();
    let removed_pack_refs: Vec<&str> = removed_pack_ids.iter().map(String::as_str).collect();
    let after = compute_effective_hash(&next_packs)?;
    let intent = match &change {
        PackChange::Operator {
            operators,
            operator_summary,
            ..
        } => Some(
            app_state
                .record_operator_audit(
                    operators,
                    "policy.gitops.applied",
                    operator_summary,
                    "policy",
                )
                .await
                .map_err(ApiError::from_coded)?,
        ),
        PackChange::Console { .. } => None,
    };
    let drift = matches!(change, PackChange::Operator { bypass: true, .. });
    let maybe_finding = drift.then(|| drift_finding(&after));
    let previous_authors = store.rule_authors.clone();
    update_rule_authors_from_pack_change(
        &before_packs,
        &next_packs,
        console_org.is_none(),
        &change,
        &mut store.rule_authors,
    );
    let previous_audit = store.audit.clone();
    let previous_findings = drift.then(|| store.findings.clone());
    let prev_rule_hits = store.rule_hits_by_org.clone();
    store.audit.splice(..0, entries);
    crate::store::device_audit::keep_within_budgets(&mut store.audit);
    if let Some(finding) = &maybe_finding {
        store.findings.insert(0, finding.clone());
    }
    let persisted = if let Some(org_id) = console_org.as_deref() {
        let prev_by_org = store.packs_by_org.clone();
        *store.org_packs_mut(org_id) = next_packs;
        store.prune_stale_rule_hits_for(org_id);
        let res = store.bind_organisation(app_state.org_id()).and_then(|()| {
            app_state.persist_org_policy_audit(
                &store.packs_by_org,
                Some(&store.rule_hits_by_org),
                Some(&store.rule_authors),
                &store.audit,
                maybe_finding.as_ref(),
            )
        });
        if res.is_err() {
            store.packs_by_org = prev_by_org;
        }
        res
    } else {
        let previous_packs = std::mem::replace(&mut store.packs, next_packs);
        let prev_by_org = std::mem::take(&mut store.packs_by_org);
        store.prune_all_stale_rule_hits();
        let res = store.bind_organisation(app_state.org_id()).and_then(|()| {
            app_state.persist_policy_audit(
                &store.packs,
                &removed_pack_refs,
                crate::store::PolicyAuditKv {
                    packs_by_org: Some(&store.packs_by_org),
                    rule_hits_by_org: Some(&store.rule_hits_by_org),
                    rule_authors: Some(&store.rule_authors),
                },
                &store.audit,
                maybe_finding.as_ref(),
            )
        });
        if res.is_err() {
            store.packs = previous_packs;
            store.packs_by_org = prev_by_org;
        }
        res
    };
    if let Err(err) = persisted {
        store.rule_authors = previous_authors;
        store.rule_hits_by_org = prev_rule_hits;
        store.audit = previous_audit;
        if let Some(findings) = previous_findings {
            store.findings = findings;
        }
        drop(store);
        if let Some(intent) = intent {
            app_state.record_operator_abort(&intent).await;
        }
        return Err(ApiError::from_coded(err));
    }
    app_state.observe_live_feed(&store);
    drop(store);
    app_state.bump_revision(CollectionKind::Packs);
    app_state.bump_revision(CollectionKind::AuditEvents);
    if drift {
        app_state.bump_revision(CollectionKind::Findings);
    }
    Ok(())
}

fn update_rule_authors_from_pack_change(
    previous_packs: &[PolicyPack],
    next_packs: &[PolicyPack],
    global_replace: bool,
    change: &PackChange<'_>,
    rule_authors: &mut BTreeMap<String, RuleAuthor>,
) {
    let prev_rules: BTreeMap<&str, &PolicyRule> = previous_packs
        .iter()
        .flat_map(|p| p.rules.iter())
        .map(|r| (r.id.as_str(), r))
        .collect();
    let next_ids: BTreeSet<&str> = next_packs
        .iter()
        .flat_map(|p| p.rules.iter())
        .map(|r| r.id.as_str())
        .collect();
    if global_replace {
        rule_authors.retain(|id, _| next_ids.contains(id.as_str()));
    } else {
        for id in prev_rules.keys() {
            if !next_ids.contains(id) {
                rule_authors.remove(*id);
            }
        }
    }
    let PackChange::Console {
        author,
        author_sponsor,
        ..
    } = change
    else {
        return;
    };
    for rule in next_packs.iter().flat_map(|p| p.rules.iter()) {
        if prev_rules.get(rule.id.as_str()) != Some(&rule) {
            rule_authors.insert(
                rule.id.clone(),
                RuleAuthor {
                    author: (*author).to_owned(),
                    author_sponsor: author_sponsor.map(str::to_owned),
                },
            );
        }
    }
}

/// A High tamper Finding for a two-operator EditAnyway bypass, so the tenant sees that its
/// enforced policy no longer matches the Git source.
fn drift_finding(effective_hash_after: &str) -> Finding {
    Finding {
        organisation: None,
        id: format!("fnd_{}", Uuid::now_v7().simple()),
        session_id: "gitops-drift".into(),
        device_id: "control-plane".into(),
        device_name: "gitops".into(),
        agent_name: "gitops".into(),
        class: FindingClass::Tamper,
        finding_class_other: None,
        severity: FindingSeverity::High,
        lifecycle: FindingLifecycle::Open,
        rule_id: None,
        title: "GitOps policy drift detected (EditAnyway)".into(),
        summary: "Policy packs were edited outside the GitOps source with two-operator approval."
            .into(),
        target: effective_hash_after.to_owned(),
        detected_at: Timestamp::now(),
    }
}

/// Appends one operator-realm audit entry to the operator ledger.
pub async fn append_operator_audit_entry(
    app_state: &AppState,
    actor: &str,
    kind: &str,
    summary: &str,
) -> Result<OperatorAuditRecord, ApiError> {
    app_state
        .record_operator_audit(actor, kind, summary, "gitops-binding")
        .await
        .map_err(ApiError::from_coded)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(repo_url: &str, commit: &str) -> GitopsBundle {
        GitopsBundle {
            schema: "grdr.gitops.bundle".into(),
            version: 2,
            repo_url: repo_url.into(),
            commit: commit.into(),
            effective_hash: String::new(),
            source_ref: String::new(),
            key_id: String::new(),
            signature_b64: String::new(),
            packs: Vec::new(),
        }
    }

    #[test]
    fn an_unfilled_console_export_is_refused_with_the_fields_it_lacks() {
        let binding = GitopsBinding {
            repo_url: "https://git.example/security-policy".into(),
            ..GitopsBinding::default()
        };
        let err = verify_bundle_envelope(&binding, &[], &bundle("", "")).unwrap_err();
        assert_eq!(err.reason(), "BUNDLE_SOURCE_MISSING");
        let debug = format!("{err:?}");
        assert!(debug.contains("repoUrl and commit"), "{debug}");
        assert!(!debug.contains("  "), "no stray whitespace: {debug}");

        let err = verify_bundle_envelope(
            &binding,
            &[],
            &bundle("https://git.example/other", "c0ffee"),
        )
        .unwrap_err();
        assert_eq!(err.reason(), "BUNDLE_BINDING_MISMATCH");
    }
}
