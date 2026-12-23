// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the console downloads and the event feed hold in common: the organisation's capture
//! and identity settings turned into the inputs of the `grdr-export` writers, and the two
//! download bodies. Records are written by `grdr-export`; nothing here maps a field.

use std::collections::{BTreeMap, BTreeSet};

use grdr_export::redaction::{RedactionPolicy, embedded_brand_identity};
use grdr_export::{
    ExportError, ExportPerson, ExportedAction, ExportedAudit, OcsfContext, OcsfSubject, map_ocsf,
    sanitize_native_record,
};
use grdr_model::enrolment::CaptureLevel;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{ActionAttempt, AuditEntry, CodedError, DecisionReceipt, IdentityMode, Incident};
use serde::Serialize;
use serde_json::Value;

use super::StoreData;
use super::device_admission::capture_level;
use super::device_audit::audit_belongs_to_org;
use super::identity_vault::{MASKED_EMAIL, OrgVaultKeys, org_vault_keys};
use super::surfaces_exports::{org_owns_device, org_owns_record, owns_unassigned};
use super::users::{DirectoryUserRecord, mask_attempts};

type AttemptKey<'a> = (&'a str, &'a str, &'a str);

#[derive(Debug, Serialize)]
#[serde(tag = "record_type", rename_all = "snake_case")]
enum AuditJsonlRecord<'a> {
    DecisionReceipt {
        receipt: &'a DecisionReceipt,
        attempt_summary: Option<&'a str>,
    },
    Incident {
        incident: &'a Incident,
    },
    AuditEntry {
        entry: &'a AuditEntry,
    },
}

/// How much agent-written text leaves for the organisation: a content digest where it records
/// structure, only a length where it records metadata alone. `data` is the whole store, since a
/// tenant's slice of it holds no compliance settings.
pub(crate) fn export_redaction(data: &StoreData, org_id: &str) -> RedactionPolicy {
    match capture_level(data, org_id) {
        CaptureLevel::Metadata => RedactionPolicy::MetadataOnly,
        CaptureLevel::Structural => RedactionPolicy::StrictP8,
    }
}

pub(crate) fn ocsf_context(redaction: RedactionPolicy) -> OcsfContext<'static> {
    OcsfContext {
        brand: embedded_brand_identity(),
        product_version: env!("CARGO_PKG_VERSION"),
        redaction,
    }
}

/// The attempts as the organisation lets people be seen: the same masking the console applies
/// to attempts, then reduced to the person the writer is told about.
pub(crate) fn exported_actions(
    data: &StoreData,
    org_id: &str,
    attempts: &[&ActionAttempt],
) -> Result<Vec<ExportedAction>, CodedError> {
    let mut masked: Vec<ActionAttempt> = attempts.iter().map(|a| (*a).clone()).collect();
    mask_attempts(&mut masked, data, org_id)?;
    let mode = data.effective_privacy_for(org_id).identity_mode;
    Ok(masked
        .into_iter()
        .map(|attempt| {
            let person = person_of(&attempt, mode);
            ExportedAction::new(attempt, person)
        })
        .collect())
}

/// An audit entry with its actor and policy-change approver resolved under the organisation's
/// identity mode so raw admin identities never leave under `Pseudonymous`.
pub(crate) fn exported_audit(
    data: &StoreData,
    org_id: &str,
    entry: &AuditEntry,
) -> Result<ExportedAudit, CodedError> {
    let vault_keys = (data.effective_privacy_for(org_id).identity_mode
        == IdentityMode::Pseudonymous)
        .then(|| org_vault_keys(data, org_id))
        .transpose()?;
    let actor = resolve_identity(data, vault_keys.as_ref(), &entry.actor);
    let approver = entry
        .policy_change
        .as_deref()
        .and_then(|c| c.approver.as_deref())
        .map_or(ExportPerson::Unattributed, |id| {
            resolve_identity(data, vault_keys.as_ref(), id)
        });
    Ok(ExportedAudit::new(entry.clone(), actor, approver))
}

pub(crate) fn attempt_key(attempt: &ActionAttempt) -> AttemptKey<'_> {
    (&attempt.device_id, &attempt.session_id, &attempt.id)
}

pub(crate) fn receipt_key(receipt: &DecisionReceipt) -> AttemptKey<'_> {
    (&receipt.device_id, &receipt.session_id, &receipt.attempt_id)
}

pub(crate) fn export_failure(err: ExportError) -> CodedError {
    CodedError::new(
        CODE_INVALID_INPUT,
        err.to_string(),
        "Check the destination's sink kind and the mapping manifests.",
    )
}

/// Directory records attributable to `org`: users on `org`'s devices, attempts, or audit
/// actors/approvers, excluding any user referenced by another organisation.
pub(crate) fn scope_user_directory(
    data: &StoreData,
    org: &str,
    local: bool,
) -> Vec<DirectoryUserRecord> {
    let allow_unassigned = owns_unassigned(org, local);
    let mut owned_ids: BTreeSet<&str> = BTreeSet::new();
    let mut owned_lower: BTreeSet<String> = BTreeSet::new();
    let mut foreign_ids: BTreeSet<&str> = BTreeSet::new();
    let mut foreign_lower: BTreeSet<String> = BTreeSet::new();
    fn record_ref<'a>(
        owned: bool,
        raw: &'a str,
        owned_ids: &mut BTreeSet<&'a str>,
        owned_lower: &mut BTreeSet<String>,
        foreign_ids: &mut BTreeSet<&'a str>,
        foreign_lower: &mut BTreeSet<String>,
    ) {
        if raw.is_empty() || raw.eq_ignore_ascii_case(MASKED_EMAIL) {
            return;
        }
        if owned {
            owned_ids.insert(raw);
            owned_lower.insert(raw.to_ascii_lowercase());
        } else {
            foreign_ids.insert(raw);
            foreign_lower.insert(raw.to_ascii_lowercase());
        }
    }
    for device in &data.devices {
        if let Some(uid) = device.user_id.as_deref() {
            record_ref(
                org_owns_device(data, org, &device.id, local),
                uid,
                &mut owned_ids,
                &mut owned_lower,
                &mut foreign_ids,
                &mut foreign_lower,
            );
        }
    }
    for attempt in &data.attempts {
        if let Some(uid) = attempt.user_id.as_deref() {
            record_ref(
                org_owns_record(data, org, &attempt.session_id, &attempt.device_id, local),
                uid,
                &mut owned_ids,
                &mut owned_lower,
                &mut foreign_ids,
                &mut foreign_lower,
            );
        }
    }
    for entry in &data.audit {
        let owned = audit_belongs_to_org(entry, org);
        record_ref(
            owned,
            &entry.actor,
            &mut owned_ids,
            &mut owned_lower,
            &mut foreign_ids,
            &mut foreign_lower,
        );
        if let Some(approver) = entry
            .policy_change
            .as_deref()
            .and_then(|c| c.approver.as_deref())
        {
            record_ref(
                owned,
                approver,
                &mut owned_ids,
                &mut owned_lower,
                &mut foreign_ids,
                &mut foreign_lower,
            );
        }
    }
    data.user_directory
        .iter()
        .filter(|u| {
            let email_lower = u.email.to_ascii_lowercase();
            let match_email = !u.email.eq_ignore_ascii_case(MASKED_EMAIL);
            let is_foreign = foreign_ids.contains(u.id.as_str())
                || (match_email && foreign_lower.contains(&email_lower));
            let is_owned = owned_ids.contains(u.id.as_str())
                || (match_email && owned_lower.contains(&email_lower));
            !is_foreign && (is_owned || allow_unassigned)
        })
        .cloned()
        .collect()
}

/// Every record of `owned` as an OCSF event: each attempt with its decisions, the decisions
/// whose attempt is gone, the Findings and the audit entries.
pub(crate) fn ocsf_events(
    owned: &StoreData,
    audit: &[AuditEntry],
    org_id: &str,
    redaction: RedactionPolicy,
) -> Result<Vec<Value>, CodedError> {
    let ctx = ocsf_context(redaction);
    let mut receipts: BTreeMap<AttemptKey<'_>, Vec<(usize, &DecisionReceipt)>> = BTreeMap::new();
    for (idx, receipt) in owned.receipts.iter().enumerate() {
        receipts
            .entry(receipt_key(receipt))
            .or_default()
            .push((idx, receipt));
    }
    let attempts: Vec<&ActionAttempt> = owned.attempts.iter().collect();
    let actions = exported_actions(owned, org_id, &attempts)?;
    let exported_audits: Vec<ExportedAudit> = audit
        .iter()
        .map(|entry| exported_audit(owned, org_id, entry))
        .collect::<Result<Vec<_>, _>>()?;

    let mut subjects = Vec::new();
    let mut matched: BTreeSet<usize> = BTreeSet::new();
    for (attempt, action) in owned.attempts.iter().zip(&actions) {
        if let Some(group) = receipts.get(&attempt_key(attempt)) {
            for &(idx, receipt) in group {
                matched.insert(idx);
                subjects.push(OcsfSubject::Action {
                    action,
                    receipt: Some(receipt),
                });
            }
        } else {
            subjects.push(OcsfSubject::Action {
                action,
                receipt: None,
            });
        }
    }
    subjects.extend(
        owned
            .receipts
            .iter()
            .enumerate()
            .filter(|(idx, _)| !matched.contains(idx))
            .map(|(_, receipt)| OcsfSubject::Decision(receipt)),
    );
    subjects.extend(owned.findings.iter().map(OcsfSubject::Finding));
    subjects.extend(exported_audits.iter().map(OcsfSubject::Audit));
    subjects
        .iter()
        .map(|subject| map_ocsf(subject, &ctx).map_err(export_failure))
        .collect()
}

/// The decisions, incidents and audit entries of `owned` as one JSON record per line.
pub(crate) fn audit_jsonl(
    owned: &StoreData,
    incidents: &[Incident],
    audit: &[AuditEntry],
    org_id: &str,
    redaction: RedactionPolicy,
) -> Result<String, CodedError> {
    let summaries: BTreeMap<AttemptKey<'_>, &str> = owned
        .attempts
        .iter()
        .map(|attempt| (attempt_key(attempt), attempt.summary.as_str()))
        .collect();
    let masked_audits: Vec<AuditEntry> = audit
        .iter()
        .map(|entry| Ok(exported_audit(owned, org_id, entry)?.masked_entry()))
        .collect::<Result<Vec<_>, CodedError>>()?;
    let records = owned
        .receipts
        .iter()
        .map(|receipt| AuditJsonlRecord::DecisionReceipt {
            receipt,
            attempt_summary: summaries.get(&receipt_key(receipt)).copied(),
        })
        .chain(
            incidents
                .iter()
                .map(|incident| AuditJsonlRecord::Incident { incident }),
        )
        .chain(
            masked_audits
                .iter()
                .map(|entry| AuditJsonlRecord::AuditEntry { entry }),
        );

    let mut body = String::new();
    for record in records {
        let mut value = serde_json::to_value(&record)
            .map_err(|e| export_failure(ExportError::Serialization(e.to_string())))?;
        sanitize_native_record(&mut value, redaction).map_err(export_failure)?;
        body.push_str(&value.to_string());
        body.push('\n');
    }
    Ok(body)
}

fn person_of(attempt: &ActionAttempt, mode: IdentityMode) -> ExportPerson {
    let (id, display) = (attempt.user_id.clone(), attempt.user_display.clone());
    match (mode, id, display) {
        (IdentityMode::Pseudonymous, _, Some(pseudonym)) => ExportPerson::Pseudonym { pseudonym },
        (IdentityMode::Named, Some(uid), name) => ExportPerson::Named { uid, name },
        (IdentityMode::Named, None, Some(name)) => ExportPerson::Named {
            uid: name,
            name: None,
        },
        (_, _, None) => ExportPerson::Unattributed,
    }
}

fn resolve_identity(data: &StoreData, keys: Option<&OrgVaultKeys>, raw: &str) -> ExportPerson {
    if raw.is_empty() {
        return ExportPerson::Unattributed;
    }
    if matches!(raw, "system" | super::SERVER_ACTOR) {
        return ExportPerson::Named {
            uid: raw.to_owned(),
            name: None,
        };
    }
    let Some(vault) = keys else {
        return ExportPerson::Named {
            uid: raw.to_owned(),
            name: None,
        };
    };
    let matched_id = data
        .user_directory
        .iter()
        .find(|u| {
            u.id == raw
                || (!u.email.eq_ignore_ascii_case(MASKED_EMAIL)
                    && u.email.eq_ignore_ascii_case(raw))
        })
        .map(|u| u.id.as_str());
    ExportPerson::Pseudonym {
        pseudonym: vault.pseudonym_for(matched_id.unwrap_or(raw)),
    }
}
