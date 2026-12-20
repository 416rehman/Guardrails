// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the console downloads and the event feed hold in common: the organisation's capture
//! and identity settings turned into the inputs of the `grdr-export` writers, and the two
//! download bodies. Records are written by `grdr-export`; nothing here maps a field.

use std::collections::{BTreeMap, BTreeSet};

use grdr_export::redaction::{RedactionPolicy, embedded_brand_identity};
use grdr_export::{
    ExportError, ExportPerson, ExportedAction, OcsfContext, OcsfSubject, map_ocsf,
    sanitize_native_record,
};
use grdr_model::enrolment::CaptureLevel;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{ActionAttempt, AuditEntry, CodedError, DecisionReceipt, IdentityMode, Incident};
use serde::Serialize;
use serde_json::Value;

use super::StoreData;
use super::device_admission::capture_level;
use super::users::mask_attempts;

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
) -> Vec<ExportedAction> {
    let mut masked: Vec<ActionAttempt> = attempts.iter().map(|a| (*a).clone()).collect();
    mask_attempts(&mut masked, data, org_id);
    let mode = data.effective_privacy_for(org_id).identity_mode;
    masked
        .into_iter()
        .map(|attempt| {
            let person = person_of(&attempt, mode);
            ExportedAction::new(attempt, person)
        })
        .collect()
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

/// Every record of `owned` as an OCSF event: each attempt with its decision, the decisions
/// whose attempt is gone, the Findings and the audit entries.
pub(crate) fn ocsf_events(
    owned: &StoreData,
    audit: &[AuditEntry],
    org_id: &str,
    redaction: RedactionPolicy,
) -> Result<Vec<Value>, CodedError> {
    let ctx = ocsf_context(redaction);
    let receipts: BTreeMap<AttemptKey<'_>, &DecisionReceipt> = owned
        .receipts
        .iter()
        .map(|receipt| (receipt_key(receipt), receipt))
        .collect();
    let attempts: Vec<&ActionAttempt> = owned.attempts.iter().collect();
    let actions = exported_actions(owned, org_id, &attempts);

    let mut subjects = Vec::new();
    let mut decided: BTreeSet<AttemptKey<'_>> = BTreeSet::new();
    for (attempt, action) in owned.attempts.iter().zip(&actions) {
        let receipt = receipts.get(&attempt_key(attempt)).copied();
        if receipt.is_some() {
            decided.insert(attempt_key(attempt));
        }
        subjects.push(OcsfSubject::Action { action, receipt });
    }
    subjects.extend(
        owned
            .receipts
            .iter()
            .filter(|receipt| !decided.contains(&receipt_key(receipt)))
            .map(OcsfSubject::Decision),
    );
    subjects.extend(owned.findings.iter().map(OcsfSubject::Finding));
    subjects.extend(audit.iter().map(OcsfSubject::Audit));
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
    redaction: RedactionPolicy,
) -> Result<String, CodedError> {
    let summaries: BTreeMap<AttemptKey<'_>, &str> = owned
        .attempts
        .iter()
        .map(|attempt| (attempt_key(attempt), attempt.summary.as_str()))
        .collect();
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
            audit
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
