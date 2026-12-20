// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashMap;

use serde::Serialize;

use grdr_model::{
    ActionAttempt, AuditEntry, CodedError, DecisionReceipt, Finding, FindingClass, FindingSeverity,
    IdentityMode, Incident, PolicyAuditChange, Verdict,
};

use crate::store::identity_vault::{OrgVaultKeys, org_vault_keys};
use crate::store::{SERVER_ACTOR, StoreData};

const OCSF_VERSION: &str = "1.9.0";

#[derive(Debug, Serialize)]
pub struct OcsfProduct {
    pub name: &'static str,
    pub vendor_name: &'static str,
    pub version: &'static str,
}

fn ocsf_product() -> OcsfProduct {
    let (name, vendor_name) = grdr_schema::brand::embedded().map_or(
        (grdr_strings::BRAND_NAME, grdr_strings::BRAND_SHORT_NAME),
        |brand| {
            (
                brand.identity.product_name.as_str(),
                brand.identity.short_name.as_str(),
            )
        },
    );
    OcsfProduct {
        name,
        vendor_name,
        version: env!("CARGO_PKG_VERSION"),
    }
}

#[derive(Debug, Serialize)]
pub struct OcsfMetadata {
    pub version: &'static str,
    pub uid: String,
    pub event_code: String,
    pub product: OcsfProduct,
}

#[derive(Debug, Serialize)]
pub struct OcsfUid {
    pub uid: String,
}

#[derive(Debug, Serialize)]
pub struct OcsfActor {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<OcsfUid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<OcsfUid>,
}

#[derive(Debug, Serialize)]
pub struct OcsfDevice {
    pub uid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct OcsfApiService {
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct OcsfApiRequest {
    pub uid: String,
}

#[derive(Debug, Serialize)]
pub struct OcsfApi {
    pub operation: String,
    pub request: OcsfApiRequest,
    pub service: OcsfApiService,
}

#[derive(Debug, Serialize)]
pub struct OcsfResource {
    pub name: String,
    #[serde(rename = "type")]
    pub resource_type: &'static str,
}

#[derive(Debug, Serialize)]
pub struct OcsfFindingInfo {
    pub uid: String,
    pub title: String,
    pub desc: String,
}

#[derive(Debug, Serialize)]
pub struct OcsfEndpoint {
    pub name: String,
}

#[derive(Debug, Serialize, Default)]
pub struct OcsfUnmapped {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_change: Option<Box<PolicyAuditChange>>,
}

#[derive(Debug, Serialize)]
pub struct OcsfEvent {
    pub class_uid: u16,
    pub class_name: &'static str,
    pub category_uid: u8,
    pub category_name: &'static str,
    pub activity_id: u8,
    pub activity_name: &'static str,
    pub type_uid: u32,
    pub time: i64,
    pub time_dt: String,
    pub severity_id: u8,
    pub severity: &'static str,
    pub status_id: u8,
    pub status_code: String,
    pub status_detail: String,
    pub metadata: OcsfMetadata,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<OcsfDevice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_endpoint: Option<OcsfEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<OcsfActor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api: Option<OcsfApi>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding_info: Option<OcsfFindingInfo>,
    pub resources: Vec<OcsfResource>,
    pub unmapped: OcsfUnmapped,
}

#[derive(Debug, Serialize)]
#[serde(tag = "record_type", rename_all = "snake_case")]
pub enum AuditJsonlRecord<'a> {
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

fn receipt_attempt_key(receipt: &DecisionReceipt) -> (&str, &str, &str) {
    (&receipt.device_id, &receipt.session_id, &receipt.attempt_id)
}

fn attempt_key(attempt: &ActionAttempt) -> (&str, &str, &str) {
    (&attempt.device_id, &attempt.session_id, &attempt.id)
}

pub fn build_ocsf_events(
    data: &StoreData,
    audit: &[AuditEntry],
    org_id: &str,
) -> Result<Vec<OcsfEvent>, CodedError> {
    let receipts_by_attempt: HashMap<_, _> = data
        .receipts
        .iter()
        .map(|receipt| (receipt_attempt_key(receipt), receipt))
        .collect();
    let vault_keys = (data.effective_privacy_for(org_id).identity_mode
        == IdentityMode::Pseudonymous)
        .then(|| org_vault_keys(data, org_id))
        .transpose()?;

    let mut events = Vec::with_capacity(
        data.attempts
            .len()
            .saturating_add(data.findings.len())
            .saturating_add(audit.len()),
    );

    for attempt in &data.attempts {
        let receipt = receipts_by_attempt.get(&attempt_key(attempt)).copied();
        events.push(attempt_to_ocsf(attempt, receipt, vault_keys.as_ref()));
    }
    for finding in &data.findings {
        events.push(finding_to_ocsf(finding));
    }
    events.extend(audit.iter().filter_map(|entry| {
        entry
            .policy_change
            .as_deref()
            .map(|change| policy_to_ocsf(entry, change, data, vault_keys.as_ref()))
    }));
    Ok(events)
}

pub fn build_audit_jsonl(
    data: &StoreData,
    incidents: &[Incident],
    audit: &[AuditEntry],
    org_id: &str,
) -> Result<String, CodedError> {
    let summary_by_attempt: HashMap<_, _> = data
        .attempts
        .iter()
        .map(|attempt| (attempt_key(attempt), attempt.summary.as_str()))
        .collect();
    let vault_keys = (data.effective_privacy_for(org_id).identity_mode
        == IdentityMode::Pseudonymous)
        .then(|| org_vault_keys(data, org_id))
        .transpose()?;

    let mut lines = Vec::with_capacity(
        data.receipts
            .len()
            .saturating_add(incidents.len())
            .saturating_add(audit.len()),
    );

    for receipt in &data.receipts {
        let record = AuditJsonlRecord::DecisionReceipt {
            receipt,
            attempt_summary: summary_by_attempt
                .get(&receipt_attempt_key(receipt))
                .copied(),
        };
        if let Ok(line) = serde_json::to_string(&record) {
            lines.push(line);
        }
    }

    for incident in incidents {
        let record = AuditJsonlRecord::Incident { incident };
        if let Ok(line) = serde_json::to_string(&record) {
            lines.push(line);
        }
    }

    for entry in audit {
        let masked_actor = mask_actor_if_pseudonymous(&entry.actor, data, vault_keys.as_ref());
        let masked_change = entry
            .policy_change
            .as_deref()
            .and_then(|change| mask_policy_change(change, data, vault_keys.as_ref()));
        let masked_entry;
        let entry_ref = if masked_actor == entry.actor && masked_change.is_none() {
            entry
        } else {
            masked_entry = AuditEntry {
                actor: masked_actor,
                policy_change: masked_change
                    .map(Box::new)
                    .or_else(|| entry.policy_change.clone()),
                ..entry.clone()
            };
            &masked_entry
        };
        let record = AuditJsonlRecord::AuditEntry { entry: entry_ref };
        if let Ok(line) = serde_json::to_string(&record) {
            lines.push(line);
        }
    }

    let mut output = lines.join("\n");
    if !output.is_empty() {
        output.push('\n');
    }
    Ok(output)
}

fn mask_actor_if_pseudonymous(
    actor: &str,
    data: &StoreData,
    keys: Option<&OrgVaultKeys>,
) -> String {
    let Some(keys) = keys else {
        return actor.to_owned();
    };
    if actor == "system" || actor == SERVER_ACTOR {
        return actor.to_owned();
    }
    let matched_id = data
        .user_directory
        .iter()
        .find(|u| u.id == actor || u.email.eq_ignore_ascii_case(actor))
        .map(|u| u.id.as_str());
    keys.pseudonym_for(matched_id.unwrap_or(actor))
}

fn mask_policy_change(
    change: &PolicyAuditChange,
    data: &StoreData,
    keys: Option<&OrgVaultKeys>,
) -> Option<PolicyAuditChange> {
    let keys = keys?;
    let approver = change.approver.as_deref()?;
    let masked = mask_actor_if_pseudonymous(approver, data, Some(keys));
    (masked != approver).then(|| PolicyAuditChange {
        approver: Some(masked),
        ..change.clone()
    })
}

fn attempt_to_ocsf(
    attempt: &ActionAttempt,
    receipt: Option<&DecisionReceipt>,
    keys: Option<&OrgVaultKeys>,
) -> OcsfEvent {
    let verdict = receipt.map(|r| r.verdict);
    let (severity_id, severity, status_id, status_code, status_detail) = match verdict {
        Some(Verdict::Deny) => (
            4,
            "High",
            2,
            "DENY",
            receipt.map(|r| r.reason.clone()).unwrap_or_default(),
        ),
        Some(Verdict::StepUp) => (
            3,
            "Medium",
            2,
            "STEP_UP",
            receipt.map(|r| r.reason.clone()).unwrap_or_default(),
        ),
        Some(Verdict::Defer) => (
            3,
            "Medium",
            2,
            "DEFER",
            receipt.map(|r| r.reason.clone()).unwrap_or_default(),
        ),
        Some(Verdict::Modify) => (
            2,
            "Low",
            1,
            "MODIFY",
            receipt.map(|r| r.reason.clone()).unwrap_or_default(),
        ),
        Some(Verdict::Allow) | None => (
            1,
            "Informational",
            1,
            "ALLOW",
            receipt
                .map(|r| r.reason.clone())
                .unwrap_or_else(|| attempt.summary.clone()),
        ),
    };

    OcsfEvent {
        class_uid: 6003,
        class_name: "API Activity",
        category_uid: 6,
        category_name: "Application Activity",
        activity_id: 1,
        activity_name: "Create",
        type_uid: 600301,
        time: attempt.timestamp.as_millisecond(),
        time_dt: attempt.timestamp.to_string(),
        severity_id,
        severity,
        status_id,
        status_code: status_code.to_string(),
        status_detail,
        metadata: OcsfMetadata {
            version: OCSF_VERSION,
            uid: attempt.id.clone(),
            event_code: attempt.action_class.as_str().to_string(),
            product: ocsf_product(),
        },
        device: Some(OcsfDevice {
            uid: attempt.device_id.clone(),
            hostname: Some(attempt.device_name.clone()),
        }),
        src_endpoint: None,
        actor: Some(OcsfActor {
            app_name: Some(attempt.agent_name.clone()),
            user: attempt.user_id.as_deref().map(|uid| OcsfUid {
                uid: keys.map_or_else(|| uid.to_owned(), |vault| vault.pseudonym_for(uid)),
            }),
            session: Some(OcsfUid {
                uid: attempt.session_id.clone(),
            }),
        }),
        api: Some(OcsfApi {
            operation: attempt.action_class.as_str().to_string(),
            request: OcsfApiRequest {
                uid: attempt.id.clone(),
            },
            service: OcsfApiService {
                name: format!("{:?}", attempt.control_point).to_lowercase(),
            },
        }),
        finding_info: None,
        resources: vec![OcsfResource {
            name: attempt.target.clone(),
            resource_type: "agent_action_target",
        }],
        unmapped: OcsfUnmapped {
            receipt_id: receipt.map(|r| r.receipt_id.clone()),
            receipt_digest: receipt.map(|r| r.receipt_digest.clone()),
            rule_id: receipt.and_then(|r| r.rule_id.clone()),
            key_id: receipt.and_then(|r| r.key_id.clone()),
            lifecycle: None,
            policy_change: None,
        },
    }
}

fn finding_to_ocsf(finding: &Finding) -> OcsfEvent {
    let (severity_id, severity) = match finding.severity {
        FindingSeverity::Critical => (5, "Critical"),
        FindingSeverity::High => (4, "High"),
        FindingSeverity::Medium => (3, "Medium"),
        FindingSeverity::Low => (2, "Low"),
    };

    OcsfEvent {
        class_uid: 2004,
        class_name: "Detection Finding",
        category_uid: 2,
        category_name: "Findings",
        activity_id: 1,
        activity_name: "Create",
        type_uid: 200401,
        time: finding.detected_at.as_millisecond(),
        time_dt: finding.detected_at.to_string(),
        severity_id,
        severity,
        status_id: 1,
        status_code: format!("{:?}", finding.lifecycle).to_lowercase(),
        status_detail: finding.summary.clone(),
        metadata: OcsfMetadata {
            version: OCSF_VERSION,
            uid: finding.id.clone(),
            event_code: match (finding.class, finding.finding_class_other.as_deref()) {
                (FindingClass::Other, Some(label)) if !label.trim().is_empty() => label.to_owned(),
                _ => format!("{:?}", finding.class).to_lowercase(),
            },
            product: ocsf_product(),
        },
        device: Some(OcsfDevice {
            uid: finding.device_id.clone(),
            hostname: Some(finding.device_name.clone()),
        }),
        src_endpoint: None,
        actor: Some(OcsfActor {
            app_name: Some(finding.agent_name.clone()),
            user: None,
            session: Some(OcsfUid {
                uid: finding.session_id.clone(),
            }),
        }),
        api: None,
        finding_info: Some(OcsfFindingInfo {
            uid: finding.id.clone(),
            title: finding.title.clone(),
            desc: finding.summary.clone(),
        }),
        resources: vec![OcsfResource {
            name: finding.target.clone(),
            resource_type: "detection_target",
        }],
        unmapped: OcsfUnmapped {
            receipt_id: None,
            receipt_digest: None,
            rule_id: finding.rule_id.clone(),
            key_id: None,
            lifecycle: Some(format!("{:?}", finding.lifecycle).to_lowercase()),
            policy_change: None,
        },
    }
}

fn policy_to_ocsf(
    entry: &AuditEntry,
    change: &PolicyAuditChange,
    data: &StoreData,
    keys: Option<&OrgVaultKeys>,
) -> OcsfEvent {
    let (activity_id, activity_name) = match (&change.before, &change.after) {
        (None, Some(_)) => (1, "Create"),
        (Some(_), None) => (4, "Delete"),
        _ => (3, "Update"),
    };
    let source = change.source.as_str();
    OcsfEvent {
        class_uid: 6003,
        class_name: "API Activity",
        category_uid: 6,
        category_name: "Application Activity",
        activity_id,
        activity_name,
        type_uid: 600300 + u32::from(activity_id),
        time: entry.timestamp.as_millisecond(),
        time_dt: entry.timestamp.to_string(),
        severity_id: 1,
        severity: "Informational",
        status_id: 1,
        status_code: "SUCCESS".into(),
        status_detail: entry.summary.clone(),
        metadata: OcsfMetadata {
            version: OCSF_VERSION,
            uid: entry.id.clone(),
            event_code: entry.kind.clone(),
            product: ocsf_product(),
        },
        device: None,
        src_endpoint: Some(OcsfEndpoint {
            name: source.into(),
        }),
        actor: Some(OcsfActor {
            app_name: None,
            user: Some(OcsfUid {
                uid: mask_actor_if_pseudonymous(&entry.actor, data, keys),
            }),
            session: None,
        }),
        api: Some(OcsfApi {
            operation: entry.kind.clone(),
            request: OcsfApiRequest {
                uid: change.change_id.clone(),
            },
            service: OcsfApiService {
                name: "policy".into(),
            },
        }),
        finding_info: None,
        resources: vec![OcsfResource {
            name: entry.target.clone(),
            resource_type: if change.before.is_some() || change.after.is_some() {
                "policy_rule"
            } else {
                "policy_pack"
            },
        }],
        unmapped: OcsfUnmapped {
            policy_change: Some(Box::new(
                mask_policy_change(change, data, keys).unwrap_or_else(|| change.clone()),
            )),
            ..OcsfUnmapped::default()
        },
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use grdr_model::{Finding, FindingClass, FindingLifecycle, FindingSeverity};

    use super::finding_to_ocsf;

    #[test]
    fn ocsf_export_surfaces_finding_class_other_label() {
        let finding = Finding {
            id: "fnd-oth".into(),
            session_id: "s1".into(),
            device_id: "d1".into(),
            device_name: "host".into(),
            agent_name: "claude-code".into(),
            class: FindingClass::Other,
            finding_class_other: Some("supply_chain_drift".into()),
            severity: FindingSeverity::High,
            lifecycle: FindingLifecycle::Open,
            rule_id: Some("r.custom".into()),
            title: "Drift".into(),
            summary: "Out-of-band edit".into(),
            target: "mcp.json".into(),
            detected_at: Timestamp::UNIX_EPOCH,
        };
        let ocsf = finding_to_ocsf(&finding);
        assert_eq!(ocsf.metadata.event_code, "supply_chain_drift");
    }
}
