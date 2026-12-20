// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the OCSF writer knows about one record: the route it takes, the ids and text its class
//! bindings may name, and the text of the record. Every string passes through [`Scrub`] here,
//! so no path to the writer carries text that was not redacted or cleaned first.

use std::collections::BTreeMap;

use grdr_model::{ActionAttempt, DecisionReceipt, Finding, FindingClass, FindingSeverity, Verdict};
use jiff::Timestamp;
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::ExportError;
use crate::mapping::verdict_key;
use crate::ocsf::{ExportPerson, ExportedAction, ExportedAudit, OcsfContext, OcsfSubject};
use crate::scrub::Scrub;

const OUTCOME_UNEVALUATED: &str = "unevaluated";
const OUTCOME_WOULD_BE: &str = "would_be";
const SEVERITY_UNEVALUATED: &str = "unevaluated";
const SEVERITY_WOULD_BE: &str = "would_be";
const SEVERITY_AUDIT: &str = "audit";
const ROUTE_AUDIT: &str = "audit";
const ROUTE_AUDIT_CREATE: &str = "audit.policy_create";
const ROUTE_AUDIT_UPDATE: &str = "audit.policy_update";
const ROUTE_AUDIT_DELETE: &str = "audit.policy_delete";
const ROUTE_FINDING_PREFIX: &str = "finding";

/// The names a class binding in the mapping file may use for a value of the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ValueName {
    Target,
    AttemptId,
    RequestUid,
    Operation,
    ResourceType,
    SourceUid,
    SourceName,
    Service,
    FindingId,
    Title,
    Summary,
}

pub(crate) type Values = BTreeMap<ValueName, String>;

pub(crate) struct Facts {
    pub(crate) route: String,
    pub(crate) time: Timestamp,
    pub(crate) severity: String,
    pub(crate) outcome: Option<String>,
    pub(crate) status_code: Option<String>,
    pub(crate) status_detail: Option<String>,
    pub(crate) message: Option<String>,
    pub(crate) uid: String,
    pub(crate) correlation_uid: Option<String>,
    pub(crate) event_code: String,
    pub(crate) device: Option<Value>,
    pub(crate) actor: Option<Value>,
    pub(crate) unmapped: Map<String, Value>,
    pub(crate) values: Values,
}

impl ValueName {
    pub(crate) const ALL: [Self; 11] = [
        Self::Target,
        Self::AttemptId,
        Self::RequestUid,
        Self::Operation,
        Self::ResourceType,
        Self::SourceUid,
        Self::SourceName,
        Self::Service,
        Self::FindingId,
        Self::Title,
        Self::Summary,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Target => "target",
            Self::AttemptId => "attempt_id",
            Self::RequestUid => "request_uid",
            Self::Operation => "operation",
            Self::ResourceType => "resource_type",
            Self::SourceUid => "source_uid",
            Self::SourceName => "source_name",
            Self::Service => "service",
            Self::FindingId => "finding_id",
            Self::Title => "title",
            Self::Summary => "summary",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|name| name.as_str() == raw)
    }
}

impl Facts {
    pub(crate) fn gather(
        subject: &OcsfSubject<'_>,
        ctx: &OcsfContext<'_>,
    ) -> Result<Self, ExportError> {
        let scrub = Scrub::new(ctx.redaction);
        match subject {
            OcsfSubject::Action { action, receipt } => action_facts(action, *receipt, &scrub),
            OcsfSubject::Decision(receipt) => decision_facts(receipt, &scrub),
            OcsfSubject::Finding(finding) => finding_facts(finding, &scrub),
            OcsfSubject::Audit(entry) => audit_facts(entry, ctx, &scrub),
        }
    }
}

fn action_facts(
    action: &ExportedAction,
    receipt: Option<&DecisionReceipt>,
    scrub: &Scrub,
) -> Result<Facts, ExportError> {
    let attempt = action.attempt();
    let message = scrub.redact(&attempt.summary);
    let mut facts = match receipt {
        Some(receipt) => decision_facts(receipt, scrub)?,
        None => unevaluated_facts(attempt, scrub)?,
    };
    facts.values.extend([
        (ValueName::Target, scrub.redact(&attempt.target)),
        (ValueName::AttemptId, scrub.clean(&attempt.id)),
        (ValueName::SourceName, scrub.clean(&attempt.device_name)),
        (
            ValueName::Service,
            scrub.clean(&serde_label(&attempt.control_point)?),
        ),
    ]);
    facts.status_detail.get_or_insert_with(|| message.clone());
    facts.message = Some(message);
    facts.correlation_uid = Some(scrub.clean(&attempt.id));
    facts.device = Some(device(
        scrub,
        &attempt.device_id,
        Some(&attempt.device_name),
    ));
    facts.actor = Some(actor(
        scrub,
        &attempt.agent_name,
        &attempt.session_id,
        action.person(),
    ));
    Ok(facts)
}

fn unevaluated_facts(attempt: &ActionAttempt, scrub: &Scrub) -> Result<Facts, ExportError> {
    let label = serde_label(&attempt.action_class)?;
    let values = Values::from([
        (ValueName::RequestUid, scrub.clean(&attempt.id)),
        (ValueName::Operation, scrub.clean(&label)),
        (ValueName::ResourceType, scrub.clean(&label)),
        (ValueName::SourceUid, scrub.clean(&attempt.device_id)),
    ]);
    Ok(Facts {
        route: attempt.action_class.as_str().to_owned(),
        time: attempt.timestamp,
        severity: SEVERITY_UNEVALUATED.to_owned(),
        outcome: Some(OUTCOME_UNEVALUATED.to_owned()),
        status_code: None,
        status_detail: None,
        message: None,
        uid: scrub.clean(&attempt.id),
        correlation_uid: None,
        event_code: label,
        device: None,
        actor: None,
        unmapped: Map::new(),
        values,
    })
}

fn decision_facts(receipt: &DecisionReceipt, scrub: &Scrub) -> Result<Facts, ExportError> {
    let label = serde_label(&receipt.action_class)?;
    let would_be = receipt.verdict == Verdict::Allow && receipt.would_be.is_some();
    let key = if would_be {
        OUTCOME_WOULD_BE
    } else {
        verdict_key(receipt.verdict)
    };
    let mut unmapped = Map::new();
    for (name, value) in [
        ("receipt_digest", Some(&receipt.receipt_digest)),
        ("rule_id", receipt.rule_id.as_ref()),
        ("pack_id", receipt.pack_id.as_ref()),
        ("key_id", receipt.key_id.as_ref()),
    ] {
        if let Some(value) = value {
            unmapped.insert(name.to_owned(), Value::String(scrub.clean(value)));
        }
    }
    let values = Values::from([
        (ValueName::Target, scrub.redact(&receipt.target)),
        (ValueName::AttemptId, scrub.clean(&receipt.attempt_id)),
        (ValueName::RequestUid, scrub.clean(&receipt.attempt_id)),
        (ValueName::Operation, scrub.clean(&label)),
        (ValueName::ResourceType, scrub.clean(&label)),
        (ValueName::SourceUid, scrub.clean(&receipt.device_id)),
        (
            ValueName::Service,
            scrub.clean(&serde_label(&receipt.control_point)?),
        ),
    ]);
    Ok(Facts {
        route: receipt.action_class.as_str().to_owned(),
        time: receipt.decided_at,
        severity: if would_be { SEVERITY_WOULD_BE } else { key }.to_owned(),
        outcome: Some(key.to_owned()),
        status_code: Some(key.to_owned()),
        status_detail: Some(scrub.redact(&receipt.reason)),
        message: None,
        uid: scrub.clean(&receipt.receipt_id),
        correlation_uid: Some(scrub.clean(&receipt.attempt_id)),
        event_code: label,
        device: Some(device(scrub, &receipt.device_id, None)),
        actor: Some(actor(
            scrub,
            &receipt.agent_name,
            &receipt.session_id,
            &ExportPerson::Unattributed,
        )),
        unmapped,
        values,
    })
}

fn finding_facts(finding: &Finding, scrub: &Scrub) -> Result<Facts, ExportError> {
    let class_label = match (finding.class, finding.finding_class_other.as_deref()) {
        (FindingClass::Other, Some(label)) if !label.trim().is_empty() => {
            scrub.clean_free_text(label)
        }
        _ => serde_label(&finding.class)?,
    };
    let lifecycle = serde_label(&finding.lifecycle)?;
    let mut unmapped = Map::new();
    if let Some(rule) = &finding.rule_id {
        unmapped.insert("rule_id".to_owned(), Value::String(scrub.clean(rule)));
    }
    let summary = scrub.redact(&finding.summary);
    let values = Values::from([
        (ValueName::FindingId, scrub.clean(&finding.id)),
        (ValueName::Title, scrub.clean_free_text(&finding.title)),
        (ValueName::Summary, summary.clone()),
        (ValueName::Target, scrub.redact(&finding.target)),
        (ValueName::ResourceType, scrub.clean(&class_label)),
    ]);
    Ok(Facts {
        route: format!("{ROUTE_FINDING_PREFIX}.{lifecycle}"),
        time: finding.detected_at,
        severity: severity_key(finding.severity).to_owned(),
        outcome: None,
        status_code: Some(lifecycle),
        status_detail: Some(summary),
        message: None,
        uid: scrub.clean(&finding.id),
        correlation_uid: None,
        event_code: class_label,
        device: Some(device(
            scrub,
            &finding.device_id,
            Some(&finding.device_name),
        )),
        actor: Some(actor(
            scrub,
            &finding.agent_name,
            &finding.session_id,
            &ExportPerson::Unattributed,
        )),
        unmapped,
        values,
    })
}

fn audit_facts(
    audit: &ExportedAudit,
    ctx: &OcsfContext<'_>,
    scrub: &Scrub,
) -> Result<Facts, ExportError> {
    let entry = audit.entry();
    let change = entry.policy_change.as_deref();
    let route = match change.map(|c| (c.before.is_some(), c.after.is_some())) {
        None => ROUTE_AUDIT,
        Some((false, true)) => ROUTE_AUDIT_CREATE,
        Some((true, false)) => ROUTE_AUDIT_DELETE,
        Some(_) => ROUTE_AUDIT_UPDATE,
    };
    let mut unmapped = Map::new();
    if let Some(change) = change {
        let mut raw =
            serde_json::to_value(change).map_err(|e| ExportError::Serialization(e.to_string()))?;
        scrub.sanitize_record_at(&mut raw, "policy_change")?;
        if let Some(map) = raw.as_object_mut() {
            let approver = match audit.approver() {
                ExportPerson::Unattributed => Value::Null,
                ExportPerson::Named { uid, .. } => Value::String(scrub.clean(uid)),
                ExportPerson::Pseudonym { pseudonym } => Value::String(scrub.clean(pseudonym)),
            };
            map.insert("approver".to_owned(), approver);
        }
        unmapped.insert("policy_change".to_owned(), raw);
    }
    let request_uid = change.map_or(&entry.id, |c| &c.change_id);
    let source = change.map_or(ctx.brand.product_name.as_str(), |c| c.source.as_str());
    let values = Values::from([
        (ValueName::Target, scrub.redact(&entry.target)),
        (ValueName::Operation, scrub.clean(&entry.kind)),
        (ValueName::RequestUid, scrub.clean(request_uid)),
        (ValueName::ResourceType, scrub.clean(&entry.kind)),
        (ValueName::Service, scrub.clean(&ctx.brand.product_name)),
        (ValueName::SourceName, scrub.clean(source)),
    ]);
    let actor = person_user(scrub, audit.actor()).map(|user| json!({ "user": user }));
    Ok(Facts {
        route: route.to_owned(),
        time: entry.timestamp,
        severity: SEVERITY_AUDIT.to_owned(),
        outcome: None,
        status_code: None,
        status_detail: Some(scrub.redact(&entry.summary)),
        message: None,
        uid: scrub.clean(&entry.id),
        correlation_uid: None,
        event_code: scrub.clean(&entry.kind),
        device: None,
        actor,
        unmapped,
        values,
    })
}

fn device(scrub: &Scrub, id: &str, name: Option<&str>) -> Value {
    let mut device = json!({ "uid": scrub.clean(id), "type_id": 0 });
    if let (Some(name), Some(map)) = (name, device.as_object_mut()) {
        map.insert("name".to_owned(), Value::String(scrub.clean(name)));
    }
    device
}

fn person_user(scrub: &Scrub, person: &ExportPerson) -> Option<Value> {
    match person {
        ExportPerson::Unattributed => None,
        ExportPerson::Named { uid, name } => {
            let mut user = json!({ "uid": scrub.clean(uid) });
            if let (Some(name), Some(map)) = (name, user.as_object_mut()) {
                map.insert("name".to_owned(), Value::String(scrub.clean(name)));
            }
            Some(user)
        }
        ExportPerson::Pseudonym { pseudonym } => Some(json!({ "uid": scrub.clean(pseudonym) })),
    }
}

fn actor(scrub: &Scrub, agent_name: &str, session_id: &str, person: &ExportPerson) -> Value {
    let mut actor = json!({
        "process": { "name": scrub.clean(agent_name), "uid": scrub.clean(session_id) },
        "session": { "uid": scrub.clean(session_id) },
    });
    if let (Some(user), Some(map)) = (person_user(scrub, person), actor.as_object_mut()) {
        map.insert("user".to_owned(), user);
    }
    actor
}

fn severity_key(severity: FindingSeverity) -> &'static str {
    match severity {
        FindingSeverity::Low => "low",
        FindingSeverity::Medium => "medium",
        FindingSeverity::High => "high",
        FindingSeverity::Critical => "critical",
    }
}

fn serde_label<T: Serialize>(value: &T) -> Result<String, ExportError> {
    match serde_json::to_value(value) {
        Ok(Value::String(label)) => Ok(label),
        Ok(other) => Ok(other.to_string()),
        Err(err) => Err(ExportError::Serialization(err.to_string())),
    }
}
