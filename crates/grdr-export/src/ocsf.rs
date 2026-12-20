// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The one OCSF writer. Console downloads, stream sinks and the library formats all write an
//! OCSF event through [`map_ocsf`], so one record is one event wherever it is read. The class,
//! activity and field bindings are data in `mappings/ocsf-1.9.0.yaml`; redaction and identity
//! are applied here, before serialisation, and cannot be skipped by a caller.

use grdr_model::{ActionAttempt, AuditEntry, DecisionReceipt, Finding};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::ExportError;
use crate::mapping::{ExportMappingManifest, insert_dotted_value, ocsf_manifest};
use crate::mapping_ocsf::{OcsfClass, mapping_error};
use crate::ocsf_facts::{Facts, ValueName};
use crate::redaction::{BrandExportIdentity, RedactionPolicy};

const LITERAL_PREFIX: &str = "literal:";
const TYPE_UID_SCALE: u64 = 100;

/// Who did an action, as the organisation's identity mode allows it to be shown. Built by the
/// server, which holds the user directory; the writer never sees the raw user fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExportPerson {
    Unattributed,
    Named { uid: String, name: Option<String> },
    Pseudonym { pseudonym: String },
}

/// An attempt as it is exported: the person lives in `person`, so the attempt's own user fields
/// are cleared on the way in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedAction {
    pub attempt: ActionAttempt,
    pub person: ExportPerson,
}

pub enum OcsfSubject<'a> {
    /// An attempt, with the decision made on it when there is one.
    Action {
        action: &'a ExportedAction,
        receipt: Option<&'a DecisionReceipt>,
    },
    /// A decision whose attempt is no longer known.
    Decision(&'a DecisionReceipt),
    Finding(&'a Finding),
    Audit(&'a AuditEntry),
}

pub struct OcsfContext<'a> {
    pub brand: &'a BrandExportIdentity,
    pub product_version: &'a str,
    pub redaction: RedactionPolicy,
}

impl ExportedAction {
    #[must_use]
    pub fn new(mut attempt: ActionAttempt, person: ExportPerson) -> Self {
        attempt.user_id = None;
        attempt.user_display = None;
        Self { attempt, person }
    }
}

/// Writes `subject` as one OCSF 1.9 event.
pub fn map_ocsf(subject: &OcsfSubject<'_>, ctx: &OcsfContext<'_>) -> Result<Value, ExportError> {
    let manifest = ocsf_manifest()?;
    let facts = Facts::gather(subject, ctx)?;
    render(&facts, manifest, ctx)
}

fn render(
    facts: &Facts,
    manifest: &ExportMappingManifest,
    ctx: &OcsfContext<'_>,
) -> Result<Value, ExportError> {
    let tables = &manifest.ocsf;
    let route = tables.route(&facts.route)?;
    let outcome = facts
        .outcome
        .as_deref()
        .map(|key| tables.outcome(key))
        .transpose()?;
    let status_id = route
        .status_id
        .or(outcome.map(|o| o.status_id))
        .ok_or_else(|| mapping_error(format!("no status id for route `{}`", facts.route)))?;
    let severity_id = manifest
        .severity_ids
        .get(&facts.severity)
        .and_then(|id| u32::try_from(*id).ok())
        .ok_or_else(|| mapping_error(format!("no severity id for `{}`", facts.severity)))?;
    let type_uid = u64::from(route.class.class_uid)
        .saturating_mul(TYPE_UID_SCALE)
        .saturating_add(u64::from(route.activity.id));

    let mut event = Map::new();
    for (name, value) in [
        ("class_uid", json!(route.class.class_uid)),
        ("class_name", json!(route.class.class_name)),
        ("category_uid", json!(route.class.category_uid)),
        ("category_name", json!(route.class.category_name)),
        ("activity_id", json!(route.activity.id)),
        ("activity_name", json!(route.activity.name)),
        ("type_uid", json!(type_uid)),
        (
            "type_name",
            json!(format!(
                "{}: {}",
                route.class.class_name, route.activity.name
            )),
        ),
        ("time", json!(facts.time.as_millisecond())),
        ("severity_id", json!(severity_id)),
        ("severity", json!(tables.severity_name(severity_id)?)),
        ("status_id", json!(status_id)),
        ("metadata", metadata(facts, manifest, ctx)),
    ] {
        event.insert(name.to_owned(), value);
    }
    let optional = [
        ("status_code", facts.status_code.as_ref().map(|v| json!(v))),
        (
            "status_detail",
            facts.status_detail.as_ref().map(|v| json!(v)),
        ),
        ("message", facts.message.as_ref().map(|v| json!(v))),
        ("action_id", outcome.map(|o| json!(o.action_id))),
        ("disposition_id", outcome.map(|o| json!(o.disposition_id))),
        ("device", facts.device.clone()),
        ("actor", facts.actor.clone()),
        (
            "unmapped",
            (!facts.unmapped.is_empty()).then(|| Value::Object(facts.unmapped.clone())),
        ),
    ];
    for (name, value) in optional {
        if let Some(value) = value {
            event.insert(name.to_owned(), value);
        }
    }
    bind_class_fields(&mut event, route.class, facts);
    Ok(Value::Object(event))
}

fn metadata(facts: &Facts, manifest: &ExportMappingManifest, ctx: &OcsfContext<'_>) -> Value {
    let mut metadata = json!({
        "version": manifest.version,
        "uid": facts.uid,
        "event_code": facts.event_code,
        "original_time": facts.time.to_string(),
        "product": {
            "name": ctx.brand.product_name,
            "vendor_name": ctx.brand.publisher,
            "uid": ctx.brand.product_uid,
            "version": ctx.product_version,
        },
    });
    if let (Some(correlation), Some(map)) = (&facts.correlation_uid, metadata.as_object_mut()) {
        map.insert("correlation_uid".to_owned(), json!(correlation));
    }
    metadata
}

fn bind_class_fields(event: &mut Map<String, Value>, class: &OcsfClass, facts: &Facts) {
    for (path, source) in &class.fields {
        let value = match source.strip_prefix(LITERAL_PREFIX) {
            Some(literal) => serde_json::from_str(literal).ok(),
            None => ValueName::parse(source)
                .and_then(|name| facts.values.get(&name))
                .map(|text| json!(text)),
        };
        if let Some(value) = value {
            insert_dotted_value(event, path, value);
        }
    }
}
