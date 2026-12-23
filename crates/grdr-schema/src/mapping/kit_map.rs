// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Writes one kit event as an OCSF event from the `kit` section of a mapping manifest.
//!
//! The mapper reads the ProtoJSON form of the event the capture filter has already passed. It
//! reads only the fields the manifest binds, withholds again any field the filter's own level or
//! redaction record says is withheld, and never derives text of its own.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::error::MappingError;
use super::kit_source::{KitPath, KitSource, Transform, snake_to_camel};
use super::kit_types::{KitBindings, KitClassRef, KitCondition, KitEventMapping, KitMapping};
use super::manifest::MappingManifest;
use super::path::{insert_dotted_value, parent_exists};
use super::time::rfc3339_to_epoch_ms;
use crate::CommitmentClass;
use crate::brand;
use crate::capture::{
    CaptureDisposition, CaptureLevelSpec, default_capture_level, find_capture_level,
};

const ENVELOPE_KEY: &str = "envelope";
const IDENTITY_KEY: &str = "identity";
const TYPE_UID_SCALE: u64 = 100;

fn event_error(message: impl Into<String>) -> MappingError {
    MappingError::Event(message.into())
}

/// What the capture filter withheld from one event, read from its envelope.
struct Gate {
    level: &'static CaptureLevelSpec,
    withheld_classes: Vec<String>,
    withheld_fields: Vec<String>,
}

impl Gate {
    fn from_envelope(envelope: &Value) -> Self {
        let redaction = envelope.get("redaction");
        let texts = |key: &str| -> Vec<String> {
            redaction
                .and_then(|record| record.get(key))
                .and_then(Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        let level = envelope
            .get("captureLevel")
            .and_then(Value::as_str)
            .and_then(find_capture_level)
            .unwrap_or_else(default_capture_level);
        Self {
            level,
            withheld_classes: texts("withheldClasses")
                .iter()
                .map(|name| class_key(name))
                .collect(),
            withheld_fields: texts("withheldFields"),
        }
    }

    fn passes(&self, path: &KitPath) -> bool {
        if self.level.for_class(path.class) == CaptureDisposition::Withheld {
            return false;
        }
        if self
            .withheld_classes
            .contains(&class_key(commitment_name(path.class)))
        {
            return false;
        }
        let text = path.text_without_indices();
        let leaf = text.rsplit('.').next().unwrap_or(&text);
        !self
            .withheld_fields
            .iter()
            .any(|field| *field == text || field == leaf || field == path.registry_path())
    }
}

fn commitment_name(class: CommitmentClass) -> &'static str {
    match class {
        CommitmentClass::Identifier => "identifier",
        CommitmentClass::Structural => "structural",
        CommitmentClass::Derived => "derived",
        CommitmentClass::ContentArgument => "content.argument",
        CommitmentClass::ContentBody => "content.body",
    }
}

fn class_key(name: &str) -> String {
    name.to_ascii_lowercase().replace('.', "_")
}

/// Writes `event` (the ProtoJSON form of a `grdr.kit.v1alpha1.KitEvent`) as one OCSF event.
///
/// Fails closed: an event of another schema revision, with no payload, or of a class the
/// manifest has no entry for is an error, never a partial record.
pub fn map_kit_event(event: &Value, manifest: &MappingManifest) -> Result<Value, MappingError> {
    let kit = manifest.kit.as_ref().ok_or_else(|| {
        event_error(format!(
            "mapping `{}` {} has no kit section",
            manifest.dialect, manifest.version
        ))
    })?;
    let envelope = event
        .get(ENVELOPE_KEY)
        .filter(|value| value.is_object())
        .ok_or_else(|| event_error("event has no envelope"))?;
    let revision = envelope.get("schemaRev").and_then(Value::as_u64);
    if revision != Some(u64::from(kit.source_schema_rev)) {
        return Err(event_error(format!(
            "event schema revision {revision:?} is not the mapped revision {}",
            kit.source_schema_rev
        )));
    }
    let entry = payload_entry(event, kit)?;
    let gate = Gate::from_envelope(envelope);
    let variant = entry
        .variants
        .iter()
        .find(|variant| condition_holds(&variant.when, event, &gate));
    let (class, groups, own) = match variant {
        Some(variant) => (variant.class(), &variant.groups, &variant.field_bindings),
        None => (entry.class(), &entry.groups, &entry.field_bindings),
    };

    let mut out = class_header(class, entry, manifest)?;
    let bindings = merged_bindings(kit, groups, own);
    for (destination, source) in bindings.iter().filter(|(_, source)| !source.is_fill()) {
        if let Some(value) = bound_value(source, event, &gate, kit) {
            insert_dotted_value(&mut out, destination, value);
        }
    }
    for (destination, source) in bindings.iter().filter(|(_, source)| source.is_fill()) {
        if let (KitSource::Fill(value), true) = (source, parent_exists(&out, destination)) {
            insert_dotted_value(&mut out, destination, value.clone());
        }
    }
    Ok(Value::Object(out))
}

fn payload_entry<'a>(
    event: &Value,
    kit: &'a KitMapping,
) -> Result<&'a KitEventMapping, MappingError> {
    let fields = event
        .as_object()
        .ok_or_else(|| event_error("event is not an object"))?;
    let mut arms = fields
        .iter()
        .filter(|(key, value)| {
            key.as_str() != ENVELOPE_KEY && key.as_str() != IDENTITY_KEY && !value.is_null()
        })
        .map(|(key, _)| key.as_str());
    let (Some(arm), None) = (arms.next(), arms.next()) else {
        return Err(event_error("event must carry exactly one payload"));
    };
    kit.events
        .iter()
        .find(|(name, _)| snake_to_camel(name) == arm)
        .map(|(_, entry)| entry)
        .ok_or_else(|| event_error(format!("no binding for kit event class `{arm}`")))
}

fn class_header(
    class: KitClassRef<'_>,
    entry: &KitEventMapping,
    manifest: &MappingManifest,
) -> Result<Map<String, Value>, MappingError> {
    let type_uid = u64::from(class.class_uid)
        .checked_mul(TYPE_UID_SCALE)
        .and_then(|base| base.checked_add(u64::from(class.activity_id)))
        .ok_or_else(|| event_error("class and activity ids overflow type_uid"))?;
    let publisher = &brand::embedded()
        .map_err(|err| event_error(err.to_string()))?
        .identity
        .publisher;
    let mut out = Map::new();
    for (name, value) in [
        ("class_uid", json!(class.class_uid)),
        ("class_name", json!(class.class_name)),
        ("category_uid", json!(class.category_uid)),
        ("category_name", json!(class.category_name)),
        ("activity_id", json!(class.activity_id)),
        ("activity_name", json!(class.activity_name)),
        ("type_uid", json!(type_uid)),
        (
            "type_name",
            json!(format!("{}: {}", class.class_name, class.activity_name)),
        ),
        ("metadata.version", json!(manifest.version)),
        ("metadata.product.vendor_name", json!(publisher)),
    ] {
        insert_dotted_value(&mut out, name, value);
    }
    if !entry.profiles.is_empty() {
        insert_dotted_value(&mut out, "metadata.profiles", json!(entry.profiles));
    }
    Ok(out)
}

/// The groups' bindings in order, then the entry's own: a later binding of the same attribute
/// replaces an earlier one.
fn merged_bindings<'a>(
    kit: &'a KitMapping,
    groups: &[String],
    own: &'a KitBindings,
) -> BTreeMap<&'a str, &'a KitSource> {
    groups
        .iter()
        .filter_map(|name| kit.binding_groups.get(name))
        .flatten()
        .chain(own)
        .map(|(destination, source)| (destination.as_str(), source))
        .collect()
}

fn bound_value(source: &KitSource, event: &Value, gate: &Gate, kit: &KitMapping) -> Option<Value> {
    match source {
        KitSource::Literal(value) => Some(value.clone()),
        KitSource::Fill(_) => None,
        KitSource::Field { paths, transform } => paths
            .iter()
            .find_map(|path| read(event, path, gate))
            .and_then(|value| transformed(value, transform, kit)),
    }
}

fn transformed(value: Value, transform: &Transform, kit: &KitMapping) -> Option<Value> {
    match transform {
        Transform::Verbatim => Some(value),
        Transform::EpochMillis => value
            .as_str()
            .and_then(rfc3339_to_epoch_ms)
            .map(Value::from),
        Transform::Lookup(table) => value
            .as_str()
            .and_then(|key| kit.value_tables.get(table)?.get(key))
            .cloned(),
    }
}

fn condition_holds(condition: &KitCondition, event: &Value, gate: &Gate) -> bool {
    let read_value = read(event, condition.field(), gate);
    match condition {
        KitCondition::Equals { equals, .. } => {
            read_value.as_ref().and_then(Value::as_str) == Some(equals.as_str())
        }
        KitCondition::Present { present, .. } => read_value.is_some() == *present,
    }
}

/// The value at `path` when the capture filter let it through and the event carries it. A null,
/// an empty string, an empty list and an empty object all read as absent.
fn read(event: &Value, path: &KitPath, gate: &Gate) -> Option<Value> {
    if !gate.passes(path) {
        return None;
    }
    let mut current = event;
    for step in &path.steps {
        current = current.get(&step.json_key)?;
        if let Some(index) = step.index {
            current = nth(current.as_array()?, index)?;
        }
    }
    is_present(current).then(|| current.clone())
}

fn nth(list: &[Value], index: i64) -> Option<&Value> {
    let position = if index < 0 {
        list.len()
            .checked_sub(usize::try_from(index.unsigned_abs()).ok()?)?
    } else {
        usize::try_from(index).ok()?
    };
    list.get(position)
}

fn is_present(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(text) => !text.is_empty(),
        Value::Array(list) => !list.is_empty(),
        Value::Object(fields) => !fields.is_empty(),
        Value::Bool(_) | Value::Number(_) => true,
    }
}
