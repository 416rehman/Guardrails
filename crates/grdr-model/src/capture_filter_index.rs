// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Registry index, ProtoJSON key routing, and Redaction container projection for `capture_filter`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use grdr_proto::canonical::common_types::Redaction;
use grdr_schema::capture::{
    CaptureDisposition, CaptureLevelSpec, PendingReclassificationHold, ReclassHoldKind,
};
use grdr_schema::registry::{
    REGISTERED_EMPTY_MESSAGES, REGISTERED_FIELDS, RegistryFieldSpec, RegistryMapSpec,
};
use grdr_schema::{CommitmentClass, ContentKind, DataClass};
use serde_json::{Map, Value};

use crate::capture_filter::CaptureError;

static REGISTRY_INDEX: OnceLock<Result<RegistryIndex, CaptureError>> = OnceLock::new();

pub(crate) struct MessageSchema {
    pub(crate) fields: Vec<&'static RegistryFieldSpec>,
    pub(crate) by_json_key: BTreeMap<String, &'static RegistryFieldSpec>,
}

pub(crate) struct RegistryIndex {
    pub(crate) messages: BTreeMap<String, MessageSchema>,
    pub(crate) redaction_message: Option<String>,
}

#[derive(Debug)]
pub(crate) enum FieldRoute {
    Leaf,
    RegisteredMessage(String),
    ForeignFlattened(String),
    MapEntry(RegistryMapSpec),
}

pub(crate) fn registry_index() -> Result<&'static RegistryIndex, CaptureError> {
    REGISTRY_INDEX
        .get_or_init(build_registry_index)
        .as_ref()
        .map_err(Clone::clone)
}

fn build_registry_index() -> Result<RegistryIndex, CaptureError> {
    let mut messages: BTreeMap<String, Vec<&'static RegistryFieldSpec>> = BTreeMap::new();
    for spec in REGISTERED_FIELDS {
        let full = full_message_name(spec.package, spec.message);
        messages.entry(full).or_default().push(spec);
    }
    for &empty_msg in REGISTERED_EMPTY_MESSAGES {
        messages.entry(empty_msg.to_owned()).or_default();
    }

    let redaction_keys: BTreeSet<String> = serde_json::to_value(Redaction::default())
        .ok()
        .and_then(|v| v.as_object().map(|m| m.keys().cloned().collect()))
        .unwrap_or_default();

    let mut built = BTreeMap::new();
    let mut redaction_matches = Vec::new();
    for (msg_name, fields) in messages {
        let mut by_json_key = BTreeMap::new();
        let mut camel_keys = BTreeSet::new();
        for &spec in &fields {
            let camel = snake_to_camel(spec.field);
            camel_keys.insert(camel.clone());
            by_json_key.insert(camel, spec);
            by_json_key.insert(spec.field.to_owned(), spec);
        }
        if !redaction_keys.is_empty() && camel_keys == redaction_keys {
            redaction_matches.push(msg_name.clone());
        }
        built.insert(
            msg_name,
            MessageSchema {
                fields,
                by_json_key,
            },
        );
    }

    let redaction_message = (redaction_matches.len() == 1)
        .then(|| redaction_matches.into_iter().next())
        .flatten();

    Ok(RegistryIndex {
        messages: built,
        redaction_message,
    })
}

pub(crate) fn effective_class_disposition(
    level: &CaptureLevelSpec,
    cls: CommitmentClass,
    holds: &[PendingReclassificationHold],
) -> CaptureDisposition {
    let mut disp = level.for_class(cls);
    if holds.is_empty() {
        return disp;
    }
    let target = format!("{}:{}", level.name, cls.wire_name());
    for hold in holds {
        if hold.kind == ReclassHoldKind::Level && hold.target == target {
            let held = parse_disposition_str(hold.from_disposition)
                .unwrap_or(CaptureDisposition::Withheld);
            disp = disp.min(held);
        }
    }
    disp
}

pub(crate) fn effective_disposition_with_holds(
    level: &CaptureLevelSpec,
    spec: &'static RegistryFieldSpec,
    holds: &[PendingReclassificationHold],
) -> CaptureDisposition {
    if holds.is_empty() {
        return level.for_class(spec.commitment_class);
    }
    let mut disp = effective_class_disposition(level, spec.commitment_class, holds);
    let lineage = collect_field_hold_lineage(spec.path, holds);
    for hold in holds {
        if hold.kind == ReclassHoldKind::Field && lineage.contains(&hold.target) {
            let held = parse_commitment_class_str(hold.from_disposition)
                .map(|cls| effective_class_disposition(level, cls, holds))
                .or_else(|| parse_disposition_str(hold.from_disposition))
                .unwrap_or(CaptureDisposition::Withheld);
            disp = disp.min(held);
        }
    }
    disp
}

fn collect_field_hold_lineage<'a>(
    path: &'a str,
    holds: &'a [PendingReclassificationHold],
) -> Vec<&'a str> {
    let mut lineage = vec![path];
    for _ in 0..holds.len() {
        let mut added = false;
        for hold in holds {
            if hold.kind == ReclassHoldKind::Field
                && let Some(succ) = hold.successor
                && lineage.contains(&succ)
                && !lineage.contains(&hold.target)
            {
                lineage.push(hold.target);
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    lineage
}

fn parse_disposition_str(raw: &str) -> Option<CaptureDisposition> {
    match raw {
        "absent" | "withheld" => Some(CaptureDisposition::Withheld),
        "redacted" => Some(CaptureDisposition::Redacted),
        "digest_only" => Some(CaptureDisposition::DigestOnly),
        "pseudonymous" => Some(CaptureDisposition::Pseudonymous),
        "full" => Some(CaptureDisposition::Full),
        _ => None,
    }
}

fn parse_commitment_class_str(raw: &str) -> Option<CommitmentClass> {
    match raw {
        "structural" => Some(CommitmentClass::Structural),
        "derived" => Some(CommitmentClass::Derived),
        "identifier" => Some(CommitmentClass::Identifier),
        "content.argument" => Some(CommitmentClass::ContentArgument),
        "content.body" => Some(CommitmentClass::ContentBody),
        _ => None,
    }
}

pub(crate) fn has_valid_classification(spec: &RegistryFieldSpec) -> bool {
    matches!(
        (spec.data_class, spec.content_kind, spec.commitment_class),
        (DataClass::Structural, None, CommitmentClass::Structural)
            | (DataClass::Derived, None, CommitmentClass::Derived)
            | (DataClass::Identifier, None, CommitmentClass::Identifier)
            | (
                DataClass::Content,
                Some(ContentKind::Argument),
                CommitmentClass::ContentArgument
            )
            | (
                DataClass::Content,
                Some(ContentKind::Body),
                CommitmentClass::ContentBody
            )
    )
}

pub(crate) fn inject_redaction_containers(
    index: &RegistryIndex,
    level: &CaptureLevelSpec,
    holds: &[PendingReclassificationHold],
    redaction_msg: &str,
    msg_name: &str,
    val: &mut Value,
    redaction_val: &Value,
) -> Result<(), CaptureError> {
    if msg_name == redaction_msg {
        *val = redaction_val.clone();
        return Ok(());
    }
    let Some(schema) = index.messages.get(msg_name) else {
        return Ok(());
    };
    let Some(obj) = val.as_object_mut() else {
        return Ok(());
    };

    for &spec in &schema.fields {
        if spec.type_name == Some(redaction_msg) && !spec.repeated {
            if effective_disposition_with_holds(level, spec, holds) != CaptureDisposition::Withheld
            {
                let key = find_or_camel_key(obj, spec.field);
                obj.insert(key, redaction_val.clone());
            }
            continue;
        }
        let Some(sub_msg) = spec.type_name else {
            continue;
        };
        if !index.messages.contains_key(sub_msg) {
            continue;
        }
        let Some(key) = find_existing_key(obj, spec.field) else {
            continue;
        };
        if let Some(child) = obj.get_mut(&key)
            && !child.is_null()
        {
            if spec.repeated {
                if let Some(items) = child.as_array_mut() {
                    for item in items {
                        inject_redaction_containers(
                            index,
                            level,
                            holds,
                            redaction_msg,
                            sub_msg,
                            item,
                            redaction_val,
                        )?;
                    }
                }
            } else {
                inject_redaction_containers(
                    index,
                    level,
                    holds,
                    redaction_msg,
                    sub_msg,
                    child,
                    redaction_val,
                )?;
            }
        }
    }
    Ok(())
}

pub(crate) fn resolve_route(
    parent_msg: &str,
    spec: &'static RegistryFieldSpec,
    index: &RegistryIndex,
) -> Result<FieldRoute, CaptureError> {
    let Some(tn) = spec.type_name else {
        return Ok(FieldRoute::Leaf);
    };
    if let Some(map_spec) = spec.map_entry {
        if !spec.repeated {
            return Err(unclassified(
                spec.path,
                "map_entry field must be marked repeated",
            ));
        }
        if map_spec.value_type == "message" {
            let Some(val_tn) = map_spec.value_type_name else {
                return Err(unclassified(
                    spec.path,
                    "map message value is missing value_type_name",
                ));
            };
            if !index.messages.contains_key(val_tn) {
                return Err(unclassified(
                    spec.path,
                    "map value message is not present in schema field registry",
                ));
            }
        }
        return Ok(FieldRoute::MapEntry(map_spec));
    }
    if index.messages.contains_key(tn) {
        return Ok(FieldRoute::RegisteredMessage(tn.to_owned()));
    }
    let flat_name = format!("{parent_msg}.{}", spec.field);
    if index.messages.contains_key(&flat_name) {
        return Ok(FieldRoute::ForeignFlattened(flat_name));
    }
    Err(unclassified(
        spec.path,
        "field references message type missing from schema field registry",
    ))
}

pub(crate) fn is_json_primitive(val: &Value) -> bool {
    matches!(
        val,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)
    )
}

pub(crate) fn is_populated_json(val: &Value) -> bool {
    match val {
        Value::Null => false,
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
        Value::Bool(_) | Value::Number(_) | Value::String(_) => true,
    }
}

pub(crate) fn unclassified(target: &str, detail: &str) -> CaptureError {
    CaptureError::UnclassifiedOrMalformed {
        target: target.to_owned(),
        detail: detail.to_owned(),
    }
}

fn find_existing_key(obj: &Map<String, Value>, proto_field: &str) -> Option<String> {
    let camel = snake_to_camel(proto_field);
    if obj.contains_key(&camel) {
        Some(camel)
    } else if obj.contains_key(proto_field) {
        Some(proto_field.to_owned())
    } else {
        None
    }
}

fn find_or_camel_key(obj: &Map<String, Value>, proto_field: &str) -> String {
    find_existing_key(obj, proto_field).unwrap_or_else(|| snake_to_camel(proto_field))
}

fn full_message_name(package: &str, message: &str) -> String {
    if package.is_empty() {
        message.to_owned()
    } else {
        format!("{package}.{message}")
    }
}

fn snake_to_camel(snake: &str) -> String {
    let mut out = String::with_capacity(snake.len());
    let mut upper_next = false;
    for ch in snake.chars() {
        if ch == '_' {
            upper_next = true;
        } else if upper_next {
            for u in ch.to_uppercase() {
                out.push(u);
            }
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}
