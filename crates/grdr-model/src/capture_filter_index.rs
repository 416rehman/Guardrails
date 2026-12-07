// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Registry index, ProtoJSON key routing, and Redaction container projection for `capture_filter`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use grdr_proto::canonical::common_types::Redaction;
use grdr_schema::capture::{CaptureDisposition, CaptureLevelSpec, has_reclassification_hold};
use grdr_schema::registry::{REGISTERED_FIELDS, RegistryFieldSpec};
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

pub(crate) enum FieldRoute {
    Leaf,
    RegisteredMessage(String),
    ForeignFlattened(String),
    MapEntry,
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

pub(crate) fn effective_disposition(
    level: &CaptureLevelSpec,
    spec: &'static RegistryFieldSpec,
) -> CaptureDisposition {
    let base = level.for_class(spec.commitment_class);
    let held = has_reclassification_hold(spec.path)
        || has_reclassification_hold(spec.commitment_class.wire_name());
    if !held {
        return base;
    }
    match spec.data_class {
        DataClass::Content => CaptureDisposition::Withheld,
        DataClass::Identifier if base == CaptureDisposition::Full => {
            CaptureDisposition::Pseudonymous
        }
        _ => base,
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
            let key = find_or_camel_key(obj, spec.field);
            obj.insert(key, redaction_val.clone());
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
                            redaction_msg,
                            sub_msg,
                            item,
                            redaction_val,
                        )?;
                    }
                }
            } else {
                inject_redaction_containers(index, redaction_msg, sub_msg, child, redaction_val)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn resolve_route(
    parent_msg: &str,
    spec: &'static RegistryFieldSpec,
    index: &RegistryIndex,
) -> FieldRoute {
    let Some(tn) = spec.type_name else {
        return FieldRoute::Leaf;
    };
    if index.messages.contains_key(tn) {
        return FieldRoute::RegisteredMessage(tn.to_owned());
    }
    let flat_name = format!("{parent_msg}.{}", spec.field);
    if index.messages.contains_key(&flat_name) {
        return FieldRoute::ForeignFlattened(flat_name);
    }
    if spec.repeated {
        return FieldRoute::MapEntry;
    }
    FieldRoute::Leaf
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
