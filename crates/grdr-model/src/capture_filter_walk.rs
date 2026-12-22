// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Stage 1 (capture transforms) and Stage 2 (withholding filter) walkers for `capture_filter`.

use std::collections::BTreeSet;

use grdr_crypto::{encode_lower_hex, hmac_sha256};
use grdr_schema::capture::{CaptureDisposition, CaptureLevelSpec, PendingReclassificationHold};
use grdr_schema::registry::{RegistryFieldSpec, RegistryMapSpec};
use grdr_schema::{CommitmentClass, DataClass};
use serde_json::Value;

use crate::capture_filter::{CaptureError, CaptureKeys};
use crate::capture_filter_index::{
    FieldRoute, RegistryIndex, effective_disposition_with_holds, has_valid_classification,
    is_populated_json, resolve_route, unclassified,
};
use crate::secret_markers::{SecretMarkerPack, SecretSpans};
use crate::secret_spans::merge_spans;

const REDACTION_MARKER_PREFIX: &str = "[[grdr:";

pub(crate) struct Stage1Ctx<'a> {
    pub(crate) index: &'a RegistryIndex,
    pub(crate) level: &'a CaptureLevelSpec,
    pub(crate) keys: &'a CaptureKeys,
    pub(crate) markers: Option<&'a SecretMarkerPack>,
    pub(crate) holds: &'a [PendingReclassificationHold],
    pub(crate) redaction_count: usize,
}

pub(crate) struct Stage2Ctx<'a> {
    pub(crate) index: &'a RegistryIndex,
    pub(crate) level: &'a CaptureLevelSpec,
    pub(crate) holds: &'a [PendingReclassificationHold],
    pub(crate) withheld_fields: BTreeSet<String>,
    pub(crate) withheld_classes: BTreeSet<CommitmentClass>,
}

pub(crate) fn run_stage1_message(
    msg_name: &str,
    val: &mut Value,
    ctx: &mut Stage1Ctx<'_>,
    in_withheld: bool,
) -> Result<(), CaptureError> {
    let Some(schema) = ctx.index.messages.get(msg_name) else {
        return Err(unclassified(
            msg_name,
            "message is not present in schema field registry",
        ));
    };
    let Some(obj) = val.as_object_mut() else {
        return Err(unclassified(
            msg_name,
            "registered message must serialize as a JSON object",
        ));
    };
    for (json_key, field_val) in obj.iter_mut() {
        let Some(&spec) = schema.by_json_key.get(json_key.as_str()) else {
            return Err(unclassified(
                &format!("{msg_name}.{json_key}"),
                "field has no entry in schema field registry",
            ));
        };
        if !has_valid_classification(spec) {
            return Err(unclassified(
                spec.path,
                "field carries unspecified or inconsistent data class",
            ));
        }
        let disp = if in_withheld {
            CaptureDisposition::Withheld
        } else {
            effective_disposition_with_holds(ctx.level, spec, ctx.holds)
        };
        run_stage1_field(msg_name, spec, disp, field_val, ctx)?;
    }
    Ok(())
}

pub(crate) fn run_stage2_message(
    msg_name: &str,
    val: &mut Value,
    ctx: &mut Stage2Ctx<'_>,
) -> Result<(), CaptureError> {
    let Some(schema) = ctx.index.messages.get(msg_name) else {
        return Err(unclassified(
            msg_name,
            "message is not present in schema field registry",
        ));
    };
    let Some(obj) = val.as_object_mut() else {
        return Ok(());
    };

    let keys_snapshot: Vec<String> = obj.keys().cloned().collect();
    for json_key in keys_snapshot {
        let Some(&spec) = schema.by_json_key.get(json_key.as_str()) else {
            return Err(unclassified(
                &format!("{msg_name}.{json_key}"),
                "field has no entry in schema field registry",
            ));
        };
        let disp = effective_disposition_with_holds(ctx.level, spec, ctx.holds);
        if disp == CaptureDisposition::Withheld {
            if let Some(removed) = obj.remove(&json_key)
                && is_populated_json(&removed)
            {
                ctx.withheld_fields.insert(spec.path.to_owned());
                ctx.withheld_classes.insert(spec.commitment_class);
            }
            continue;
        }
        if let Some(child_val) = obj.get_mut(&json_key)
            && !child_val.is_null()
        {
            match resolve_route(msg_name, spec, ctx.index)? {
                FieldRoute::RegisteredMessage(sub_msg) => {
                    walk_stage2_submessage(&sub_msg, spec.repeated, child_val, ctx)?;
                }
                FieldRoute::ForeignFlattened(flat_msg) => {
                    walk_stage2_foreign(spec.repeated, &flat_msg, child_val, ctx)?;
                }
                FieldRoute::MapEntry(map_spec) => {
                    walk_stage2_map_value(map_spec, child_val, ctx)?;
                }
                FieldRoute::Leaf => {}
            }
        }
    }
    Ok(())
}

fn run_stage1_field(
    parent_msg: &str,
    spec: &'static RegistryFieldSpec,
    disp: CaptureDisposition,
    val: &mut Value,
    ctx: &mut Stage1Ctx<'_>,
) -> Result<(), CaptureError> {
    if val.is_null() {
        return Ok(());
    }
    let child_withheld = disp == CaptureDisposition::Withheld;
    match resolve_route(parent_msg, spec, ctx.index)? {
        FieldRoute::RegisteredMessage(sub_msg) => {
            walk_stage1_message_value(spec, &sub_msg, val, ctx, child_withheld)
        }
        FieldRoute::ForeignFlattened(flat_msg) => {
            walk_stage1_foreign(spec, &flat_msg, disp, val, ctx)
        }
        FieldRoute::MapEntry(map_spec) => walk_stage1_map_value(spec, map_spec, disp, val, ctx),
        FieldRoute::Leaf => walk_stage1_leaf_value(spec, disp, val, ctx),
    }
}

fn walk_stage1_foreign(
    spec: &'static RegistryFieldSpec,
    flat_msg: &str,
    disp: CaptureDisposition,
    val: &mut Value,
    ctx: &mut Stage1Ctx<'_>,
) -> Result<(), CaptureError> {
    let child_withheld = disp == CaptureDisposition::Withheld;
    let string_json_ok = is_string_json_foreign_type(spec.type_name);
    if spec.repeated {
        let Some(items) = val.as_array_mut() else {
            return Err(unclassified(
                spec.path,
                "repeated foreign message field must be a JSON array",
            ));
        };
        for item in items {
            if item.is_object() {
                run_stage1_message(flat_msg, item, ctx, child_withheld)?;
            } else if string_json_ok && item.is_string() {
                apply_stage1_scalar(spec, "string", disp, item, ctx)?;
            } else {
                return Err(unclassified(
                    spec.path,
                    "unexpected JSON shape for foreign message element",
                ));
            }
        }
        Ok(())
    } else if val.is_object() {
        run_stage1_message(flat_msg, val, ctx, child_withheld)
    } else if string_json_ok && val.is_string() {
        apply_stage1_scalar(spec, "string", disp, val, ctx)
    } else {
        Err(unclassified(
            spec.path,
            "unexpected JSON shape for foreign message field",
        ))
    }
}

fn is_string_json_foreign_type(type_name: Option<&str>) -> bool {
    matches!(
        type_name,
        Some("google.protobuf.Timestamp" | "google.protobuf.Duration")
    )
}

fn walk_stage1_message_value(
    spec: &'static RegistryFieldSpec,
    sub_msg: &str,
    val: &mut Value,
    ctx: &mut Stage1Ctx<'_>,
    in_withheld: bool,
) -> Result<(), CaptureError> {
    if spec.repeated {
        let Some(items) = val.as_array_mut() else {
            return Err(unclassified(
                spec.path,
                "repeated message field must be a JSON array",
            ));
        };
        for item in items {
            run_stage1_message(sub_msg, item, ctx, in_withheld)?;
        }
        Ok(())
    } else {
        run_stage1_message(sub_msg, val, ctx, in_withheld)
    }
}

fn walk_stage1_map_value(
    spec: &'static RegistryFieldSpec,
    map_spec: RegistryMapSpec,
    disp: CaptureDisposition,
    val: &mut Value,
    ctx: &mut Stage1Ctx<'_>,
) -> Result<(), CaptureError> {
    let Some(map) = val.as_object_mut() else {
        return Err(unclassified(
            spec.path,
            "ProtoJSON map field must serialize as a JSON object",
        ));
    };
    let in_withheld = disp == CaptureDisposition::Withheld;
    let mut keys: Vec<String> = map.keys().cloned().collect();
    keys.sort();
    for k in keys {
        if !is_valid_map_key(map_spec.key_type, &k) {
            return Err(unclassified(
                spec.path,
                "map key does not match declared key type",
            ));
        }
        let Some(entry_val) = map.get_mut(&k) else {
            continue;
        };
        if map_spec.value_type == "message" {
            let Some(sub_msg) = map_spec.value_type_name else {
                return Err(unclassified(
                    spec.path,
                    "map message value is missing value_type_name",
                ));
            };
            run_stage1_message(sub_msg, entry_val, ctx, in_withheld)?;
        } else {
            apply_stage1_scalar(spec, map_spec.value_type, disp, entry_val, ctx)?;
        }
    }
    Ok(())
}

fn walk_stage2_foreign(
    repeated: bool,
    flat_msg: &str,
    val: &mut Value,
    ctx: &mut Stage2Ctx<'_>,
) -> Result<(), CaptureError> {
    if repeated {
        if let Some(items) = val.as_array_mut() {
            for item in items {
                if item.is_object() {
                    run_stage2_message(flat_msg, item, ctx)?;
                }
            }
        }
        Ok(())
    } else if val.is_object() {
        run_stage2_message(flat_msg, val, ctx)
    } else {
        Ok(())
    }
}

fn walk_stage2_map_value(
    map_spec: RegistryMapSpec,
    val: &mut Value,
    ctx: &mut Stage2Ctx<'_>,
) -> Result<(), CaptureError> {
    let Some(sub_msg) = map_spec.value_type_name else {
        return Ok(());
    };
    if map_spec.value_type != "message" {
        return Ok(());
    }
    if let Some(entries) = val.as_object_mut() {
        for entry_val in entries.values_mut() {
            if !entry_val.is_null() {
                run_stage2_message(sub_msg, entry_val, ctx)?;
            }
        }
    }
    Ok(())
}

fn is_valid_map_key(key_type: &str, key: &str) -> bool {
    match key_type {
        "string" => true,
        "bool" => matches!(key, "true" | "false"),
        "int32" | "sint32" | "sfixed32" => key.parse::<i32>().is_ok(),
        "int64" | "sint64" | "sfixed64" => key.parse::<i64>().is_ok(),
        "uint32" | "fixed32" => key.parse::<u32>().is_ok(),
        "uint64" | "fixed64" => key.parse::<u64>().is_ok(),
        _ => false,
    }
}

fn is_valid_scalar_value(scalar_type: &str, val: &Value) -> bool {
    match scalar_type {
        "string" | "bytes" => val.is_string(),
        "bool" => val.is_boolean(),
        "int32" | "sint32" | "sfixed32" => {
            val.as_i64().and_then(|v| i32::try_from(v).ok()).is_some()
        }
        "uint32" | "fixed32" => val.as_u64().and_then(|v| u32::try_from(v).ok()).is_some(),
        "int64" | "sint64" | "sfixed64" => {
            val.is_i64() || val.as_str().is_some_and(|s| s.parse::<i64>().is_ok())
        }
        "uint64" | "fixed64" => {
            val.is_u64() || val.as_str().is_some_and(|s| s.parse::<u64>().is_ok())
        }
        "float" | "double" => {
            val.is_number()
                || val
                    .as_str()
                    .is_some_and(|s| matches!(s, "NaN" | "Infinity" | "-Infinity"))
        }
        "enum" => val.is_string() || val.as_i64().and_then(|v| i32::try_from(v).ok()).is_some(),
        _ => false,
    }
}

fn walk_stage1_leaf_value(
    spec: &'static RegistryFieldSpec,
    disp: CaptureDisposition,
    val: &mut Value,
    ctx: &mut Stage1Ctx<'_>,
) -> Result<(), CaptureError> {
    let Some(scalar_type) = spec.scalar_type else {
        return Err(unclassified(
            spec.path,
            "scalar field is missing scalar_type metadata",
        ));
    };
    if spec.repeated {
        let Some(items) = val.as_array_mut() else {
            return Err(unclassified(
                spec.path,
                "repeated scalar field must be a JSON array",
            ));
        };
        for item in items {
            apply_stage1_scalar(spec, scalar_type, disp, item, ctx)?;
        }
        Ok(())
    } else {
        apply_stage1_scalar(spec, scalar_type, disp, val, ctx)
    }
}

fn apply_stage1_scalar(
    spec: &'static RegistryFieldSpec,
    scalar_type: &str,
    disp: CaptureDisposition,
    val: &mut Value,
    ctx: &mut Stage1Ctx<'_>,
) -> Result<(), CaptureError> {
    if !is_valid_scalar_value(scalar_type, val) {
        return Err(unclassified(
            spec.path,
            "scalar value does not match declared proto scalar type",
        ));
    }
    if matches!(
        disp,
        CaptureDisposition::Full | CaptureDisposition::Withheld
    ) {
        return Ok(());
    }
    if !matches!(scalar_type, "string" | "bytes") {
        if matches!(spec.data_class, DataClass::Identifier | DataClass::Content) {
            return Err(unclassified(
                spec.path,
                "non-string scalar cannot carry identifier/content protection",
            ));
        }
        return Ok(());
    }
    let Value::String(text) = val else {
        return Err(unclassified(
            spec.path,
            "expected JSON string for string/bytes scalar field",
        ));
    };
    match disp {
        CaptureDisposition::Full | CaptureDisposition::Withheld => {}
        CaptureDisposition::Pseudonymous => {
            *text = encode_lower_hex(&hmac_sha256(&ctx.keys.pseudonym_key, text.as_bytes()));
        }
        CaptureDisposition::DigestOnly => {
            *text = encode_lower_hex(&hmac_sha256(&ctx.keys.digest_key, text.as_bytes()));
        }
        CaptureDisposition::Redacted => {
            let Some(pack) = ctx.markers else {
                return Err(CaptureError::SecretMarkers(
                    "missing secret marker pack for Redacted disposition".into(),
                ));
            };
            *text = redact_text_with_markers(text, pack, &mut ctx.redaction_count);
        }
    }
    Ok(())
}

fn redact_text_with_markers(text: &str, pack: &SecretMarkerPack, next_idx: &mut usize) -> String {
    let mut spans = match pack.find_secret_spans(text) {
        SecretSpans::Unlocated => {
            let idx = *next_idx;
            *next_idx = next_idx.saturating_add(1);
            return format!("{REDACTION_MARKER_PREFIX}r:{idx}]]");
        }
        SecretSpans::None => Vec::new(),
        SecretSpans::Located(found) => found,
    };

    for (pos, _) in text.match_indices(REDACTION_MARKER_PREFIX) {
        let end = pos.saturating_add(REDACTION_MARKER_PREFIX.len());
        let already_covered = spans.iter().any(|&(s, e)| pos >= s && end <= e);
        if !already_covered {
            spans.push((pos, end));
        }
    }

    if spans.is_empty() {
        return text.to_owned();
    }

    let merged = merge_spans(spans);
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (start, end) in merged {
        out.push_str(text.get(cursor..start).unwrap_or(""));
        let idx = *next_idx;
        *next_idx = next_idx.saturating_add(1);
        out.push_str(&format!("{REDACTION_MARKER_PREFIX}r:{idx}]]"));
        cursor = end;
    }
    out.push_str(text.get(cursor..).unwrap_or(""));
    out
}

fn walk_stage2_submessage(
    sub_msg: &str,
    repeated: bool,
    val: &mut Value,
    ctx: &mut Stage2Ctx<'_>,
) -> Result<(), CaptureError> {
    if repeated {
        if let Some(items) = val.as_array_mut() {
            for item in items {
                run_stage2_message(sub_msg, item, ctx)?;
            }
        }
        Ok(())
    } else {
        run_stage2_message(sub_msg, val, ctx)
    }
}
