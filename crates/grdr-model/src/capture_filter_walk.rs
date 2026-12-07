// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Stage 1 (capture transforms) and Stage 2 (withholding filter) walkers for `capture_filter`.

use std::collections::BTreeSet;

use grdr_crypto::{encode_lower_hex, hmac_sha256};
use grdr_schema::CommitmentClass;
use grdr_schema::capture::{CaptureDisposition, CaptureLevelSpec};
use grdr_schema::registry::RegistryFieldSpec;
use serde_json::Value;

use crate::capture_filter::{CaptureError, CaptureKeys};
use crate::capture_filter_index::{
    FieldRoute, RegistryIndex, effective_disposition, has_valid_classification, is_json_primitive,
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
    pub(crate) redaction_count: usize,
}

pub(crate) struct Stage2Ctx<'a> {
    pub(crate) index: &'a RegistryIndex,
    pub(crate) level: &'a CaptureLevelSpec,
    pub(crate) withheld_fields: BTreeSet<String>,
    pub(crate) withheld_classes: BTreeSet<CommitmentClass>,
}

pub(crate) fn run_stage1_message(
    msg_name: &str,
    val: &mut Value,
    ctx: &mut Stage1Ctx<'_>,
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
        let disp = effective_disposition(ctx.level, spec);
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
        let disp = effective_disposition(ctx.level, spec);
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
            match resolve_route(msg_name, spec, ctx.index) {
                FieldRoute::RegisteredMessage(sub_msg) => {
                    walk_stage2_submessage(&sub_msg, spec.repeated, child_val, ctx)?;
                }
                FieldRoute::ForeignFlattened(flat_msg) if child_val.is_object() => {
                    walk_stage2_submessage(&flat_msg, spec.repeated, child_val, ctx)?;
                }
                FieldRoute::ForeignFlattened(_) | FieldRoute::MapEntry | FieldRoute::Leaf => {}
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
    match resolve_route(parent_msg, spec, ctx.index) {
        FieldRoute::RegisteredMessage(sub_msg) => {
            walk_stage1_message_value(spec, &sub_msg, val, ctx)
        }
        FieldRoute::ForeignFlattened(flat_msg) => {
            if val.is_object() {
                walk_stage1_message_value(spec, &flat_msg, val, ctx)
            } else if !spec.repeated && is_json_primitive(val) {
                apply_stage1_scalar(disp, val, ctx)
            } else {
                Err(unclassified(
                    spec.path,
                    "unexpected JSON shape for foreign message field",
                ))
            }
        }
        FieldRoute::MapEntry => walk_stage1_map_value(spec, disp, val, ctx),
        FieldRoute::Leaf => walk_stage1_leaf_value(spec, disp, val, ctx),
    }
}

fn walk_stage1_message_value(
    spec: &'static RegistryFieldSpec,
    sub_msg: &str,
    val: &mut Value,
    ctx: &mut Stage1Ctx<'_>,
) -> Result<(), CaptureError> {
    if spec.repeated {
        let Some(items) = val.as_array_mut() else {
            return Err(unclassified(
                spec.path,
                "repeated message field must be a JSON array",
            ));
        };
        for item in items {
            run_stage1_message(sub_msg, item, ctx)?;
        }
        Ok(())
    } else {
        run_stage1_message(sub_msg, val, ctx)
    }
}

fn walk_stage1_map_value(
    spec: &'static RegistryFieldSpec,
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
    for entry_val in map.values_mut() {
        apply_stage1_arbitrary_value(disp, entry_val, ctx)?;
    }
    Ok(())
}

fn apply_stage1_arbitrary_value(
    disp: CaptureDisposition,
    val: &mut Value,
    ctx: &mut Stage1Ctx<'_>,
) -> Result<(), CaptureError> {
    match val {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
        Value::String(_) => apply_stage1_scalar(disp, val, ctx),
        Value::Array(items) => {
            for item in items {
                apply_stage1_arbitrary_value(disp, item, ctx)?;
            }
            Ok(())
        }
        Value::Object(obj) => {
            for item in obj.values_mut() {
                apply_stage1_arbitrary_value(disp, item, ctx)?;
            }
            Ok(())
        }
    }
}

fn walk_stage1_leaf_value(
    spec: &'static RegistryFieldSpec,
    disp: CaptureDisposition,
    val: &mut Value,
    ctx: &mut Stage1Ctx<'_>,
) -> Result<(), CaptureError> {
    if spec.repeated {
        let Some(items) = val.as_array_mut() else {
            return Err(unclassified(
                spec.path,
                "repeated scalar field must be a JSON array",
            ));
        };
        for item in items {
            if !is_json_primitive(item) {
                return Err(unclassified(
                    spec.path,
                    "repeated scalar element must be a JSON primitive",
                ));
            }
            apply_stage1_scalar(disp, item, ctx)?;
        }
        Ok(())
    } else if is_json_primitive(val) {
        apply_stage1_scalar(disp, val, ctx)
    } else {
        Err(unclassified(
            spec.path,
            "scalar field cannot hold a JSON object or array",
        ))
    }
}

fn apply_stage1_scalar(
    disp: CaptureDisposition,
    val: &mut Value,
    ctx: &mut Stage1Ctx<'_>,
) -> Result<(), CaptureError> {
    let Value::String(text) = val else {
        return Ok(());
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
