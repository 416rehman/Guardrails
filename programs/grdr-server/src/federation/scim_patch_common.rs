// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Deserializer};
use serde_json::Value;

use super::scim_protocol::ScimError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScimPatchOpKind {
    Add,
    Replace,
    Remove,
}

#[derive(Debug, Deserialize)]
pub struct ScimPatchOperation {
    pub op: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub value: Option<Value>,
}

#[derive(Debug, Deserialize)]
pub struct ScimPatchRequest {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub schemas: Vec<String>,
    #[serde(
        rename = "Operations",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub operations: Vec<ScimPatchOperation>,
}

pub fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

pub fn has_control_chars(raw: &str) -> bool {
    raw.chars().any(char::is_control)
}

pub fn validate_bounded_text(
    raw: &str,
    field: &str,
    max_chars: usize,
    allow_empty: bool,
) -> Result<String, ScimError> {
    if has_control_chars(raw) {
        return Err(ScimError::invalid_value(format!(
            "{field} contains invalid control characters"
        )));
    }
    let trimmed = raw.trim();
    if !allow_empty && trimmed.is_empty() {
        return Err(ScimError::invalid_value(format!(
            "{field} must be a non-empty string"
        )));
    }
    if trimmed.chars().count() > max_chars {
        return Err(ScimError::invalid_value(format!(
            "{field} exceeds maximum length of {max_chars} characters"
        )));
    }
    Ok(trimmed.to_owned())
}

pub fn validate_patch_envelope(
    patch: &ScimPatchRequest,
    patch_urn: &str,
    max_ops: usize,
) -> Result<(), ScimError> {
    if !patch.schemas.is_empty() && !patch.schemas.iter().any(|s| s == patch_urn) {
        return Err(ScimError::invalid_value(format!(
            "PATCH schemas must include `{patch_urn}`"
        )));
    }
    if patch.operations.is_empty() {
        return Err(ScimError::invalid_value(
            "SCIM PatchOp requires at least one operation in Operations",
        ));
    }
    if patch.operations.len() > max_ops {
        return Err(ScimError::invalid_value(format!(
            "SCIM PatchOp exceeds maximum {max_ops} operations"
        )));
    }
    Ok(())
}

pub fn parse_patch_op(raw: &str, allowed: &[String]) -> Result<ScimPatchOpKind, ScimError> {
    if !allowed.iter().any(|a| a.eq_ignore_ascii_case(raw)) {
        return Err(ScimError::invalid_value(format!(
            "unsupported SCIM PATCH op `{raw}`"
        )));
    }
    if raw.eq_ignore_ascii_case("add") {
        Ok(ScimPatchOpKind::Add)
    } else if raw.eq_ignore_ascii_case("replace") {
        Ok(ScimPatchOpKind::Replace)
    } else if raw.eq_ignore_ascii_case("remove") {
        Ok(ScimPatchOpKind::Remove)
    } else {
        Err(ScimError::invalid_value(format!(
            "unsupported SCIM PATCH op `{raw}`"
        )))
    }
}

pub fn normalize_path<'a>(raw: &'a str, schema_urn: &str) -> &'a str {
    let trimmed = raw.trim();
    if let Some(prefix) = trimmed.get(..schema_urn.len())
        && prefix.eq_ignore_ascii_case(schema_urn)
        && let Some(rest) = trimmed.get(schema_urn.len()..)
        && let Some(attr) = rest.strip_prefix(':')
    {
        return attr.trim();
    }
    trimmed
}

/// A JSON boolean, or the strings `"true"` and `"false"` in any case, which Microsoft Entra
/// ID sends for boolean attributes.
pub fn parse_bool(value: Option<&Value>) -> Option<bool> {
    match value? {
        Value::Bool(flag) => Some(*flag),
        Value::String(text) if text.eq_ignore_ascii_case("true") => Some(true),
        Value::String(text) if text.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

pub fn require_non_empty_str(
    value: Option<&Value>,
    field: &str,
    max_chars: usize,
) -> Result<String, ScimError> {
    let raw = value
        .and_then(Value::as_str)
        .ok_or_else(|| ScimError::invalid_value(format!("{field} must be a non-empty string")))?;
    validate_bounded_text(raw, field, max_chars, false)
}

pub fn parse_optional_trimmed_str(
    value: Option<&Value>,
    field: &str,
    max_chars: usize,
) -> Result<Option<String>, ScimError> {
    match value {
        Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let clean = validate_bounded_text(raw, field, max_chars, true)?;
            Ok((!clean.is_empty()).then_some(clean))
        }
        _ => Err(ScimError::invalid_value(format!(
            "{field} must be a string or null"
        ))),
    }
}

pub fn parse_bracket_path<'a>(path: &'a str, base: &str) -> Option<(&'a str, Option<&'a str>)> {
    let prefix = path.get(..base.len())?;
    if !prefix.eq_ignore_ascii_case(base) {
        return None;
    }
    let after = path.get(base.len()..)?.strip_prefix('[')?;
    let close = after.find(']')?;
    let selector = after.get(..close)?;
    let tail = after.get(close.saturating_add(1)..)?.trim();
    if tail.is_empty() {
        Some((selector, None))
    } else {
        Some((selector, Some(tail.strip_prefix('.')?.trim())))
    }
}

pub fn parse_value_filter_eq(selector: &str, expected_attr: &str) -> Option<String> {
    let trimmed = selector.trim();
    let ws1 = trimmed.find(char::is_whitespace)?;
    let attr = trimmed.get(..ws1)?.trim();
    if !attr.eq_ignore_ascii_case(expected_attr) {
        return None;
    }
    let after_attr = trimmed.get(ws1..)?.trim_start();
    let ws2 = after_attr.find(char::is_whitespace)?;
    let op = after_attr.get(..ws2)?.trim();
    if !op.eq_ignore_ascii_case("eq") {
        return None;
    }
    let val_slice = after_attr.get(ws2..)?.trim();
    serde_json::from_str::<String>(val_slice)
        .ok()
        .filter(|s| !s.trim().is_empty() && !has_control_chars(s))
}

pub fn is_primary_true_selector(selector: &str) -> bool {
    let mut parts = selector.split_whitespace();
    parts
        .next()
        .is_some_and(|a| a.eq_ignore_ascii_case("primary"))
        && parts.next().is_some_and(|o| o.eq_ignore_ascii_case("eq"))
        && parts.next().is_some_and(|v| v.eq_ignore_ascii_case("true"))
        && parts.next().is_none()
}
