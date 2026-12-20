// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::Deserialize;
use serde_json::Value;

use super::scim_patch_common::{
    ScimPatchOpKind, ScimPatchRequest, is_primary_true_selector, normalize_path, parse_bool,
    parse_bracket_path, parse_optional_trimmed_str, parse_patch_op, parse_value_filter_eq,
    require_non_empty_str, validate_bounded_text, validate_patch_envelope,
};
use super::scim_protocol::{ScimError, scim_contract};
use super::types::{ScimEmailValue, ScimNameValue, ScimUserRecord};

#[derive(Debug, Deserialize)]
pub struct ScimEmailInput {
    pub value: String,
    #[serde(rename = "type", default)]
    pub email_type: Option<String>,
    #[serde(default)]
    pub primary: Option<bool>,
}

enum EmailSelector {
    ByType(String),
    ByValue(String),
    PrimaryTrue,
}

impl EmailSelector {
    fn parse(selector: &str) -> Option<Self> {
        if let Some(t) = parse_value_filter_eq(selector, "type") {
            Some(Self::ByType(t))
        } else if let Some(v) = parse_value_filter_eq(selector, "value") {
            Some(Self::ByValue(v))
        } else if is_primary_true_selector(selector) {
            Some(Self::PrimaryTrue)
        } else {
            None
        }
    }

    fn matches(&self, email: &ScimEmailValue) -> bool {
        match self {
            Self::ByType(expected) => email
                .email_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case(expected)),
            Self::ByValue(expected) => email.value.eq_ignore_ascii_case(expected),
            Self::PrimaryTrue => email.primary == Some(true),
        }
    }
}

pub fn apply_user_patch(
    user: &mut ScimUserRecord,
    patch: &ScimPatchRequest,
    max_id_chars: usize,
) -> Result<(), ScimError> {
    let contract = scim_contract()?;
    validate_patch_envelope(
        patch,
        &contract.protocol.schemas.patch_op,
        contract.protocol.max_patch_operations,
    )?;
    let user_schema = contract.protocol.schemas.core_user.as_str();
    for op in &patch.operations {
        let kind = parse_patch_op(&op.op, &contract.protocol.supported_patch_ops)?;
        match op.path.as_deref().map(|p| normalize_path(p, user_schema)) {
            None | Some("") => {
                apply_user_root_patch(user, kind, op.value.as_ref(), user_schema, max_id_chars)?;
            }
            Some(path) => {
                apply_user_attr(user, kind, path, op.value.as_ref(), max_id_chars)?;
            }
        }
    }
    Ok(())
}

pub fn normalize_emails(
    raw_emails: Vec<ScimEmailInput>,
    max_id_chars: usize,
) -> Result<Vec<ScimEmailValue>, ScimError> {
    let max_email = max_id_chars.saturating_mul(5);
    let mut out = Vec::with_capacity(raw_emails.len());
    for item in raw_emails {
        let value = validate_bounded_text(&item.value, "emails.value", max_email, false)?;
        let email_type = match item.email_type {
            Some(t) => {
                let clean = validate_bounded_text(&t, "emails.type", max_id_chars, true)?;
                (!clean.is_empty()).then_some(clean)
            }
            None => None,
        };
        out.push(ScimEmailValue {
            value,
            email_type,
            primary: item.primary,
        });
    }
    Ok(out)
}

pub fn validate_name_value(
    name: ScimNameValue,
    max_id_chars: usize,
) -> Result<ScimNameValue, ScimError> {
    let max_len = max_id_chars.saturating_mul(4);
    let validate_part = |part: Option<String>, field: &str| -> Result<Option<String>, ScimError> {
        match part {
            Some(raw) => {
                let clean = validate_bounded_text(&raw, field, max_len, true)?;
                Ok((!clean.is_empty()).then_some(clean))
            }
            None => Ok(None),
        }
    };
    Ok(ScimNameValue {
        formatted: validate_part(name.formatted, "name.formatted")?,
        family_name: validate_part(name.family_name, "name.familyName")?,
        given_name: validate_part(name.given_name, "name.givenName")?,
    })
}

fn apply_user_root_patch(
    user: &mut ScimUserRecord,
    kind: ScimPatchOpKind,
    value: Option<&Value>,
    user_schema: &str,
    max_id_chars: usize,
) -> Result<(), ScimError> {
    if kind == ScimPatchOpKind::Remove {
        return Err(ScimError::invalid_path(
            "SCIM remove operation requires path",
        ));
    }
    let obj = value.and_then(Value::as_object).ok_or_else(|| {
        ScimError::invalid_value("root PATCH without path requires a JSON object")
    })?;
    for (key, val) in obj {
        let norm_key = normalize_path(key, user_schema);
        if norm_key.eq_ignore_ascii_case("id") {
            if val.as_str() != Some(user.id.as_str()) {
                return Err(ScimError::mutability("SCIM id attribute is immutable"));
            }
            continue;
        }
        if norm_key.eq_ignore_ascii_case("schemas") || norm_key.eq_ignore_ascii_case("meta") {
            continue;
        }
        apply_user_attr(user, kind, norm_key, Some(val), max_id_chars)?;
    }
    Ok(())
}

fn apply_user_attr(
    user: &mut ScimUserRecord,
    kind: ScimPatchOpKind,
    path: &str,
    value: Option<&Value>,
    max_id_chars: usize,
) -> Result<(), ScimError> {
    let lc = path.to_ascii_lowercase();
    if lc == "id" || lc == "schemas" || lc == "meta" || lc.starts_with("meta.") {
        return Err(ScimError::mutability(format!(
            "SCIM attribute `{path}` is immutable or readOnly"
        )));
    }
    if lc == "username" {
        if kind == ScimPatchOpKind::Remove {
            return Err(ScimError::invalid_value("userName cannot be removed"));
        }
        user.user_name = require_non_empty_str(value, "userName", max_id_chars.saturating_mul(4))?;
        return Ok(());
    }
    if lc == "externalid" {
        user.external_id = match kind {
            ScimPatchOpKind::Remove => None,
            ScimPatchOpKind::Add | ScimPatchOpKind::Replace => {
                parse_optional_trimmed_str(value, "externalId", max_id_chars)?
            }
        };
        return Ok(());
    }
    if lc == "displayname" {
        user.display_name = match kind {
            ScimPatchOpKind::Remove => None,
            ScimPatchOpKind::Add | ScimPatchOpKind::Replace => {
                parse_optional_trimmed_str(value, "displayName", max_id_chars.saturating_mul(4))?
            }
        };
        return Ok(());
    }
    if lc == "active" {
        if kind == ScimPatchOpKind::Remove {
            return Err(ScimError::invalid_value("active cannot be removed"));
        }
        user.active = parse_bool(value)
            .ok_or_else(|| ScimError::invalid_value("active must be a boolean"))?;
        return Ok(());
    }
    if lc == "name" || lc.starts_with("name.") {
        return apply_user_name_attr(user, kind, &lc, value, max_id_chars);
    }
    if lc == "emails" || lc.starts_with("emails[") {
        return apply_user_emails_attr(user, kind, path, value, max_id_chars);
    }
    Err(ScimError::invalid_path(format!(
        "unsupported User PATCH path `{path}`"
    )))
}

fn apply_user_name_attr(
    user: &mut ScimUserRecord,
    kind: ScimPatchOpKind,
    lc_path: &str,
    value: Option<&Value>,
    max_id_chars: usize,
) -> Result<(), ScimError> {
    if lc_path == "name" {
        if kind == ScimPatchOpKind::Remove {
            user.name = None;
            return Ok(());
        }
        let val = value.ok_or_else(|| ScimError::invalid_value("name object required"))?;
        let raw_name: ScimNameValue = serde_json::from_value(val.clone())
            .map_err(|err| ScimError::invalid_value(format!("invalid name object: {err}")))?;
        let parsed = validate_name_value(raw_name, max_id_chars)?;
        if kind == ScimPatchOpKind::Add
            && let Some(existing) = user.name.as_mut()
        {
            if parsed.formatted.is_some() {
                existing.formatted = parsed.formatted;
            }
            if parsed.family_name.is_some() {
                existing.family_name = parsed.family_name;
            }
            if parsed.given_name.is_some() {
                existing.given_name = parsed.given_name;
            }
        } else {
            user.name = Some(parsed);
        }
        return Ok(());
    }
    let next_val = match kind {
        ScimPatchOpKind::Remove => None,
        ScimPatchOpKind::Add | ScimPatchOpKind::Replace => {
            parse_optional_trimmed_str(value, lc_path, max_id_chars.saturating_mul(4))?
        }
    };
    let name = user.name.get_or_insert_with(ScimNameValue::default);
    match lc_path {
        "name.formatted" => name.formatted = next_val,
        "name.familyname" => name.family_name = next_val,
        "name.givenname" => name.given_name = next_val,
        _ => {
            return Err(ScimError::invalid_path(format!(
                "unsupported User name path `{lc_path}`"
            )));
        }
    }
    Ok(())
}

fn apply_user_emails_attr(
    user: &mut ScimUserRecord,
    kind: ScimPatchOpKind,
    path: &str,
    value: Option<&Value>,
    max_id_chars: usize,
) -> Result<(), ScimError> {
    if path.eq_ignore_ascii_case("emails") {
        if kind == ScimPatchOpKind::Remove {
            user.emails.clear();
            return Ok(());
        }
        let val = value.ok_or_else(|| ScimError::invalid_value("emails value required"))?;
        let normalized = normalize_emails(parse_email_inputs(val)?, max_id_chars)?;
        if kind == ScimPatchOpKind::Replace {
            user.emails = normalized;
        } else {
            for email in normalized {
                if !user.emails.iter().any(|e| {
                    e.value.eq_ignore_ascii_case(&email.value) && e.email_type == email.email_type
                }) {
                    user.emails.push(email);
                }
            }
        }
        return Ok(());
    }
    let Some((raw_sel, sub_attr)) = parse_bracket_path(path, "emails") else {
        return Err(ScimError::invalid_path(format!(
            "unsupported User emails path `{path}`"
        )));
    };
    let selector = EmailSelector::parse(raw_sel).ok_or_else(|| {
        ScimError::invalid_path(format!("unsupported emails selector `{raw_sel}`"))
    })?;
    if sub_attr.is_some_and(|s| !s.eq_ignore_ascii_case("value")) {
        return Err(ScimError::invalid_path(format!(
            "unsupported emails sub-attribute in `{path}`"
        )));
    }
    if kind == ScimPatchOpKind::Remove {
        user.emails.retain(|e| !selector.matches(e));
        return Ok(());
    }
    apply_email_selector_write(user, &selector, sub_attr, value, max_id_chars)
}

fn apply_email_selector_write(
    user: &mut ScimUserRecord,
    selector: &EmailSelector,
    sub_attr: Option<&str>,
    value: Option<&Value>,
    max_id_chars: usize,
) -> Result<(), ScimError> {
    let incoming = if sub_attr.is_none() && value.is_some_and(Value::is_object) {
        let input: ScimEmailInput = serde_json::from_value(
            value
                .cloned()
                .ok_or_else(|| ScimError::invalid_value("email object required"))?,
        )
        .map_err(|err| ScimError::invalid_value(format!("invalid email object: {err}")))?;
        let mut list = normalize_emails(vec![input], max_id_chars)?;
        list.pop()
            .ok_or_else(|| ScimError::invalid_value("email object required"))?
    } else {
        let addr = require_non_empty_str(value, "emails.value", max_id_chars.saturating_mul(5))?;
        let (email_type, primary) = match selector {
            EmailSelector::ByType(t) => (Some(t.clone()), None),
            EmailSelector::PrimaryTrue => (None, Some(true)),
            EmailSelector::ByValue(_) => (None, None),
        };
        ScimEmailValue {
            value: addr,
            email_type,
            primary,
        }
    };
    if let Some(existing) = user.emails.iter_mut().find(|e| selector.matches(e)) {
        existing.value = incoming.value;
        if incoming.email_type.is_some() {
            existing.email_type = incoming.email_type;
        }
        if incoming.primary.is_some() {
            existing.primary = incoming.primary;
        }
    } else {
        user.emails.push(incoming);
    }
    Ok(())
}

fn parse_email_inputs(val: &Value) -> Result<Vec<ScimEmailInput>, ScimError> {
    if val.is_array() {
        serde_json::from_value(val.clone())
            .map_err(|err| ScimError::invalid_value(format!("invalid emails array: {err}")))
    } else if val.is_object() {
        let single: ScimEmailInput = serde_json::from_value(val.clone())
            .map_err(|err| ScimError::invalid_value(format!("invalid email object: {err}")))?;
        Ok(vec![single])
    } else {
        Err(ScimError::invalid_value(
            "emails must be an object or array of objects",
        ))
    }
}
