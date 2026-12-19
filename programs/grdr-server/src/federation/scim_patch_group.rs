// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::Deserialize;
use serde_json::Value;

use super::scim_patch_common::{
    ScimPatchOpKind, ScimPatchRequest, normalize_path, parse_bracket_path,
    parse_optional_trimmed_str, parse_patch_op, parse_value_filter_eq, require_non_empty_str,
    validate_bounded_text, validate_patch_envelope,
};
use super::scim_protocol::{ScimError, scim_contract};
use super::types::{ScimGroupMember, ScimGroupRecord};

#[derive(Debug, Deserialize)]
pub struct ScimGroupMemberInput {
    pub value: String,
    #[serde(rename = "$ref", default)]
    pub ref_uri: Option<String>,
    #[serde(default)]
    pub display: Option<String>,
    #[serde(rename = "type", default)]
    pub member_type: Option<String>,
}

pub fn apply_group_patch(
    group: &mut ScimGroupRecord,
    patch: &ScimPatchRequest,
    max_id_chars: usize,
) -> Result<(), ScimError> {
    let contract = scim_contract()?;
    validate_patch_envelope(
        patch,
        &contract.protocol.schemas.patch_op,
        contract.protocol.max_patch_operations,
    )?;
    let group_schema = contract.protocol.schemas.core_group.as_str();
    for op in &patch.operations {
        let kind = parse_patch_op(&op.op, &contract.protocol.supported_patch_ops)?;
        match op.path.as_deref().map(|p| normalize_path(p, group_schema)) {
            None | Some("") => {
                apply_group_root_patch(group, kind, op.value.as_ref(), group_schema, max_id_chars)?;
            }
            Some(path) => {
                apply_group_attr(group, kind, path, op.value.as_ref(), max_id_chars)?;
            }
        }
    }
    Ok(())
}

pub fn normalize_group_members(
    raw_members: Vec<ScimGroupMemberInput>,
    max_id_chars: usize,
) -> Result<Vec<ScimGroupMember>, ScimError> {
    let mut out: Vec<ScimGroupMember> = Vec::with_capacity(raw_members.len());
    for item in raw_members {
        let member = validate_member_input(item, max_id_chars)?;
        if !out.iter().any(|existing| existing.value == member.value) {
            out.push(member);
        }
    }
    Ok(out)
}

fn apply_group_root_patch(
    group: &mut ScimGroupRecord,
    kind: ScimPatchOpKind,
    value: Option<&Value>,
    group_schema: &str,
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
        let norm_key = normalize_path(key, group_schema);
        if norm_key.eq_ignore_ascii_case("id") {
            if val.as_str() != Some(group.id.as_str()) {
                return Err(ScimError::mutability("SCIM id attribute is immutable"));
            }
            continue;
        }
        if norm_key.eq_ignore_ascii_case("schemas") || norm_key.eq_ignore_ascii_case("meta") {
            continue;
        }
        apply_group_attr(group, kind, norm_key, Some(val), max_id_chars)?;
    }
    Ok(())
}

fn apply_group_attr(
    group: &mut ScimGroupRecord,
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
    if lc == "displayname" {
        if kind == ScimPatchOpKind::Remove {
            return Err(ScimError::invalid_value(
                "Group displayName cannot be removed",
            ));
        }
        group.display_name =
            require_non_empty_str(value, "displayName", max_id_chars.saturating_mul(4))?;
        return Ok(());
    }
    if lc == "externalid" {
        group.external_id = match kind {
            ScimPatchOpKind::Remove => None,
            ScimPatchOpKind::Add | ScimPatchOpKind::Replace => {
                parse_optional_trimmed_str(value, "externalId", max_id_chars)?
            }
        };
        return Ok(());
    }
    if lc == "members" {
        return apply_group_members_op(group, kind, value, max_id_chars);
    }
    if let Some((selector, sub_attr)) = parse_bracket_path(path, "members") {
        if sub_attr.is_some() {
            return Err(ScimError::invalid_path(format!(
                "unsupported members sub-attribute `{path}`"
            )));
        }
        let target_id = parse_value_filter_eq(selector, "value").ok_or_else(|| {
            ScimError::invalid_path(format!("unsupported Group members filter `{selector}`"))
        })?;
        return apply_member_selector_op(group, kind, &target_id, value, max_id_chars);
    }
    Err(ScimError::invalid_path(format!(
        "unsupported Group PATCH path `{path}`"
    )))
}

fn apply_member_selector_op(
    group: &mut ScimGroupRecord,
    kind: ScimPatchOpKind,
    target_id: &str,
    value: Option<&Value>,
    max_id_chars: usize,
) -> Result<(), ScimError> {
    if kind == ScimPatchOpKind::Remove {
        group.members.retain(|m| m.value != target_id);
        return Ok(());
    }
    let member = match value {
        Some(val) => {
            let parsed: ScimGroupMemberInput = serde_json::from_value(val.clone())
                .map_err(|err| ScimError::invalid_value(format!("invalid member object: {err}")))?;
            if parsed.value.trim() != target_id {
                return Err(ScimError::invalid_value(
                    "member value does not match members[value eq ...] selector",
                ));
            }
            validate_member_input(parsed, max_id_chars)?
        }
        None => validate_member_input(
            ScimGroupMemberInput {
                value: target_id.to_owned(),
                ref_uri: None,
                display: None,
                member_type: None,
            },
            max_id_chars,
        )?,
    };
    if let Some(existing) = group.members.iter_mut().find(|m| m.value == target_id) {
        *existing = member;
    } else {
        group.members.push(member);
    }
    Ok(())
}

fn apply_group_members_op(
    group: &mut ScimGroupRecord,
    kind: ScimPatchOpKind,
    value: Option<&Value>,
    max_id_chars: usize,
) -> Result<(), ScimError> {
    if kind == ScimPatchOpKind::Remove {
        let Some(val) = value else {
            group.members.clear();
            return Ok(());
        };
        let inputs = parse_member_inputs(val)?;
        let remove_ids: Vec<String> = inputs.into_iter().map(|m| m.value).collect();
        group
            .members
            .retain(|m| !remove_ids.iter().any(|id| id == &m.value));
        return Ok(());
    }
    let val = value.ok_or_else(|| ScimError::invalid_value("members value required"))?;
    let normalized = normalize_group_members(parse_member_inputs(val)?, max_id_chars)?;
    if kind == ScimPatchOpKind::Replace {
        group.members = normalized;
    } else {
        for member in normalized {
            if !group.members.iter().any(|m| m.value == member.value) {
                group.members.push(member);
            }
        }
    }
    Ok(())
}

fn parse_member_inputs(val: &Value) -> Result<Vec<ScimGroupMemberInput>, ScimError> {
    if val.is_array() {
        serde_json::from_value(val.clone())
            .map_err(|err| ScimError::invalid_value(format!("invalid members array: {err}")))
    } else if val.is_object() {
        let single: ScimGroupMemberInput = serde_json::from_value(val.clone())
            .map_err(|err| ScimError::invalid_value(format!("invalid member object: {err}")))?;
        Ok(vec![single])
    } else {
        Err(ScimError::invalid_value(
            "members must be a member object or array of member objects",
        ))
    }
}

fn validate_member_input(
    item: ScimGroupMemberInput,
    max_id_chars: usize,
) -> Result<ScimGroupMember, ScimError> {
    let value = validate_bounded_text(&item.value, "members.value", max_id_chars, false)?;
    let max_text = max_id_chars.saturating_mul(4);
    let ref_uri = match item.ref_uri {
        Some(raw) => {
            let clean = validate_bounded_text(&raw, "members.$ref", max_text, true)?;
            (!clean.is_empty()).then_some(clean)
        }
        None => None,
    };
    let display = match item.display {
        Some(raw) => {
            let clean = validate_bounded_text(&raw, "members.display", max_text, true)?;
            (!clean.is_empty()).then_some(clean)
        }
        None => None,
    };
    let canonical_types = scim_contract()?.member_canonical_types();
    let member_type = match item.member_type {
        Some(raw) => {
            let clean = validate_bounded_text(&raw, "members.type", max_id_chars, false)?;
            let matched = canonical_types
                .iter()
                .find(|c| c.eq_ignore_ascii_case(&clean))
                .cloned()
                .ok_or_else(|| {
                    ScimError::invalid_value(format!("unsupported Group member.type `{clean}`"))
                })?;
            Some(matched)
        }
        None => None,
    };
    Ok(ScimGroupMember {
        value,
        ref_uri,
        display,
        member_type,
    })
}
