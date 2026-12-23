// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The shipped mapping manifests as the export crate reads them. The manifest types, the YAML
//! loader and the dotted-path writer live in `grdr_schema::mapping`; this module adds what only
//! the export side knows: the receipt value names a manifest may bind, and the verdict keys.

use std::sync::OnceLock;

use grdr_model::{DecisionReceipt, Verdict};
use grdr_schema::mapping::{self, MappingManifest};
use serde_json::{Map, Value};

use crate::ExportError;
use crate::ocsf_facts::ValueName;
use crate::redaction::{RedactionPolicy, redact_untrusted_text};

pub use grdr_schema::mapping::MappingSchemaRef;

const OCSF_DIALECT: &str = "ocsf";
const NATIVE_DIALECT: &str = "native";

static EMBEDDED_MANIFESTS: OnceLock<Result<&'static [MappingManifest], ExportError>> =
    OnceLock::new();

/// Checks that every receipt binding of the manifest names a value the record writer offers.
pub(crate) fn check_receipt_bindings(manifest: &MappingManifest) -> Result<(), ExportError> {
    manifest
        .ocsf
        .check_value_names(|source| ValueName::parse(source).is_some())
        .map_err(ExportError::from)
}

/// Every shipped manifest, or the reason one does not load: a broken shipped file is an error,
/// never a manifest that quietly goes missing.
pub fn embedded_mapping_manifests() -> Result<&'static [MappingManifest], ExportError> {
    EMBEDDED_MANIFESTS
        .get_or_init(|| {
            let manifests = mapping::embedded_manifests()?;
            manifests.iter().try_for_each(check_receipt_bindings)?;
            Ok(manifests)
        })
        .clone()
}

#[must_use]
pub fn find_mapping_manifest(
    dialect: &str,
    version_prefix: Option<&str>,
) -> Option<&'static MappingManifest> {
    let manifests = embedded_mapping_manifests().ok()?;
    mapping::find_manifest(manifests, dialect, version_prefix)
}

/// The OCSF 1.9 manifest every OCSF record is written from.
pub fn ocsf_manifest() -> Result<&'static MappingManifest, ExportError> {
    mapping::find_manifest(embedded_mapping_manifests()?, OCSF_DIALECT, Some("1.9"))
        .ok_or_else(|| ExportError::Mapping("the OCSF 1.9 mapping manifest is missing".to_owned()))
}

/// The manifest of the native record form, which names the fields that hold agent-written text.
pub fn native_manifest() -> Result<&'static MappingManifest, ExportError> {
    mapping::find_manifest(embedded_mapping_manifests()?, NATIVE_DIALECT, None)
        .ok_or_else(|| ExportError::Mapping("the native mapping manifest is missing".to_owned()))
}

#[must_use]
pub fn cef_severity_for(manifest: &MappingManifest, verdict: Verdict) -> u8 {
    manifest
        .cef_severities
        .get(verdict_key(verdict))
        .copied()
        .unwrap_or(match verdict {
            Verdict::Deny => 8,
            Verdict::StepUp | Verdict::Defer => 6,
            Verdict::Modify => 4,
            Verdict::Allow => 2,
        })
}

#[must_use]
pub fn severity_id_for(manifest: &MappingManifest, verdict: Verdict) -> i64 {
    manifest
        .severity_ids
        .get(verdict_key(verdict))
        .copied()
        .unwrap_or(match verdict {
            Verdict::Allow => 1,
            Verdict::Modify => 2,
            Verdict::StepUp | Verdict::Defer => 3,
            Verdict::Deny => 4,
        })
}

#[must_use]
pub fn downconvert_ocsf19_to_13(ocsf19: &Value) -> Value {
    let mut cloned = ocsf19.clone();
    let manifest = find_mapping_manifest(OCSF_DIALECT, Some("1.3"));
    let ver13 = manifest.map(|m| m.version.as_str()).unwrap_or("1.3.0");
    if let Some(obj) = cloned.as_object_mut() {
        if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.insert("version".to_owned(), Value::String(ver13.to_owned()));
        }
        obj.remove("delegation");
        obj.remove("ai_capability");
    }
    cloned
}

/// Maps a receipt through a field-binding dialect (ECS, ASIM, UDM and the like). OCSF records
/// come from [`crate::ocsf::map_ocsf`].
pub fn map_receipt_with_manifest(
    receipt: &DecisionReceipt,
    manifest: &MappingManifest,
    policy: RedactionPolicy,
) -> Result<Value, ExportError> {
    if manifest.dialect.eq_ignore_ascii_case(OCSF_DIALECT) {
        return Err(ExportError::Mapping(
            "OCSF records are written by `ocsf::map_ocsf`, not by field bindings".to_owned(),
        ));
    }
    let safe_target = redact_untrusted_text(&receipt.target, policy);
    let safe_reason = redact_untrusted_text(&receipt.reason, policy);
    let mut root = Map::new();
    for (dest_path, src_expr) in &manifest.field_bindings {
        let val = resolve_source_value(receipt, src_expr, &safe_target, &safe_reason);
        mapping::insert_dotted_value(&mut root, dest_path, val);
    }
    root.insert(
        "severity_id".to_owned(),
        Value::Number(severity_id_for(manifest, receipt.verdict).into()),
    );
    Ok(Value::Object(root))
}

pub(crate) fn verdict_key(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Allow => "allow",
        Verdict::Modify => "modify",
        Verdict::StepUp => "step_up",
        Verdict::Defer => "defer",
        Verdict::Deny => "deny",
    }
}

fn resolve_source_value(
    receipt: &DecisionReceipt,
    expr: &str,
    safe_target: &str,
    safe_reason: &str,
) -> Value {
    match expr {
        "receipt_id" => Value::String(receipt.receipt_id.clone()),
        "attempt_id" => Value::String(receipt.attempt_id.clone()),
        "session_id" => Value::String(receipt.session_id.clone()),
        "device_id" => Value::String(receipt.device_id.clone()),
        "agent_name" => Value::String(receipt.agent_name.clone()),
        "action_class" => Value::String(format!("{:?}", receipt.action_class)),
        "verdict" => Value::String(verdict_key(receipt.verdict).to_owned()),
        "rule_id" => receipt
            .rule_id
            .as_ref()
            .map_or(Value::Null, |r| Value::String(r.clone())),
        "target" => Value::String(safe_target.to_owned()),
        "reason" => Value::String(safe_reason.to_owned()),
        "decided_at_iso" => Value::String(receipt.decided_at.to_string()),
        "decided_at_ms" => Value::Number(receipt.decided_at.as_millisecond().into()),
        literal => Value::String(literal.to_owned()),
    }
}
