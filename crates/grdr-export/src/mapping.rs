// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::OnceLock;

use grdr_model::{DecisionReceipt, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::ExportError;
use crate::redaction::{
    BrandExportIdentity, RedactionPolicy, embedded_brand_identity, redact_untrusted_text,
};

const EMBEDDED_OCSF_19_YAML: &str = include_str!("../mappings/ocsf-1.9.0.yaml");
const EMBEDDED_OCSF_13_YAML: &str = include_str!("../mappings/ocsf-1.3.0.yaml");
const EMBEDDED_ECS_95_YAML: &str = include_str!("../mappings/ecs-9.5.yaml");
const EMBEDDED_ASIM_YAML: &str = include_str!("../mappings/asim-agent-event.yaml");
const EMBEDDED_UDM_YAML: &str = include_str!("../mappings/udm-chronicle.yaml");
const EMBEDDED_OTEL_YAML: &str = include_str!("../mappings/otel-genai-1.11.1.yaml");
const EMBEDDED_SPLUNK_CIM_YAML: &str = include_str!("../mappings/splunk-cim.yaml");

static EMBEDDED_MANIFESTS: OnceLock<Vec<ExportMappingManifest>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappingSchemaRef {
    pub dialect: String,
    pub version: String,
    pub mapping_rev: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportMappingManifest {
    pub schema: String,
    pub dialect: String,
    pub version: String,
    pub mapping_rev: String,
    pub class_uid: i64,
    pub category_uid: i64,
    pub default_sourcetype: String,
    pub activity_ids: BTreeMap<String, i64>,
    pub severity_ids: BTreeMap<String, i64>,
    pub cef_severities: BTreeMap<String, u8>,
    pub field_bindings: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MappingSection {
    Root,
    ActivityIds,
    SeverityIds,
    CefSeverities,
    FieldBindings,
}

impl ExportMappingManifest {
    pub fn from_yaml(raw: &str) -> Result<Self, ExportError> {
        let mut schema = String::new();
        let mut dialect = String::new();
        let mut version = String::new();
        let mut mapping_rev = String::new();
        let mut class_uid = 2004_i64;
        let mut category_uid = 2_i64;
        let mut default_sourcetype = String::new();
        let mut activity_ids = BTreeMap::new();
        let mut severity_ids = BTreeMap::new();
        let mut cef_severities = BTreeMap::new();
        let mut field_bindings = BTreeMap::new();
        let mut section = MappingSection::Root;

        for raw_line in raw.lines() {
            let trimmed = strip_comment(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = raw_line.len().saturating_sub(raw_line.trim_start().len());
            let Some((raw_k, raw_v)) = trimmed.split_once(':') else {
                continue;
            };
            let key = unquote_scalar(raw_k.trim());
            let val_raw = raw_v.trim();
            if indent == 0 {
                section = match key.as_str() {
                    "activity_ids" if val_raw.is_empty() => MappingSection::ActivityIds,
                    "severity_ids" if val_raw.is_empty() => MappingSection::SeverityIds,
                    "cef_severities" if val_raw.is_empty() => MappingSection::CefSeverities,
                    "field_bindings" if val_raw.is_empty() => MappingSection::FieldBindings,
                    "schema" => {
                        schema = unquote_scalar(val_raw);
                        MappingSection::Root
                    }
                    "dialect" => {
                        dialect = unquote_scalar(val_raw);
                        MappingSection::Root
                    }
                    "version" => {
                        version = unquote_scalar(val_raw);
                        MappingSection::Root
                    }
                    "mapping_rev" => {
                        mapping_rev = unquote_scalar(val_raw);
                        MappingSection::Root
                    }
                    "class_uid" => {
                        if let Ok(v) = val_raw.parse::<i64>() {
                            class_uid = v;
                        }
                        MappingSection::Root
                    }
                    "category_uid" => {
                        if let Ok(v) = val_raw.parse::<i64>() {
                            category_uid = v;
                        }
                        MappingSection::Root
                    }
                    "default_sourcetype" => {
                        default_sourcetype = unquote_scalar(val_raw);
                        MappingSection::Root
                    }
                    _ => MappingSection::Root,
                };
            } else {
                match section {
                    MappingSection::ActivityIds => {
                        if let Ok(v) = val_raw.parse::<i64>() {
                            activity_ids.insert(key, v);
                        }
                    }
                    MappingSection::SeverityIds => {
                        if let Ok(v) = val_raw.parse::<i64>() {
                            severity_ids.insert(key, v);
                        }
                    }
                    MappingSection::CefSeverities => {
                        if let Ok(v) = val_raw.parse::<u8>() {
                            cef_severities.insert(key, v);
                        }
                    }
                    MappingSection::FieldBindings => {
                        field_bindings.insert(key, unquote_scalar(val_raw));
                    }
                    MappingSection::Root => {}
                }
            }
        }

        if dialect.is_empty() || version.is_empty() || mapping_rev.is_empty() {
            return Err(ExportError::Serialization(
                "mapping manifest missing dialect, version, or mapping_rev".to_owned(),
            ));
        }

        Ok(Self {
            schema,
            dialect,
            version,
            mapping_rev,
            class_uid,
            category_uid,
            default_sourcetype,
            activity_ids,
            severity_ids,
            cef_severities,
            field_bindings,
        })
    }

    #[must_use]
    pub fn schema_ref(&self) -> MappingSchemaRef {
        MappingSchemaRef {
            dialect: self.dialect.clone(),
            version: self.version.clone(),
            mapping_rev: self.mapping_rev.clone(),
        }
    }

    #[must_use]
    pub fn activity_id_for(&self, verdict: Verdict) -> i64 {
        self.activity_ids
            .get(verdict_key(verdict))
            .copied()
            .unwrap_or(match verdict {
                Verdict::Allow | Verdict::Modify => 1,
                Verdict::StepUp | Verdict::Defer => 3,
                Verdict::Deny => 2,
            })
    }

    #[must_use]
    pub fn severity_id_for(&self, verdict: Verdict) -> i64 {
        self.severity_ids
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
    pub fn cef_severity_for(&self, verdict: Verdict) -> u8 {
        self.cef_severities
            .get(verdict_key(verdict))
            .copied()
            .unwrap_or(match verdict {
                Verdict::Deny => 8,
                Verdict::StepUp | Verdict::Defer => 6,
                Verdict::Modify => 4,
                Verdict::Allow => 2,
            })
    }
}

#[must_use]
pub fn embedded_mapping_manifests() -> &'static [ExportMappingManifest] {
    EMBEDDED_MANIFESTS
        .get_or_init(|| {
            let sources = [
                EMBEDDED_OCSF_19_YAML,
                EMBEDDED_OCSF_13_YAML,
                EMBEDDED_ECS_95_YAML,
                EMBEDDED_ASIM_YAML,
                EMBEDDED_UDM_YAML,
                EMBEDDED_OTEL_YAML,
                EMBEDDED_SPLUNK_CIM_YAML,
            ];
            let mut manifests = Vec::with_capacity(sources.len());
            for src in sources {
                if let Ok(m) = ExportMappingManifest::from_yaml(src) {
                    manifests.push(m);
                }
            }
            manifests
        })
        .as_slice()
}

#[must_use]
pub fn find_mapping_manifest(
    dialect: &str,
    version_prefix: Option<&str>,
) -> Option<&'static ExportMappingManifest> {
    embedded_mapping_manifests().iter().find(|m| {
        m.dialect.eq_ignore_ascii_case(dialect)
            && version_prefix.is_none_or(|vp| m.version.starts_with(vp))
    })
}

#[must_use]
pub fn receipt_to_ocsf19_with_identity(
    receipt: &DecisionReceipt,
    policy: RedactionPolicy,
    identity: &BrandExportIdentity,
) -> Value {
    let manifest = find_mapping_manifest("ocsf", Some("1.9"));
    let activity_id = manifest
        .map(|m| m.activity_id_for(receipt.verdict))
        .unwrap_or(1);
    let severity_id = manifest
        .map(|m| m.severity_id_for(receipt.verdict))
        .unwrap_or(1);
    let class_uid = manifest.map(|m| m.class_uid).unwrap_or(2004);
    let category_uid = manifest.map(|m| m.category_uid).unwrap_or(2);
    let schema_ver = manifest.map(|m| m.version.as_str()).unwrap_or("1.9.0");
    let type_uid = class_uid.saturating_mul(100).saturating_add(activity_id);

    let safe_target = redact_untrusted_text(&receipt.target, policy);
    let safe_reason = redact_untrusted_text(&receipt.reason, policy);

    json!({
        "class_uid": class_uid,
        "category_uid": category_uid,
        "activity_id": activity_id,
        "type_uid": type_uid,
        "time": receipt.decided_at.as_millisecond(),
        "severity_id": severity_id,
        "metadata": {
            "version": schema_ver,
            "product": {
                "name": identity.product_name,
                "vendor_name": identity.publisher,
                "uid": identity.product_uid,
            },
            "correlation_uid": receipt.receipt_id,
            "original_time": receipt.decided_at.to_string(),
        },
        "device": {
            "uid": receipt.device_id,
            "name": receipt.agent_name,
        },
        "resources": [
            {
                "name": safe_target,
                "type": format!("{:?}", receipt.action_class),
                "rule_id": receipt.rule_id,
                "reason": safe_reason,
            }
        ]
    })
}

#[must_use]
pub fn downconvert_ocsf19_to_13(ocsf19: &Value) -> Value {
    let mut cloned = ocsf19.clone();
    let manifest = find_mapping_manifest("ocsf", Some("1.3"));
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

#[must_use]
pub fn map_receipt_with_manifest(
    receipt: &DecisionReceipt,
    manifest: &ExportMappingManifest,
    policy: RedactionPolicy,
) -> Value {
    if manifest.dialect.eq_ignore_ascii_case("ocsf") {
        let base = receipt_to_ocsf19_with_identity(receipt, policy, embedded_brand_identity());
        return if manifest.version.starts_with("1.3") {
            downconvert_ocsf19_to_13(&base)
        } else {
            base
        };
    }

    let safe_target = redact_untrusted_text(&receipt.target, policy);
    let safe_reason = redact_untrusted_text(&receipt.reason, policy);
    let mut root = Map::new();
    for (dest_path, src_expr) in &manifest.field_bindings {
        let val = resolve_source_value(receipt, src_expr, &safe_target, &safe_reason);
        insert_dotted_value(&mut root, dest_path, val);
    }
    root.insert(
        "severity_id".to_owned(),
        Value::Number(manifest.severity_id_for(receipt.verdict).into()),
    );
    Value::Object(root)
}

fn verdict_key(verdict: Verdict) -> &'static str {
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

fn insert_dotted_value(target: &mut Map<String, Value>, path: &str, value: Value) {
    let parts: Vec<&str> = path.split('.').collect();
    let mut cursor = target;
    let last_idx = parts.len().saturating_sub(1);
    for (idx, part) in parts.iter().enumerate() {
        if idx == last_idx {
            cursor.insert((*part).to_owned(), value);
            break;
        }
        let entry = cursor
            .entry((*part).to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !entry.is_object() {
            *entry = Value::Object(Map::new());
        }
        if let Some(obj) = entry.as_object_mut() {
            cursor = obj;
        } else {
            break;
        }
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return line.get(..idx).unwrap_or(""),
            _ => {}
        }
    }
    line
}

fn unquote_scalar(raw: &str) -> String {
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.to_owned();
    }
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return inner.to_owned();
    }
    raw.to_owned()
}
