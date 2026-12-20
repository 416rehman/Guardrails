// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::OnceLock;

use grdr_model::{DecisionReceipt, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::ExportError;
use crate::mapping_ocsf::OcsfTables;
use crate::mapping_yaml::{self, Map as YamlMap, Node};
use crate::redaction::{RedactionPolicy, redact_untrusted_text};

const EMBEDDED_OCSF_19_YAML: &str = include_str!("../mappings/ocsf-1.9.0.yaml");
const EMBEDDED_OCSF_13_YAML: &str = include_str!("../mappings/ocsf-1.3.0.yaml");
const EMBEDDED_ECS_95_YAML: &str = include_str!("../mappings/ecs-9.5.yaml");
const EMBEDDED_ASIM_YAML: &str = include_str!("../mappings/asim-agent-event.yaml");
const EMBEDDED_UDM_YAML: &str = include_str!("../mappings/udm-chronicle.yaml");
const EMBEDDED_OTEL_YAML: &str = include_str!("../mappings/otel-genai-1.11.1.yaml");
const EMBEDDED_SPLUNK_CIM_YAML: &str = include_str!("../mappings/splunk-cim.yaml");
const EMBEDDED_NATIVE_YAML: &str = include_str!("../mappings/native-1.yaml");

const EMBEDDED_SOURCES: [&str; 8] = [
    EMBEDDED_OCSF_19_YAML,
    EMBEDDED_OCSF_13_YAML,
    EMBEDDED_ECS_95_YAML,
    EMBEDDED_ASIM_YAML,
    EMBEDDED_UDM_YAML,
    EMBEDDED_OTEL_YAML,
    EMBEDDED_SPLUNK_CIM_YAML,
    EMBEDDED_NATIVE_YAML,
];

const OCSF_DIALECT: &str = "ocsf";
const NATIVE_DIALECT: &str = "native";
const TEXT_FIELD_SEPARATOR: char = ',';
const LIST_MARKER: &str = "[]";

static EMBEDDED_MANIFESTS: OnceLock<Result<Vec<ExportMappingManifest>, ExportError>> =
    OnceLock::new();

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
    pub default_sourcetype: String,
    pub severity_ids: BTreeMap<String, i64>,
    pub cef_severities: BTreeMap<String, u8>,
    pub field_bindings: BTreeMap<String, String>,
    /// Record fields that carry agent-written text and so are redacted before they leave.
    pub redacted_text_fields: Vec<String>,
    /// Free-text metadata fields withheld under `MetadataOnly` and secret-scrubbed otherwise.
    pub free_text_fields: Vec<String>,
    /// Exact JSON paths holding multi-line source text whose newlines and bounded length are kept.
    pub multiline_fields: Vec<String>,
    pub ocsf: OcsfTables,
}

impl ExportMappingManifest {
    pub fn from_yaml(raw: &str) -> Result<Self, ExportError> {
        let root = mapping_yaml::parse(raw)?;
        let scalar = |key: &str| {
            root.get(key)
                .and_then(Node::as_scalar)
                .unwrap_or_default()
                .to_owned()
        };
        let (dialect, version, mapping_rev) =
            (scalar("dialect"), scalar("version"), scalar("mapping_rev"));
        if dialect.is_empty() || version.is_empty() || mapping_rev.is_empty() {
            return Err(ExportError::Mapping(
                "mapping manifest missing dialect, version, or mapping_rev".to_owned(),
            ));
        }
        let text_list = |key: &str| {
            scalar(key)
                .split(TEXT_FIELD_SEPARATOR)
                .map(|name| name.trim().to_owned())
                .filter(|name| !name.is_empty())
                .collect()
        };
        Ok(Self {
            schema: scalar("schema"),
            dialect,
            version,
            mapping_rev,
            default_sourcetype: scalar("default_sourcetype"),
            severity_ids: scalar_map(&root, "severity_ids")?,
            cef_severities: scalar_map(&root, "cef_severities")?,
            field_bindings: scalar_map(&root, "field_bindings")?,
            redacted_text_fields: text_list("redacted_text_fields"),
            free_text_fields: text_list("free_text_fields"),
            multiline_fields: text_list("multiline_fields"),
            ocsf: OcsfTables::from_tree(&root)?,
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

fn scalar_map<T: FromStr>(
    root: &YamlMap,
    section: &str,
) -> Result<BTreeMap<String, T>, ExportError> {
    let Some(node) = root.get(section) else {
        return Ok(BTreeMap::new());
    };
    let entries = node
        .as_map()
        .ok_or_else(|| ExportError::Mapping(format!("`{section}` must be a map")))?;
    entries
        .iter()
        .map(|(key, entry)| {
            entry
                .as_scalar()
                .and_then(|value| value.parse().ok())
                .map(|value| (key.clone(), value))
                .ok_or_else(|| ExportError::Mapping(format!("`{section}.{key}` has a bad value")))
        })
        .collect()
}

/// Parses and caches all embedded mapping manifests, failing with `GRDR-EXP-0007` if any fails.
pub fn try_embedded_mapping_manifests() -> Result<&'static [ExportMappingManifest], ExportError> {
    EMBEDDED_MANIFESTS
        .get_or_init(|| {
            EMBEDDED_SOURCES
                .iter()
                .map(|source| ExportMappingManifest::from_yaml(source))
                .collect()
        })
        .as_deref()
        .map_err(Clone::clone)
}

#[must_use]
pub fn embedded_mapping_manifests() -> &'static [ExportMappingManifest] {
    try_embedded_mapping_manifests().unwrap_or(&[])
}

#[must_use]
pub fn find_mapping_manifest(
    dialect: &str,
    version_prefix: Option<&str>,
) -> Option<&'static ExportMappingManifest> {
    find_in(embedded_mapping_manifests(), dialect, version_prefix)
}

fn find_in<'a>(
    manifests: &'a [ExportMappingManifest],
    dialect: &str,
    version_prefix: Option<&str>,
) -> Option<&'a ExportMappingManifest> {
    manifests.iter().find(|m| {
        m.dialect.eq_ignore_ascii_case(dialect)
            && version_prefix.is_none_or(|vp| m.version.starts_with(vp))
    })
}

/// The OCSF 1.9 manifest every OCSF record is written from.
pub fn ocsf_manifest() -> Result<&'static ExportMappingManifest, ExportError> {
    find_in(try_embedded_mapping_manifests()?, OCSF_DIALECT, Some("1.9"))
        .ok_or_else(|| ExportError::Mapping("the OCSF 1.9 mapping manifest is missing".to_owned()))
}

/// The manifest of the native record form, which names the fields that hold agent-written text.
pub fn native_manifest() -> Result<&'static ExportMappingManifest, ExportError> {
    find_in(try_embedded_mapping_manifests()?, NATIVE_DIALECT, None)
        .ok_or_else(|| ExportError::Mapping("the native mapping manifest is missing".to_owned()))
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
    manifest: &ExportMappingManifest,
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
        insert_dotted_value(&mut root, dest_path, val);
    }
    root.insert(
        "severity_id".to_owned(),
        Value::Number(manifest.severity_id_for(receipt.verdict).into()),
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

/// Sets `path` in `target`, creating the maps on the way. A segment ending in `[]` is a list
/// holding one map.
pub(crate) fn insert_dotted_value(target: &mut Map<String, Value>, path: &str, value: Value) {
    let Some((head, rest)) = path.split_once('.') else {
        target.insert(path.to_owned(), value);
        return;
    };
    let (name, listed) = match head.strip_suffix(LIST_MARKER) {
        Some(name) => (name, true),
        None => (head, false),
    };
    let slot = target
        .entry(name.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if listed {
        if !slot.is_array() {
            *slot = Value::Array(vec![Value::Object(Map::new())]);
        }
        if let Some(Value::Object(inner)) = slot.as_array_mut().and_then(|list| list.first_mut()) {
            insert_dotted_value(inner, rest, value);
        }
        return;
    }
    if !slot.is_object() {
        *slot = Value::Object(Map::new());
    }
    if let Some(inner) = slot.as_object_mut() {
        insert_dotted_value(inner, rest, value);
    }
}
