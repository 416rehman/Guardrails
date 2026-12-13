// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Data-driven schema registry (`P14`) for LLM, Realtime, and A2A providers.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::ProtoError;
use crate::strict_json::{MAX_JSON_DEPTH, MAX_LLM_REQUEST_BYTES, parse_strict_json_str};

const DEFAULT_PROVIDERS_MANIFEST_JSON: &str = include_str!("../schemas/providers.json");
const MAX_MANIFEST_PROVIDERS: usize = 256;
pub const GENERIC_PROVIDER_ID: &str = "generic";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderProtocolKind {
    #[default]
    LlmHttp,
    RealtimeWs,
    A2a,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SseFormatKind {
    #[default]
    StandardSse,
    AwsEventStream,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaLimitsSpec {
    pub max_request_bytes: usize,
    pub max_sse_event_bytes: usize,
    pub max_json_depth: usize,
    pub max_tool_calls: usize,
    pub max_decompression_ratio: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathModelExtractorSpec {
    pub prefix: String,
    #[serde(default)]
    pub suffix_delimiters: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConditionalPathExtractor {
    pub path: String,
    #[serde(default)]
    pub when_event_type_prefix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseKeyValueFilter {
    pub path: String,
    pub equals: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseToolCallExtractor {
    #[serde(default)]
    pub when_event_type_prefix: Option<String>,
    #[serde(default)]
    pub require_kv: Option<SseKeyValueFilter>,
    #[serde(default)]
    pub index_paths: Vec<String>,
    #[serde(default)]
    pub id_paths: Vec<String>,
    #[serde(default)]
    pub name_paths: Vec<String>,
    #[serde(default)]
    pub args_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseToolArrayExtractor {
    pub array_path: String,
    #[serde(default)]
    pub require_object_at: Option<String>,
    #[serde(default)]
    pub index_paths: Vec<String>,
    #[serde(default)]
    pub id_paths: Vec<String>,
    #[serde(default)]
    pub name_paths: Vec<String>,
    #[serde(default)]
    pub args_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SseExtractionRules {
    #[serde(default)]
    pub format: SseFormatKind,
    #[serde(default)]
    pub event_type_key: Option<String>,
    #[serde(default)]
    pub done_payload: Option<String>,
    #[serde(default)]
    pub done_event_types: Vec<String>,
    #[serde(default)]
    pub text_extractors: Vec<ConditionalPathExtractor>,
    #[serde(default)]
    pub text_keys: Vec<String>,
    #[serde(default)]
    pub tool_call_extractors: Vec<SseToolCallExtractor>,
    #[serde(default)]
    pub tool_array_extractors: Vec<SseToolArrayExtractor>,
    #[serde(default)]
    pub stop_extractors: Vec<ConditionalPathExtractor>,
    #[serde(default)]
    pub usage_input_paths: Vec<String>,
    #[serde(default)]
    pub usage_output_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSchemaSpec {
    pub id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub protocol_kind: ProviderProtocolKind,
    pub host_patterns: Vec<String>,
    pub path_prefixes: Vec<String>,
    #[serde(default)]
    pub body_match_all: Vec<String>,
    #[serde(default)]
    pub body_match_any: Vec<String>,
    pub model_keys: Vec<String>,
    #[serde(default)]
    pub path_model_extractors: Vec<PathModelExtractorSpec>,
    pub stream_keys: Vec<String>,
    #[serde(default)]
    pub stream_path_hints: Vec<String>,
    pub system_keys: Vec<String>,
    pub message_array_keys: Vec<String>,
    pub tool_array_keys: Vec<String>,
    pub tool_name_paths: Vec<String>,
    pub response_stop_keys: Vec<String>,
    pub response_usage_keys: Vec<String>,
    pub requires_sigv4: bool,
    #[serde(default)]
    pub sse_rules: Option<SseExtractionRules>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct ProviderManifestFile {
    schema_version: u32,
    limits: SchemaLimitsSpec,
    providers: Vec<ProviderSchemaSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSchemaRegistry {
    limits: SchemaLimitsSpec,
    providers: Vec<ProviderSchemaSpec>,
}

impl ProviderSchemaSpec {
    #[must_use]
    pub fn display_label(&self) -> &str {
        if self.label.is_empty() {
            &self.id
        } else {
            &self.label
        }
    }

    #[must_use]
    pub fn sse_format(&self) -> SseFormatKind {
        self.sse_rules
            .as_ref()
            .map_or(SseFormatKind::StandardSse, |rules| rules.format)
    }

    #[must_use]
    pub fn host_matches(&self, host: &str) -> bool {
        let lower_host = host.trim().to_ascii_lowercase();
        host_matches_spec(&lower_host, self)
    }
}

impl ProviderSchemaRegistry {
    pub fn default_embedded() -> Result<Self, ProtoError> {
        Self::from_manifest_json(DEFAULT_PROVIDERS_MANIFEST_JSON)
    }

    pub fn from_manifest_json(raw: &str) -> Result<Self, ProtoError> {
        let value = parse_strict_json_str(raw, MAX_LLM_REQUEST_BYTES, MAX_JSON_DEPTH)?;
        let parsed: ProviderManifestFile =
            serde_json::from_value(value).map_err(|e| ProtoError::Parse(e.to_string()))?;
        if parsed.schema_version != 1 {
            return Err(ProtoError::Parse(
                "unsupported provider schema_version".to_string(),
            ));
        }
        if parsed.providers.is_empty() || parsed.providers.len() > MAX_MANIFEST_PROVIDERS {
            return Err(ProtoError::Parse(
                "provider manifest count out of bounds".to_string(),
            ));
        }
        for spec in &parsed.providers {
            if spec.id.trim().is_empty() {
                return Err(ProtoError::Parse(
                    "provider manifest entry id must not be empty".to_string(),
                ));
            }
        }
        Ok(Self {
            limits: parsed.limits,
            providers: parsed.providers,
        })
    }

    #[must_use]
    pub fn limits(&self) -> &SchemaLimitsSpec {
        &self.limits
    }

    #[must_use]
    pub fn providers(&self) -> &[ProviderSchemaSpec] {
        &self.providers
    }

    #[must_use]
    pub fn eventstream_text_keys(&self) -> Vec<&str> {
        let mut seen = BTreeSet::new();
        let mut keys = Vec::new();
        for spec in &self.providers {
            if spec.sse_format() != SseFormatKind::AwsEventStream {
                continue;
            }
            if let Some(rules) = &spec.sse_rules {
                for key in &rules.text_keys {
                    let trimmed = key.trim();
                    if !trimmed.is_empty() && seen.insert(trimmed) {
                        keys.push(trimmed);
                    }
                }
            }
        }
        keys
    }

    #[must_use]
    pub fn find_by_id(&self, id: &str) -> Option<&ProviderSchemaSpec> {
        let trimmed = id.trim();
        self.providers
            .iter()
            .find(|p| p.id.eq_ignore_ascii_case(trimmed))
    }

    #[must_use]
    pub fn find_by_id_or_label(&self, name: &str) -> Option<&ProviderSchemaSpec> {
        let lower = name.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        self.providers.iter().find(|p| {
            p.id.eq_ignore_ascii_case(&lower)
                || (!p.label.is_empty() && p.label.eq_ignore_ascii_case(&lower))
        })
    }

    #[must_use]
    pub fn match_request(
        &self,
        host: &str,
        path: &str,
        body_obj: Option<&Map<String, Value>>,
    ) -> Option<&ProviderSchemaSpec> {
        let lower_host = host.trim().to_ascii_lowercase();
        let clean_path = path.split('?').next().unwrap_or(path);
        for spec in &self.providers {
            if path_matches_spec(clean_path, spec)
                && (spec.host_patterns.is_empty() || host_matches_spec(&lower_host, spec))
            {
                return Some(spec);
            }
        }
        if let Some(obj) = body_obj {
            for spec in &self.providers {
                if !lower_host.is_empty()
                    && host_matches_spec(&lower_host, spec)
                    && spec_body_matches(obj, spec)
                {
                    return Some(spec);
                }
            }
            for spec in &self.providers {
                if spec_body_matches(obj, spec) {
                    return Some(spec);
                }
            }
        }
        None
    }
}

fn host_matches_spec(lower_host: &str, spec: &ProviderSchemaSpec) -> bool {
    if lower_host.is_empty() {
        return false;
    }
    let host_only = strip_host_port(lower_host);
    spec.host_patterns.iter().any(|pat| {
        let p = pat.to_ascii_lowercase();
        if p.starts_with('.') || p.starts_with('-') {
            host_only.ends_with(&p)
        } else {
            host_only == p || host_only.ends_with(&format!(".{p}"))
        }
    })
}

fn strip_host_port(host: &str) -> &str {
    if host.starts_with('[') {
        return host;
    }
    match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    }
}

fn path_matches_spec(clean_path: &str, spec: &ProviderSchemaSpec) -> bool {
    spec.path_prefixes
        .iter()
        .any(|prefix| clean_path.starts_with(prefix))
}

fn spec_body_matches(obj: &Map<String, Value>, spec: &ProviderSchemaSpec) -> bool {
    let has_all = !spec.body_match_all.is_empty();
    let has_any = !spec.body_match_any.is_empty();
    if !has_all && !has_any {
        return false;
    }
    let all_ok = spec.body_match_all.iter().all(|k| obj.contains_key(k));
    let any_ok = !has_any || spec.body_match_any.iter().any(|k| obj.contains_key(k));
    all_ok && any_ok
}
