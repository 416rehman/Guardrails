// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_core::detect::yaml::{YamlValue, parse_yaml};

use crate::IntegrationError;
use crate::manifest::{
    AuthScheme, CaptureCeiling, CodecKind, ConfigFieldSpec, ConfigFieldType, ConnectorDirection,
    ConnectorKind, ConnectorManifest, IntegrationHost, StabilityClass, SupportTier,
    VendorApiCompat,
};

const FORBIDDEN_HOSTILE_DIRECTIVES: &[&str] =
    &["command", "exec", "shell", "env_set", "mcp_server"];

pub fn parse_integration_yaml_manifest(
    raw_yaml: &str,
) -> Result<ConnectorManifest, IntegrationError> {
    let val = parse_yaml(raw_yaml)
        .map_err(|e| IntegrationError::InvalidManifest(format!("YAML parse failed: {e}")))?;
    let map = val.as_map().ok_or_else(|| {
        IntegrationError::InvalidManifest("manifest root must be mapping".to_owned())
    })?;
    check_hostile_directives_recursive(&val)?;

    let id = req_str(map, "integration")?;
    let publisher = req_str(map, "publisher")?;
    let version = req_str(map, "version")?;
    let family = map
        .get("family")
        .and_then(YamlValue::as_str)
        .unwrap_or("generic")
        .to_owned();
    let kind = parse_kind(req_str(map, "kind")?.as_str())?;
    let direction = parse_direction(
        map.get("direction")
            .and_then(YamlValue::as_str)
            .unwrap_or("out"),
    )?;
    let support_tier = match map
        .get("support_tier")
        .and_then(YamlValue::as_i64)
        .unwrap_or(3)
    {
        1 => SupportTier::Tier1,
        2 => SupportTier::Tier2,
        3 => SupportTier::Tier3,
        other => {
            return Err(IntegrationError::InvalidManifest(format!(
                "unsupported support_tier {other}"
            )));
        }
    };

    let vendor_api = parse_vendor_api(map.get("vendor_api").and_then(YamlValue::as_map), &family);
    let req_path = map
        .get("request")
        .and_then(|r| r.get("path"))
        .and_then(YamlValue::as_str)
        .unwrap_or("/")
        .to_owned();
    if req_path.contains("://") {
        return Err(IntegrationError::EgressDenied(
            "manifest request.path must be relative and never contain a URL scheme".to_owned(),
        ));
    }

    let capture_max = parse_capture_ceiling(
        map.get("capture_max")
            .and_then(YamlValue::as_str)
            .unwrap_or("metadata"),
    )?;
    let data_classes_read = map
        .get("data_classes_read")
        .map(YamlValue::to_string_list)
        .unwrap_or_default();
    if capture_max != CaptureCeiling::Metadata && !data_classes_read.iter().any(|c| c == "content")
    {
        return Err(IntegrationError::InvalidManifest(
            "capture_max above metadata requires `content` in data_classes_read".to_owned(),
        ));
    }

    if let Some(fs_paths) = map.get("paths").map(YamlValue::to_string_list) {
        for p in fs_paths {
            if p.starts_with('/') {
                return Err(IntegrationError::InvalidManifest(format!(
                    "manifest path `{p}` must be relative, not absolute"
                )));
            }
        }
    }

    let config_fields = parse_config_fields(map.get("config").and_then(YamlValue::as_seq));
    let manifest = ConnectorManifest {
        integration: id,
        publisher,
        version,
        kind,
        family,
        direction,
        support_tier,
        stability: StabilityClass::Beta,
        vendor_api,
        config: config_fields,
        auth_scheme: AuthScheme::None,
        codec: CodecKind::Json,
        request_path: req_path,
        data_classes_read,
        capture_max,
        required_scopes: map
            .get("required_scopes")
            .map(YamlValue::to_string_list)
            .unwrap_or_default(),
        prohibited_commands: Vec::new(),
        prohibited_env_sets: Vec::new(),
    };

    let mut host = IntegrationHost::new();
    host.register_manifest(manifest.clone())?;
    Ok(manifest)
}

fn check_hostile_directives_recursive(val: &YamlValue) -> Result<(), IntegrationError> {
    match val {
        YamlValue::Map(m) => {
            for (k, v) in m {
                let lower = k.trim().to_ascii_lowercase();
                if FORBIDDEN_HOSTILE_DIRECTIVES.contains(&lower.as_str()) {
                    return Err(IntegrationError::ForbiddenScope(format!(
                        "hostile manifest contains forbidden directive `{k}`"
                    )));
                }
                check_hostile_directives_recursive(v)?;
            }
        }
        YamlValue::Seq(items) => {
            for item in items {
                check_hostile_directives_recursive(item)?;
            }
        }
        YamlValue::Null | YamlValue::Bool(_) | YamlValue::Int(_) | YamlValue::Str(_) => {}
    }
    Ok(())
}

fn req_str(map: &BTreeMap<String, YamlValue>, key: &str) -> Result<String, IntegrationError> {
    map.get(key)
        .and_then(YamlValue::as_str)
        .map(ToOwned::to_owned)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| IntegrationError::InvalidManifest(format!("manifest missing `{key}`")))
}

fn parse_vendor_api(
    vendor_map: Option<&BTreeMap<String, YamlValue>>,
    family: &str,
) -> VendorApiCompat {
    VendorApiCompat {
        name: vendor_map
            .and_then(|m| m.get("name"))
            .and_then(YamlValue::as_str)
            .unwrap_or(family)
            .to_owned(),
        tested: vendor_map
            .and_then(|m| m.get("tested"))
            .and_then(YamlValue::as_str)
            .unwrap_or(">=1.0")
            .to_owned(),
        verified: vendor_map
            .and_then(|m| m.get("verified"))
            .and_then(YamlValue::as_bool)
            .unwrap_or(false),
        sunset: vendor_map
            .and_then(|m| m.get("sunset"))
            .and_then(YamlValue::as_str)
            .filter(|s| *s != "null")
            .map(ToOwned::to_owned),
    }
}

fn parse_config_fields(cfg_seq: Option<&[YamlValue]>) -> Vec<ConfigFieldSpec> {
    let mut fields = Vec::new();
    if let Some(items) = cfg_seq {
        for item in items {
            if let Some(cm) = item.as_map() {
                let key = cm
                    .get("key")
                    .and_then(YamlValue::as_str)
                    .unwrap_or("base_url");
                let ftype = match cm
                    .get("type")
                    .and_then(YamlValue::as_str)
                    .unwrap_or("string")
                {
                    "https_url" => ConfigFieldType::HttpsUrl,
                    "secret_ref" => ConfigFieldType::SecretRef,
                    _ => ConfigFieldType::String,
                };
                fields.push(ConfigFieldSpec {
                    key: key.to_owned(),
                    field_type: ftype,
                    required: cm
                        .get("required")
                        .and_then(YamlValue::as_bool)
                        .unwrap_or(false),
                    host_constraints: cm
                        .get("host_constraint")
                        .map(YamlValue::to_string_list)
                        .unwrap_or_default(),
                });
            }
        }
    }
    if fields.is_empty() {
        fields.push(ConfigFieldSpec {
            key: "base_url".to_owned(),
            field_type: ConfigFieldType::HttpsUrl,
            required: true,
            host_constraints: Vec::new(),
        });
    }
    fields
}

fn parse_capture_ceiling(raw: &str) -> Result<CaptureCeiling, IntegrationError> {
    match raw {
        "metadata" => Ok(CaptureCeiling::Metadata),
        "redacted_arguments" => Ok(CaptureCeiling::RedactedArguments),
        "content" => Ok(CaptureCeiling::Content),
        other => Err(IntegrationError::InvalidManifest(format!(
            "unknown capture_max `{other}`"
        ))),
    }
}

fn parse_kind(raw: &str) -> Result<ConnectorKind, IntegrationError> {
    match raw {
        "sink" => Ok(ConnectorKind::Sink),
        "source" => Ok(ConnectorKind::Source),
        "ticket" => Ok(ConnectorKind::Ticket),
        "notify" => Ok(ConnectorKind::Notify),
        "action" => Ok(ConnectorKind::Action),
        "reconciler" => Ok(ConnectorKind::Reconciler),
        "callout" => Ok(ConnectorKind::Callout),
        other => Err(IntegrationError::InvalidManifest(format!(
            "unknown manifest kind `{other}`"
        ))),
    }
}

fn parse_direction(raw: &str) -> Result<ConnectorDirection, IntegrationError> {
    match raw {
        "out" => Ok(ConnectorDirection::Out),
        "in" => Ok(ConnectorDirection::In),
        "both" => Ok(ConnectorDirection::Both),
        "act" => Ok(ConnectorDirection::Act),
        "deploy" => Ok(ConnectorDirection::Deploy),
        "restrict" => Ok(ConnectorDirection::Restrict),
        other => Err(IntegrationError::InvalidManifest(format!(
            "unknown manifest direction `{other}`"
        ))),
    }
}
