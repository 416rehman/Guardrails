// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Declaration and uniqueness validation helpers for `grpc_plugin` outbox destinations.

use std::collections::BTreeMap;
use std::path::{Component, Path};

use grdr_integrations::plugin_host::parse_binary_policy;
use grdr_ipc_os::LocalEndpointAddress;
use grdr_ipc_os::endpoint::{TargetOsKind, validate_endpoint_address};
use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_ports::OrgId;
use url::{Host, Url};

use super::dispatch::{OutboxDestinationSpec, OutboxSinkKind};
use super::engine::OrgOutboxState;
use super::plugin::GrpcPluginCredentialSpec;
use super::tuning::tuning;

pub(crate) fn normalize_plugin_ipc_endpoint(raw: &str) -> String {
    let trimmed = raw.trim();
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_owned()
    }
}

pub(crate) fn check_unique_plugin_endpoint(
    orgs: &BTreeMap<OrgId, OrgOutboxState>,
    org_id: &OrgId,
    spec: &OutboxDestinationSpec,
) -> Result<(), CodedError> {
    let OutboxSinkKind::GrpcPlugin { ipc_endpoint, .. } = &spec.sink_kind else {
        return Ok(());
    };
    let target = normalize_plugin_ipc_endpoint(ipc_endpoint);
    for (other_org, other_state) in orgs {
        for other_spec in other_state.destinations.values() {
            let OutboxSinkKind::GrpcPlugin {
                ipc_endpoint: other_ep,
                ..
            } = &other_spec.sink_kind
            else {
                continue;
            };
            if normalize_plugin_ipc_endpoint(other_ep) == target
                && (other_org != org_id || other_spec.destination_id != spec.destination_id)
            {
                return Err(CodedError::new(
                    CODE_INVALID_INPUT,
                    format!(
                        "Duplicate gRPC plugin ipc_endpoint `{ipc_endpoint}` shared with `{}/{}`.",
                        other_org.as_str(),
                        other_spec.destination_id
                    ),
                    "Assign a distinct ipc_endpoint to each organisation and destination.",
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_grpc_plugin_spec(spec: &OutboxDestinationSpec) -> Result<(), CodedError> {
    let OutboxSinkKind::GrpcPlugin {
        plugin_id,
        binary_path,
        binary_sha256,
        signing_identity,
        ipc_endpoint,
        pgp_keyring_path,
        credential_flow,
        capture_ceiling,
        ..
    } = &spec.sink_kind
    else {
        return Ok(());
    };
    let invalid = |msg: String| {
        CodedError::new(
            CODE_INVALID_INPUT,
            msg,
            "Fix the grpc_plugin destination declaration.",
        )
    };
    let max_id_chars = tuning()?.integrations.identifier_max_chars;
    let id_trimmed = plugin_id.trim();
    if id_trimmed.is_empty()
        || id_trimmed.chars().count() > max_id_chars
        || id_trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid(format!(
            "Destination `{}` has invalid plugin_id `{plugin_id}`.",
            spec.destination_id
        )));
    }
    let digest = binary_sha256.trim();
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid(format!(
            "Destination `{}` binary_sha256 must be 64 hexadecimal characters.",
            spec.destination_id
        )));
    }
    parse_binary_policy(signing_identity).map_err(|e| {
        invalid(format!(
            "Destination `{}` invalid signing_identity: {e}",
            spec.destination_id
        ))
    })?;
    validate_absolute_clean_path(&spec.destination_id, "binary_path", binary_path, &invalid)?;
    if let Some(keyring_path) = pgp_keyring_path {
        validate_absolute_clean_path(
            &spec.destination_id,
            "pgp_keyring_path",
            keyring_path,
            &invalid,
        )?;
    }
    let addr = if cfg!(windows) {
        LocalEndpointAddress::WindowsPipe {
            pipe_name: ipc_endpoint.trim().to_owned(),
        }
    } else {
        LocalEndpointAddress::UnixSocket {
            path: Path::new(ipc_endpoint.trim()).to_path_buf(),
        }
    };
    validate_endpoint_address(TargetOsKind::current(), &addr).map_err(|e| {
        invalid(format!(
            "Destination `{}` invalid ipc_endpoint: {e}",
            spec.destination_id
        ))
    })?;
    if !matches!(
        capture_ceiling.as_str(),
        "metadata" | "redacted_arguments" | "content"
    ) {
        return Err(invalid(format!(
            "Destination `{}` invalid capture_ceiling `{capture_ceiling}`.",
            spec.destination_id
        )));
    }
    if let Some(flow) = credential_flow {
        validate_credential_flow(&spec.destination_id, flow, &invalid)?;
    }
    Ok(())
}

fn validate_absolute_clean_path(
    dest_id: &str,
    field: &str,
    raw: &str,
    invalid: &impl Fn(String) -> CodedError,
) -> Result<(), CodedError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(invalid(format!(
            "Destination `{dest_id}` {field} must be non-empty without control characters."
        )));
    }
    let path_obj = Path::new(trimmed);
    if !path_obj.is_absolute()
        || path_obj
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || !has_clean_absolute_segments(trimmed)
    {
        return Err(invalid(format!(
            "Destination `{dest_id}` {field} must be an absolute path without empty, `.`, or `..` segments."
        )));
    }
    if grdr_wire::endpoint::is_under_forbidden_temp_prefix(trimmed) {
        return Err(invalid(format!(
            "Destination `{dest_id}` {field} must not reside under a shared temporary directory."
        )));
    }
    Ok(())
}

fn has_clean_absolute_segments(trimmed: &str) -> bool {
    let tail = if let Some(rest) = trimmed.strip_prefix('/') {
        if rest.starts_with('/') {
            return false;
        }
        rest
    } else {
        let bytes = trimmed.as_bytes();
        let has_drive_root = bytes.len() >= 3
            && bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(1) == Some(&b':')
            && matches!(bytes.get(2), Some(b'\\') | Some(b'/'));
        if !has_drive_root {
            return false;
        }
        trimmed.get(3..).unwrap_or("")
    };
    !tail.is_empty()
        && tail
            .split(['/', '\\'])
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn validate_credential_flow(
    dest_id: &str,
    flow: &GrpcPluginCredentialSpec,
    invalid: &impl Fn(String) -> CodedError,
) -> Result<(), CodedError> {
    let check_url = |raw: &str, field: &str| -> Result<(), CodedError> {
        let parsed = Url::parse(raw.trim()).map_err(|e| {
            invalid(format!(
                "Destination `{dest_id}` invalid credential_flow {field}: {e}"
            ))
        })?;
        let ok = match parsed.scheme() {
            "https" => parsed.has_host(),
            "http" => {
                matches!(parsed.host(), Some(Host::Ipv4(ip)) if ip.is_loopback())
                    || matches!(parsed.host(), Some(Host::Ipv6(ip)) if ip.is_loopback())
            }
            _ => false,
        };
        if !ok {
            return Err(invalid(format!(
                "Destination `{dest_id}` credential_flow {field} must use https:// (or loopback http://)."
            )));
        }
        Ok(())
    };
    let integ_limits = &super::tuning::tuning()?.integrations;
    let min_ttl = integ_limits.plugin_credential_min_ttl_secs;
    let max_ttl = integ_limits.plugin_credential_max_ttl_secs;
    let check_ttl = |ttl: Option<i64>| -> Result<(), CodedError> {
        if let Some(secs) = ttl
            && !(min_ttl..=max_ttl).contains(&secs)
        {
            return Err(invalid(format!(
                "Destination `{dest_id}` credential_flow ttl_secs {secs} must be within {min_ttl}..={max_ttl} seconds."
            )));
        }
        Ok(())
    };
    match flow {
        GrpcPluginCredentialSpec::OAuthClientCredentials {
            token_endpoint,
            client_id,
            ttl_secs,
            ..
        }
        | GrpcPluginCredentialSpec::KafkaOAuthBearer {
            token_endpoint,
            client_id,
            ttl_secs,
            ..
        } => {
            if client_id.trim().is_empty() {
                return Err(invalid(format!(
                    "Destination `{dest_id}` credential_flow requires non-empty client_id."
                )));
            }
            check_url(token_endpoint, "token_endpoint")?;
            check_ttl(*ttl_secs)?;
        }
        GrpcPluginCredentialSpec::EntraClientCredentials {
            tenant_id,
            token_endpoint_override,
            client_id,
            scope,
            ttl_secs,
            ..
        } => {
            if !grdr_integrations::is_valid_entra_tenant_id(tenant_id)
                || client_id.trim().is_empty()
                || scope.trim().is_empty()
            {
                return Err(invalid(format!(
                    "Destination `{dest_id}` Entra credential_flow requires valid tenant_id, client_id, and scope."
                )));
            }
            if let Some(endpoint) = token_endpoint_override {
                check_url(endpoint, "token_endpoint_override")?;
            }
            check_ttl(*ttl_secs)?;
        }
        GrpcPluginCredentialSpec::AwsStsAssumeRole {
            sts_endpoint,
            region,
            role_arn,
            role_session_name,
            ttl_secs,
            ..
        } => {
            if region.trim().is_empty()
                || role_arn.trim().is_empty()
                || role_session_name.trim().is_empty()
            {
                return Err(invalid(format!(
                    "Destination `{dest_id}` AWS STS credential_flow requires region, role_arn, and role_session_name."
                )));
            }
            check_url(sts_endpoint, "sts_endpoint")?;
            check_ttl(*ttl_secs)?;
        }
    }
    Ok(())
}
