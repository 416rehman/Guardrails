// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Outbound OAuth 2.0, Microsoft Entra, and Kafka OAuthBearer token exchange helpers for plugins.

use std::collections::BTreeMap;
use std::time::Duration;

use grdr_egress::{EgressPolicy, HttpRequest, send};
use grdr_model::mint_prefixed_id;
use grdr_schema::defaults::load_embedded_defaults;
use grdr_schema::json_scan::{JsonBounds, parse_json_bytes};
use jiff::Timestamp;
use url::{Host, Url, form_urlencoded};
use zeroize::Zeroizing;

use crate::IntegrationError;
use crate::plugin_creds::{MintedShortLivedCredential, PluginCredentialKind, PluginRegistration};

pub(crate) fn scoped_egress_policy(
    reg: &PluginRegistration,
    egress: &EgressPolicy,
    rpc_timeout_ms: u64,
) -> Result<EgressPolicy, IntegrationError> {
    let base = egress
        .clone()
        .try_narrow_host_constraints(&reg.allowed_egress_hosts)
        .map_err(|e| IntegrationError::EgressDenied(e.to_string()))?;
    Ok(base.with_request_timeout_cap(Duration::from_millis(rpc_timeout_ms.max(1))))
}

pub(crate) fn validate_exchange_endpoint_url(
    endpoint: &str,
    egress: &EgressPolicy,
) -> Result<Url, IntegrationError> {
    let parsed = Url::parse(endpoint).map_err(|e| {
        IntegrationError::PluginCredentialExchange(format!("invalid credential endpoint URL: {e}"))
    })?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" => {
            let loopback_permitted = match parsed.host() {
                Some(Host::Ipv4(ip)) if ip.is_loopback() => {
                    egress.permits_ip(std::net::IpAddr::V4(ip))
                }
                Some(Host::Ipv6(ip)) if ip.is_loopback() => {
                    egress.permits_ip(std::net::IpAddr::V6(ip))
                }
                _ => false,
            };
            if loopback_permitted {
                Ok(parsed)
            } else {
                Err(IntegrationError::PluginCredentialExchange(
                    "credential exchange endpoint must use https:// scheme".into(),
                ))
            }
        }
        other => Err(IntegrationError::PluginCredentialExchange(format!(
            "unsupported credential endpoint scheme `{other}` (expected https)"
        ))),
    }
}

pub(crate) fn mint_credential_id(prefix: &str, now: Timestamp) -> Result<String, IntegrationError> {
    let rnd = grdr_crypto::random_bytes_16().map_err(|e| {
        IntegrationError::PluginCredentialExchange(format!("credential ID entropy failed: {e}"))
    })?;
    let tail: &[u8; 10] = rnd
        .get(..10)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| {
            IntegrationError::PluginCredentialExchange("credential ID entropy slice invalid".into())
        })?;
    Ok(mint_prefixed_id(prefix, now, tail))
}

#[must_use]
pub fn is_valid_entra_tenant_id(tenant_id: &str) -> bool {
    let trimmed = tenant_id.trim();
    !trimmed.is_empty()
        && !matches!(trimmed, "." | "..")
        && !trimmed.starts_with('.')
        && !trimmed.ends_with('.')
        && !trimmed.contains("..")
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

pub(crate) fn build_entra_endpoint(tenant_id: &str) -> Result<String, IntegrationError> {
    let trimmed = tenant_id.trim();
    if !is_valid_entra_tenant_id(trimmed) {
        return Err(IntegrationError::PluginCredentialExchange(
            "invalid Entra tenant_id format".into(),
        ));
    }
    let defaults = load_embedded_defaults()
        .map_err(|e| IntegrationError::PluginCredentialExchange(e.to_string()))?;
    let base = defaults
        .config
        .network
        .entra_authority_url
        .trim_end_matches('/');
    let url = Url::parse(base).map_err(|e| {
        IntegrationError::PluginCredentialExchange(format!("invalid Entra authority URL: {e}"))
    })?;
    if url.scheme() != "https" {
        return Err(IntegrationError::PluginCredentialExchange(
            "configured Entra authority URL must use https:// scheme".into(),
        ));
    }
    Ok(format!("{base}/{trimmed}/oauth2/v2.0/token"))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn exchange_oauth2_token(
    kind: PluginCredentialKind,
    token_endpoint: &str,
    client_id: &str,
    client_secret: &str,
    scope: Option<&str>,
    mut extra_meta: BTreeMap<String, String>,
    egress: &EgressPolicy,
    token_bounds: JsonBounds,
    capped_ttl: i64,
    now: Timestamp,
) -> Result<MintedShortLivedCredential, IntegrationError> {
    if client_id.trim().is_empty() || client_secret.trim().is_empty() {
        return Err(IntegrationError::PluginCredentialExchange(
            "root OAuth client_id and client_secret must be non-empty".into(),
        ));
    }
    let parsed_url = validate_exchange_endpoint_url(token_endpoint, egress)?;
    let bounded_egress = egress
        .clone()
        .with_max_response_bytes_cap(token_bounds.max_bytes);
    let body_raw = {
        let mut serializer = form_urlencoded::Serializer::new(String::new());
        serializer.append_pair("grant_type", "client_credentials");
        serializer.append_pair("client_id", client_id);
        serializer.append_pair("client_secret", client_secret);
        if let Some(sc) = scope.map(str::trim).filter(|s| !s.is_empty()) {
            serializer.append_pair("scope", sc);
        }
        Zeroizing::new(serializer.finish())
    };
    let req = HttpRequest {
        method: "POST".to_owned(),
        url: parsed_url.as_str().to_owned(),
        content_type: "application/x-www-form-urlencoded".to_owned(),
        headers: BTreeMap::from([("accept".to_owned(), "application/json".to_owned())]),
        body: body_raw.as_bytes().to_vec(),
    };
    let resp = send(&req, &bounded_egress).await?;
    if !(200..300).contains(&resp.http_status) {
        return Err(crate::classify_token_http_error("token endpoint", &resp));
    }
    let parsed = parse_json_bytes(&resp.body, token_bounds)
        .map_err(|e| IntegrationError::PluginCredentialExchange(format!("token JSON: {e}")))?;
    let token = parsed
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            IntegrationError::PluginCredentialExchange(
                "token response missing non-empty access_token".into(),
            )
        })?;
    let reported_ttl = parsed
        .get("expires_in")
        .and_then(|v| v.as_i64())
        .filter(|&secs| secs > 0)
        .ok_or_else(|| {
            IntegrationError::PluginCredentialExchange(
                "token response missing positive integer expires_in".into(),
            )
        })?;
    let effective_ttl = reported_ttl.min(capped_ttl).max(1);
    let expires_at = now
        .checked_add(jiff::Span::new().seconds(effective_ttl))
        .map_err(|e| {
            IntegrationError::PluginCredentialExchange(format!("timestamp overflow: {e}"))
        })?;
    if let Some(token_type) = parsed.get("token_type").and_then(|v| v.as_str()) {
        extra_meta.insert("token_type".to_owned(), token_type.to_owned());
    }
    if let Some(resp_scope) = parsed.get("scope").and_then(|v| v.as_str()) {
        extra_meta.insert("scope".to_owned(), resp_scope.to_owned());
    }
    Ok(MintedShortLivedCredential {
        credential_id: mint_credential_id("cred-", now)?,
        kind,
        bearer_token: token.to_owned(),
        access_key_id: None,
        secret_access_key: None,
        session_token: None,
        expires_at,
        metadata: extra_meta,
    })
}
