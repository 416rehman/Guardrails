// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Organisation judge setting, secret-store reference validation, and conformance-on-save gate.

use serde::{Deserialize, Serialize};

use grdr_schema::limits::ServerJudgeLimits;

use crate::ai::{BackendProtocol, JudgeBackend, JudgeError, ResidencyClass};
use crate::ai_conformance::{
    ConformanceReport, is_floating_model_alias, verify_backend_certification,
};
use crate::ai_wire::{is_disallowed_wire_char, judge_limits};

const PLAINTEXT_KEY_PREFIXES: &[&str] = &[
    "sk-",
    "sk_live_",
    "sk_test_",
    "aiza",
    "ghp_",
    "gho_",
    "github_pat_",
    "glpat-",
    "gsk_",
    "hf_",
    "akia",
    "eyj",
    "ya29.",
    "xoxb-",
    "xoxp-",
    "bearer ",
    "api-key:",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JudgePayer {
    CustomerKey,
    Local,
    PlatformCapped,
}

/// Reference to a credential stored in the organisation secret store. Never holds key material.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JudgeSecretRef {
    pub store: String,
    pub key: String,
}

/// Organisation-level judge configuration (`docs/design/19-ai-and-ml.md`).
///
/// The base URL has no default (P14), credentials are referenced by `store` and `key` only, and
/// saving the setting runs conformance verification against the chosen backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgJudgeSetting {
    pub backend_kind: BackendProtocol,
    pub endpoint_url: String,
    pub pinned_model_id: String,
    #[serde(default)]
    pub credential_ref: Option<JudgeSecretRef>,
    pub residency: ResidencyClass,
    pub prompt_pack_version: String,
    pub payer: JudgePayer,
    #[serde(default)]
    pub allow_loopback_http: bool,
    #[serde(default)]
    pub monthly_token_budget: Option<u64>,
    /// Pack-declared deterministic signal names that corroborate a `malicious` verdict for `Block`.
    #[serde(default)]
    pub corroborating_signals: Vec<String>,
}

/// Validates an [`OrgJudgeSetting`] against `contracts/limits.toml` and security invariants.
pub fn validate_org_judge_setting(setting: &OrgJudgeSetting) -> Result<(), JudgeError> {
    let limits = judge_limits()?;
    validate_org_judge_setting_with_limits(setting, limits)
}

/// Same as [`validate_org_judge_setting`] using explicit limits.
pub fn validate_org_judge_setting_with_limits(
    setting: &OrgJudgeSetting,
    limits: &ServerJudgeLimits,
) -> Result<(), JudgeError> {
    validate_endpoint_url(
        &setting.endpoint_url,
        setting.allow_loopback_http,
        limits.max_endpoint_url_bytes,
    )?;
    if setting.pinned_model_id.len() > limits.max_model_id_bytes
        || is_floating_model_alias(&setting.pinned_model_id)
    {
        return Err(JudgeError::invalid_request(
            "pinned_model_id must be a non-empty pinned revision, not a floating alias",
        ));
    }
    if !is_safe_token(&setting.prompt_pack_version, limits.max_stop_reason_bytes) {
        return Err(JudgeError::invalid_request(
            "prompt_pack_version is empty, too long, or contains disallowed characters",
        ));
    }
    match setting.payer {
        JudgePayer::Local => {
            if let Some(secret_ref) = &setting.credential_ref {
                validate_secret_ref(secret_ref, limits.max_secret_ref_bytes)?;
            }
        }
        JudgePayer::CustomerKey | JudgePayer::PlatformCapped => {
            let secret_ref = setting.credential_ref.as_ref().ok_or_else(|| {
                JudgeError::invalid_request(
                    "credential_ref is required when payer is customer-key or platform-capped",
                )
            })?;
            validate_secret_ref(secret_ref, limits.max_secret_ref_bytes)?;
        }
    }
    if let Some(budget) = setting.monthly_token_budget
        && (budget == 0 || budget > limits.monthly_token_budget)
    {
        return Err(JudgeError::invalid_request(format!(
            "monthly_token_budget must lie in 1..={}",
            limits.monthly_token_budget
        )));
    }
    if setting.corroborating_signals.len() > limits.max_corroborating_signals {
        return Err(JudgeError::invalid_request(format!(
            "corroborating_signals exceeds server.judge.max_corroborating_signals ({})",
            limits.max_corroborating_signals
        )));
    }
    for signal in &setting.corroborating_signals {
        if !is_safe_token(signal, limits.max_id_bytes) {
            return Err(JudgeError::invalid_request(
                "corroborating_signals entry is empty, too long, or contains invalid characters",
            ));
        }
    }
    Ok(())
}

/// Validates `setting` and runs full conformance certification against `backend` before saving.
pub async fn save_org_judge_setting_checked<B: JudgeBackend + ?Sized>(
    setting: &OrgJudgeSetting,
    backend: &B,
    nonce: u64,
) -> Result<ConformanceReport, JudgeError> {
    validate_org_judge_setting(setting)?;
    let info = backend.describe();
    if info.protocol != setting.backend_kind {
        return Err(JudgeError::invalid_request(
            "backend protocol does not match setting.backend_kind",
        ));
    }
    if info.pinned_model_revision != setting.pinned_model_id {
        return Err(JudgeError::invalid_request(
            "backend pinned_model_revision does not match setting.pinned_model_id",
        ));
    }
    verify_backend_certification(backend, nonce).await
}

/// Validates a secret store reference and rejects values that resemble inline plaintext API keys.
pub fn validate_secret_ref(
    secret_ref: &JudgeSecretRef,
    max_bytes: usize,
) -> Result<(), JudgeError> {
    let store = secret_ref.store.trim();
    let key = secret_ref.key.trim();
    if store.is_empty()
        || key.is_empty()
        || store != secret_ref.store
        || key != secret_ref.key
        || store.len() > max_bytes
        || key.len() > max_bytes
    {
        return Err(JudgeError::invalid_request(
            "credential_ref store and key must be trimmed, non-empty, and within max_secret_ref_bytes",
        ));
    }
    if !store
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(JudgeError::invalid_request(
            "credential_ref store contains disallowed characters",
        ));
    }
    if store == "."
        || store == ".."
        || store.contains("..")
        || store.starts_with('/')
        || store.ends_with('/')
        || store.contains("//")
    {
        return Err(JudgeError::invalid_request(
            "credential_ref store contains an empty or traversal segment",
        ));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
    {
        return Err(JudgeError::invalid_request(
            "credential_ref key must be a secret-store path, not a raw credential",
        ));
    }
    if key.starts_with('/') || key.ends_with('/') {
        return Err(JudgeError::invalid_request(
            "credential_ref key must not start or end with '/'",
        ));
    }
    for segment in key.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(JudgeError::invalid_request(
                "credential_ref key contains an empty or traversal segment",
            ));
        }
    }
    let key_lower = key.to_ascii_lowercase();
    let looks_like_key = key_lower
        .split(['/', ':'])
        .any(|seg| PLAINTEXT_KEY_PREFIXES.iter().any(|p| seg.starts_with(p)))
        || PLAINTEXT_KEY_PREFIXES
            .iter()
            .any(|p| key_lower.starts_with(p));
    if looks_like_key {
        return Err(JudgeError::invalid_request(
            "credential_ref key appears to hold a plaintext API key instead of a reference",
        ));
    }
    Ok(())
}

fn validate_endpoint_url(
    raw: &str,
    allow_loopback_http: bool,
    max_bytes: usize,
) -> Result<(), JudgeError> {
    if raw.is_empty()
        || raw.len() > max_bytes
        || raw.chars().any(|c| {
            is_disallowed_wire_char(c) || c.is_ascii_whitespace() || matches!(c, '\\' | '#')
        })
    {
        return Err(JudgeError::policy_denied(
            "endpoint_url must be a bounded URL without whitespace, control, or fragment characters",
        ));
    }
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or_else(|| JudgeError::policy_denied("endpoint_url must include an explicit scheme"))?;
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    if authority.is_empty() || authority.contains('@') {
        return Err(JudgeError::policy_denied(
            "endpoint_url must name a host and must not embed credentials",
        ));
    }
    let host = extract_authority_host(authority)?;
    match scheme {
        "https" => Ok(()),
        "http" if allow_loopback_http && is_loopback_host(host) => Ok(()),
        "http" => Err(JudgeError::policy_denied(
            "plain http endpoint_url is refused except loopback when allow_loopback_http is set",
        )),
        _ => Err(JudgeError::policy_denied(
            "endpoint_url scheme must be https (or loopback http when explicitly permitted)",
        )),
    }
}

fn extract_authority_host(authority: &str) -> Result<&str, JudgeError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| JudgeError::policy_denied("unclosed IPv6 literal in endpoint_url"))?;
        if let Some(port_str) = after.strip_prefix(':') {
            check_port(port_str)?;
        } else if !after.is_empty() {
            return Err(JudgeError::policy_denied(
                "invalid authority suffix in endpoint_url",
            ));
        }
        return Ok(host);
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        check_port(port_str)?;
        Ok(host)
    } else {
        Ok(authority)
    }
}

fn check_port(port_str: &str) -> Result<(), JudgeError> {
    let port = port_str
        .parse::<u16>()
        .map_err(|_| JudgeError::policy_denied("invalid port in endpoint_url"))?;
    if port == 0 {
        return Err(JudgeError::policy_denied("endpoint_url port 0 is invalid"));
    }
    Ok(())
}

// Matches grdr-egress, which rejects ::1/128 under IPV4_CARRYING_V6 checks.
fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1"
}

fn is_safe_token(raw: &str, max_bytes: usize) -> bool {
    !raw.is_empty()
        && raw.trim() == raw
        && raw.len() <= max_bytes
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}
