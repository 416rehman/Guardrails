// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64_URL};
use grdr_crypto::{
    constant_time_eq, domain_hmac_sha256, encode_lower_hex, hmac_sha256, verify_ed25519_raw,
};
use grdr_model::{OnFailure, TrustedKeyInfo};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::IntegrationError;

pub(crate) const REPLAY_TOLERANCE_SECS: i64 = 300;
const MAX_REPLAY_ENTRIES: usize = 10_000;
const SILENT_ENV_GAP_SECS: i64 = 86_400;
const CLOCK_SKEW_TOLERANCE_SECS: i64 = 60;
const MIN_KEY_BYTES: usize = 16;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopilotEnvPolicy {
    pub allowed_issuers: BTreeSet<String>,
    pub allowed_audiences: BTreeSet<String>,
    pub allowed_appids: BTreeSet<String>,
    pub trusted_jwt_ed25519_keys: BTreeMap<String, Vec<u8>>,
    pub trusted_jwt_hs256_keys: BTreeMap<String, Vec<u8>>,
    pub pseudonym_key: Vec<u8>,
    pub trusted_pack_keys: Vec<TrustedKeyInfo>,
    pub vendor_on_failure: OnFailure,
    pub shadow_mode: bool,
}

#[derive(Debug, Default)]
pub struct VpaReplayAndEnvTracker {
    seen_replay_tokens: Mutex<BTreeMap<String, i64>>,
    last_env_call_secs: Mutex<BTreeMap<String, i64>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedCopilotClaims {
    pub(crate) jti: String,
    pub(crate) expires_at_secs: i64,
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum JwtAudience {
    Single(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct CopilotJwtClaims {
    iss: String,
    aud: JwtAudience,
    #[serde(default)]
    appid: Option<String>,
    #[serde(default)]
    azp: Option<String>,
    exp: i64,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    jti: String,
}

impl std::fmt::Debug for CopilotEnvPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CopilotEnvPolicy")
            .field("allowed_issuers", &self.allowed_issuers)
            .field("allowed_audiences", &self.allowed_audiences)
            .field("allowed_appids", &self.allowed_appids)
            .field(
                "trusted_jwt_ed25519_kids",
                &self.trusted_jwt_ed25519_keys.keys().collect::<Vec<_>>(),
            )
            .field(
                "trusted_jwt_hs256_kids",
                &self.trusted_jwt_hs256_keys.keys().collect::<Vec<_>>(),
            )
            .field("pseudonym_key", &"[REDACTED]")
            .field("trusted_pack_keys_len", &self.trusted_pack_keys.len())
            .field("vendor_on_failure", &self.vendor_on_failure)
            .field("shadow_mode", &self.shadow_mode)
            .finish()
    }
}

impl Drop for CopilotEnvPolicy {
    fn drop(&mut self) {
        for secret in self.trusted_jwt_hs256_keys.values_mut() {
            secret.zeroize();
        }
        self.pseudonym_key.zeroize();
    }
}

impl JwtAudience {
    fn contains_any(&self, allowed: &BTreeSet<String>) -> bool {
        match self {
            Self::Single(aud) => allowed.contains(aud),
            Self::Many(auds) => auds.iter().any(|aud| allowed.contains(aud)),
        }
    }
}

impl VpaReplayAndEnvTracker {
    fn insert_replay_token(
        &self,
        cache_key: String,
        expires_at_secs: i64,
        now_secs: i64,
        label: &str,
    ) -> Result<(), IntegrationError> {
        let mut guard = self
            .seen_replay_tokens
            .lock()
            .map_err(|_| IntegrationError::OutboxState("replay cache poisoned".to_owned()))?;
        guard.retain(|_, exp| *exp > now_secs);
        if guard.contains_key(&cache_key) {
            return Err(IntegrationError::EgressDenied(format!(
                "duplicate {label} rejected by replay cache"
            )));
        }
        if guard.len() >= MAX_REPLAY_ENTRIES
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
        guard.insert(cache_key, expires_at_secs);
        Ok(())
    }

    pub fn record_webhook_id(
        &self,
        webhook_id: &str,
        now_secs: i64,
    ) -> Result<(), IntegrationError> {
        if webhook_id.trim().is_empty()
            || webhook_id
                .bytes()
                .any(|b| b.is_ascii_control() || b == b' ')
        {
            return Err(IntegrationError::MalformedPayload(
                "webhook-id must be non-empty".to_owned(),
            ));
        }
        let exp = now_secs.saturating_add(REPLAY_TOLERANCE_SECS);
        self.insert_replay_token(format!("wh:{webhook_id}"), exp, now_secs, "webhook-id")
    }

    pub fn record_jti(
        &self,
        jti: &str,
        expires_at_secs: i64,
        now_secs: i64,
    ) -> Result<(), IntegrationError> {
        let effective_exp = expires_at_secs.max(now_secs.saturating_add(REPLAY_TOLERANCE_SECS));
        self.insert_replay_token(format!("jti:{jti}"), effective_exp, now_secs, "jwt jti")
    }

    pub fn record_environment_call(&self, env_id: &str, now_secs: i64) {
        if let Ok(mut guard) = self.last_env_call_secs.lock() {
            guard.insert(env_id.to_owned(), now_secs);
        }
    }

    #[must_use]
    pub fn find_silent_environments(
        &self,
        registered_envs: &[String],
        now_secs: i64,
    ) -> Vec<String> {
        let Ok(guard) = self.last_env_call_secs.lock() else {
            return registered_envs.to_vec();
        };
        registered_envs
            .iter()
            .filter(|env_id| {
                guard
                    .get(env_id.as_str())
                    .is_none_or(|last| now_secs.saturating_sub(*last) >= SILENT_ENV_GAP_SECS)
            })
            .cloned()
            .collect()
    }
}

pub(crate) fn pseudonymise_actor(
    pseudonym_key: &[u8],
    domain: &str,
    raw_actor: &str,
) -> Result<String, IntegrationError> {
    if pseudonym_key.len() < MIN_KEY_BYTES {
        return Err(IntegrationError::InvalidManifest(
            "org pseudonymisation key must be at least 16 bytes".to_owned(),
        ));
    }
    let normalized = raw_actor.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return Err(IntegrationError::MalformedPayload(
            "actor identifier must not be empty".to_owned(),
        ));
    }
    Ok(encode_lower_hex(&domain_hmac_sha256(
        pseudonym_key,
        domain,
        normalized.as_bytes(),
    )))
}

pub(crate) fn verify_standard_webhooks_hmac(
    webhook_id: &str,
    timestamp_secs: i64,
    signature_header: &str,
    raw_body: &str,
    secret: &[u8],
    now_secs: i64,
) -> Result<(), IntegrationError> {
    if secret.is_empty() {
        return Err(IntegrationError::EgressDenied(
            "Anthropic webhook signing secret must not be empty".to_owned(),
        ));
    }
    if webhook_id.trim().is_empty()
        || webhook_id
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err(IntegrationError::MalformedPayload(
            "Anthropic webhook_id must be non-empty".to_owned(),
        ));
    }
    if now_secs.abs_diff(timestamp_secs) > u64::try_from(REPLAY_TOLERANCE_SECS).unwrap_or(300) {
        return Err(IntegrationError::EgressDenied(
            "Anthropic hook timestamp outside 5-minute replay window".to_owned(),
        ));
    }
    let signed_content = format!("{webhook_id}.{timestamp_secs}.{raw_body}");
    let expected = hmac_sha256(secret, signed_content.as_bytes());
    for token in signature_header.split_whitespace() {
        if let Some(b64_sig) = token.strip_prefix("v1,")
            && let Ok(decoded) = B64.decode(b64_sig)
            && constant_time_eq(&decoded, &expected)
        {
            return Ok(());
        }
    }
    Err(IntegrationError::EgressDenied(
        "Anthropic webhook signature verification failed".to_owned(),
    ))
}

pub(crate) fn verify_copilot_bearer_jwt(
    raw_token: &str,
    policy: &CopilotEnvPolicy,
    now_secs: i64,
) -> Result<VerifiedCopilotClaims, IntegrationError> {
    let token = raw_token.trim();
    let token = token
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("bearer "))
        .and_then(|_| token.get(7..))
        .unwrap_or(token)
        .trim();
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(IntegrationError::EgressDenied(
            "Copilot bearer JWT is missing or malformed".to_owned(),
        ));
    }
    let mut parts = token.split('.');
    let (Some(header_b64), Some(claims_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(IntegrationError::EgressDenied(
            "Copilot bearer token must be a compact 3-part JWS".to_owned(),
        ));
    };
    if header_b64.is_empty() || claims_b64.is_empty() || sig_b64.is_empty() {
        return Err(IntegrationError::EgressDenied(
            "Copilot bearer JWT contains empty segment".to_owned(),
        ));
    }
    let header_bytes = B64_URL
        .decode(header_b64)
        .map_err(|_| IntegrationError::EgressDenied("invalid JWT header base64url".to_owned()))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| IntegrationError::EgressDenied("invalid JWT header JSON".to_owned()))?;
    if header.alg.eq_ignore_ascii_case("none") {
        return Err(IntegrationError::EgressDenied(
            "unsigned JWT algorithm `none` rejected".to_owned(),
        ));
    }
    let kid = header
        .kid
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .ok_or_else(|| IntegrationError::EgressDenied("JWT header missing `kid`".to_owned()))?;
    let sig_bytes = B64_URL.decode(sig_b64).map_err(|_| {
        IntegrationError::EgressDenied("invalid JWT signature base64url".to_owned())
    })?;
    let signing_input = format!("{header_b64}.{claims_b64}");

    match header.alg.as_str() {
        "EdDSA" => {
            let pk_vec = policy.trusted_jwt_ed25519_keys.get(kid).ok_or_else(|| {
                IntegrationError::EgressDenied(format!("untrusted EdDSA JWT key `{kid}`"))
            })?;
            let pk_arr: [u8; 32] = pk_vec.as_slice().try_into().map_err(|_| {
                IntegrationError::EgressDenied("invalid Ed25519 public key length".to_owned())
            })?;
            let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
                IntegrationError::EgressDenied("invalid EdDSA signature length".to_owned())
            })?;
            verify_ed25519_raw(&pk_arr, signing_input.as_bytes(), &sig_arr).map_err(|_| {
                IntegrationError::EgressDenied("Copilot JWT EdDSA verification failed".to_owned())
            })?;
        }
        "HS256" => {
            let secret = policy.trusted_jwt_hs256_keys.get(kid).ok_or_else(|| {
                IntegrationError::EgressDenied(format!("untrusted HS256 JWT key `{kid}`"))
            })?;
            if secret.len() < MIN_KEY_BYTES {
                return Err(IntegrationError::EgressDenied(
                    "HS256 JWT verification key below minimum 16-byte strength".to_owned(),
                ));
            }
            let expected = hmac_sha256(secret, signing_input.as_bytes());
            if !constant_time_eq(&sig_bytes, &expected) {
                return Err(IntegrationError::EgressDenied(
                    "Copilot JWT HS256 verification failed".to_owned(),
                ));
            }
        }
        other => {
            return Err(IntegrationError::EgressDenied(format!(
                "unsupported Copilot JWT algorithm `{other}`"
            )));
        }
    }

    let claims_bytes = B64_URL
        .decode(claims_b64)
        .map_err(|_| IntegrationError::EgressDenied("invalid JWT claims base64url".to_owned()))?;
    let claims: CopilotJwtClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|_| IntegrationError::EgressDenied("invalid JWT claims JSON".to_owned()))?;
    if claims.iss.is_empty() || !policy.allowed_issuers.contains(&claims.iss) {
        return Err(IntegrationError::EgressDenied(
            "Copilot JWT issuer not in instance allowlist".to_owned(),
        ));
    }
    if policy.allowed_audiences.is_empty() || !claims.aud.contains_any(&policy.allowed_audiences) {
        return Err(IntegrationError::EgressDenied(
            "Copilot JWT audience not in instance allowlist".to_owned(),
        ));
    }
    let appid = claims.appid.or(claims.azp).unwrap_or_default();
    if appid.is_empty() || !policy.allowed_appids.contains(&appid) {
        return Err(IntegrationError::EgressDenied(
            "Copilot JWT appid not in instance allowlist".to_owned(),
        ));
    }
    if claims.exp <= now_secs {
        return Err(IntegrationError::EgressDenied(
            "Copilot JWT has expired".to_owned(),
        ));
    }
    if let Some(nbf) = claims.nbf
        && now_secs.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) < nbf
    {
        return Err(IntegrationError::EgressDenied(
            "Copilot JWT not yet valid".to_owned(),
        ));
    }
    if claims.jti.trim().is_empty()
        || claims
            .jti
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err(IntegrationError::EgressDenied(
            "Copilot JWT missing valid `jti` claim".to_owned(),
        ));
    }

    Ok(VerifiedCopilotClaims {
        jti: claims.jti,
        expires_at_secs: claims.exp,
    })
}
