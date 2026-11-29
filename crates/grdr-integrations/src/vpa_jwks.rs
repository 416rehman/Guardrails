// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use rustls::SignatureScheme;
use serde::Deserialize;

use crate::IntegrationError;
use crate::transport::{HttpRequestSpec, HttpTransportPolicy, execute_pinned_http};

const MAX_MODULUS_BYTES: usize = 1024;
const MAX_EXPONENT_BYTES: usize = 8;
const DER_SEQUENCE: u8 = 0x30;
const DER_INTEGER: u8 = 0x02;
const DER_LONG_FORM: u8 = 0x80;

#[derive(Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, rename = "use")]
    usage: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

/// What the cache holds. Every fetch, good or bad, records when it was tried, so a provider that
/// is down or slow is asked at most once per `min_refetch_secs`.
enum CacheState {
    Empty,
    Loaded {
        keys: BTreeMap<String, Vec<u8>>,
        fetched_at_secs: i64,
        attempted_at_secs: i64,
    },
    Failed {
        attempted_at_secs: i64,
    },
}

/// The RS256 signing keys an identity provider publishes at a JWKS URL, such as Microsoft Entra.
///
/// The URL is fetched through the pinned HTTP transport, so private and metadata addresses are
/// refused like any other outbound call. Keys are matched by `kid`; a token naming a `kid` the
/// provider does not publish is rejected. An unknown `kid` triggers a refetch at most once per
/// `min_refetch_secs`, so rotation works and a flood of bad tokens cannot hammer the provider.
/// One lock is held across a fetch, so concurrent callers share a single request. When the
/// provider cannot be reached, keys older than the time to live are not used.
pub struct JwksCache {
    url: String,
    ttl_secs: i64,
    min_refetch_secs: i64,
    max_keys: usize,
    state: tokio::sync::Mutex<CacheState>,
}

impl JwksCache {
    #[must_use]
    pub fn new(
        url: impl Into<String>,
        ttl_secs: i64,
        min_refetch_secs: i64,
        max_keys: usize,
    ) -> Self {
        Self {
            url: url.into(),
            ttl_secs,
            min_refetch_secs,
            max_keys,
            state: tokio::sync::Mutex::new(CacheState::Empty),
        }
    }

    /// The keys to verify a token whose header names `kid`, fetching them when the cache is empty,
    /// stale or has not seen that `kid`.
    pub async fn keys_for(
        &self,
        kid: &str,
        transport: &HttpTransportPolicy,
        now_secs: i64,
    ) -> Result<BTreeMap<String, Vec<u8>>, IntegrationError> {
        let mut state = self.state.lock().await;
        let backed_off =
            |attempted: i64| now_secs.saturating_sub(attempted) < self.min_refetch_secs;
        let kept = match &*state {
            CacheState::Empty => None,
            CacheState::Failed { attempted_at_secs } if backed_off(*attempted_at_secs) => {
                return Err(IntegrationError::Transient(
                    "the JWKS endpoint failed recently; not asking again yet".to_owned(),
                ));
            }
            CacheState::Failed { .. } => None,
            CacheState::Loaded {
                keys,
                fetched_at_secs,
                attempted_at_secs,
            } => {
                let fresh = now_secs.saturating_sub(*fetched_at_secs) < self.ttl_secs;
                let known = keys.contains_key(kid);
                if known && fresh || !known && backed_off(*attempted_at_secs) {
                    return Ok(keys.clone());
                }
                if backed_off(*attempted_at_secs) {
                    return Err(IntegrationError::Transient(
                        "the cached keys expired and the JWKS endpoint failed recently".to_owned(),
                    ));
                }
                Some((keys.clone(), *fetched_at_secs))
            }
        };
        match fetch_jwks(&self.url, transport, self.max_keys).await {
            Ok(keys) => {
                *state = CacheState::Loaded {
                    keys: keys.clone(),
                    fetched_at_secs: now_secs,
                    attempted_at_secs: now_secs,
                };
                Ok(keys)
            }
            Err(err) => {
                *state = match kept {
                    Some((keys, fetched_at_secs)) => CacheState::Loaded {
                        keys,
                        fetched_at_secs,
                        attempted_at_secs: now_secs,
                    },
                    None => CacheState::Failed {
                        attempted_at_secs: now_secs,
                    },
                };
                Err(err)
            }
        }
    }
}

/// The `kid` a compact JWT names in its header, without checking anything else about it.
#[must_use]
pub fn jwt_key_id(raw_token: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Header {
        kid: Option<String>,
    }
    let token = raw_token.trim();
    let token = token
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("bearer "))
        .and_then(|_| token.get(7..))
        .unwrap_or(token);
    let header_b64 = token.split('.').next()?;
    let header: Header = serde_json::from_slice(&B64_URL.decode(header_b64).ok()?).ok()?;
    header
        .kid
        .map(|k| k.trim().to_owned())
        .filter(|k| !k.is_empty())
}

/// Checks an RS256 signature with a PKCS#1 `RSAPublicKey`. Keys under 2048 or over 8192 bits are
/// refused by the verifier.
pub(crate) fn verify_rs256(
    public_key_der: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), IntegrationError> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let algorithms = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == SignatureScheme::RSA_PKCS1_SHA256)
        .map(|(_, algorithms)| *algorithms)
        .unwrap_or_default();
    if algorithms.iter().any(|alg| {
        alg.verify_signature(public_key_der, message, signature)
            .is_ok()
    }) {
        return Ok(());
    }
    Err(IntegrationError::EgressDenied(
        "Copilot JWT RS256 verification failed".to_owned(),
    ))
}

async fn fetch_jwks(
    url: &str,
    transport: &HttpTransportPolicy,
    max_keys: usize,
) -> Result<BTreeMap<String, Vec<u8>>, IntegrationError> {
    let req = HttpRequestSpec {
        method: "GET".to_owned(),
        url: url.to_owned(),
        content_type: String::new(),
        headers: BTreeMap::new(),
        body: Vec::new(),
    };
    let resp = execute_pinned_http(&req, transport).await?;
    if !(200..300).contains(&resp.http_status) {
        return Err(IntegrationError::OutboxState(format!(
            "JWKS endpoint returned HTTP {}",
            resp.http_status
        )));
    }
    parse_jwks(&resp.body, max_keys)
}

pub(crate) fn parse_jwks(
    body: &[u8],
    max_keys: usize,
) -> Result<BTreeMap<String, Vec<u8>>, IntegrationError> {
    let set: JwkSet = serde_json::from_slice(body)
        .map_err(|e| IntegrationError::MalformedPayload(format!("JWKS document: {e}")))?;
    if set.keys.len() > max_keys {
        return Err(IntegrationError::MalformedPayload(format!(
            "JWKS document lists {} keys, more than the {max_keys} allowed",
            set.keys.len()
        )));
    }
    let mut keys = BTreeMap::new();
    for jwk in set.keys {
        let signs_rs256 = jwk.kty == "RSA"
            && jwk.alg.as_deref().is_none_or(|a| a == "RS256")
            && jwk.usage.as_deref().is_none_or(|u| u == "sig");
        let (Some(kid), Some(n), Some(e)) = (jwk.kid, jwk.n, jwk.e) else {
            continue;
        };
        if !signs_rs256 {
            continue;
        }
        if let Some(der) = rsa_public_key_der(&n, &e) {
            keys.insert(kid, der);
        }
    }
    Ok(keys)
}

fn rsa_public_key_der(n_b64: &str, e_b64: &str) -> Option<Vec<u8>> {
    let n = B64_URL.decode(n_b64).ok()?;
    let e = B64_URL.decode(e_b64).ok()?;
    if n.is_empty() || n.len() > MAX_MODULUS_BYTES || e.is_empty() || e.len() > MAX_EXPONENT_BYTES {
        return None;
    }
    let mut body = der_unsigned_integer(&n);
    body.extend(der_unsigned_integer(&e));
    let mut out = vec![DER_SEQUENCE];
    out.extend(der_length(body.len()));
    out.extend(body);
    Some(out)
}

fn der_unsigned_integer(bytes: &[u8]) -> Vec<u8> {
    let trimmed: &[u8] = match bytes.iter().position(|b| *b != 0) {
        Some(first) => bytes.get(first..).unwrap_or(bytes),
        None => &[0],
    };
    let needs_pad = trimmed.first().is_some_and(|b| b & DER_LONG_FORM != 0);
    let mut content = Vec::with_capacity(trimmed.len().saturating_add(1));
    if needs_pad {
        content.push(0);
    }
    content.extend_from_slice(trimmed);
    let mut out = vec![DER_INTEGER];
    out.extend(der_length(content.len()));
    out.extend(content);
    out
}

fn der_length(len: usize) -> Vec<u8> {
    if len < usize::from(DER_LONG_FORM) {
        return vec![u8::try_from(len).unwrap_or(0)];
    }
    let bytes: Vec<u8> = len
        .to_be_bytes()
        .into_iter()
        .skip_while(|b| *b == 0)
        .collect();
    let mut out = vec![DER_LONG_FORM | u8::try_from(bytes.len()).unwrap_or(0)];
    out.extend(bytes);
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use axum::Router;
    use axum::routing::get;
    use grdr_model::OnFailure;
    use tokio::net::TcpListener;

    use super::*;
    use crate::vpa_auth::{CopilotEnvPolicy, verify_copilot_bearer_jwt};

    // RS256 test vector: a throwaway 2048-bit key, its JWK parts, and tokens signed with it.
    const KEY_N: &str = "uX0zrMU4H5wUeBfRYbbP9JdodQnoiaQZ_TTmUzsaRQwcDAYfbH92W4sHbaPua2gOrBDTPXcKUJQ71RvLPFhnZc56UWo6OiyLGE3ysq8DC39buIvvdPzzrEQDZihpVPgphCIqL5S_G47e0S6uDAxJHcJ7D0444uI9wKlfQngMSqXkTsBJ5L-J59bTMDWelNyAaEHyAmva4WtGPGvJxNs5cGDruYJ9DMHL1jXEB-tWjPa7mnWOf1CaQZHRQxQOCA9QufgQPYFOVgBUq84Vp-RTJwHy8DrEC0LPkTzYyi2cq1Aw7nCCCRxhyc4p2ynyGX8K0v7pZ328KE-Gx9XKMlXEIw";
    const KEY_E: &str = "AQAB";
    const KID: &str = "kriMPdmBvx68skT8-mPAB3BseeA";
    const TOKEN: &str = concat!(
        "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsIng1dCI6ImtyaU1QZG1Cdng2OHNrVDgtbVBBQjNCc2VlQSIsImtpZCI6ImtyaU1QZG1Cdng2OHNrVDgtbVBBQjNCc2VlQSJ9",
        ".",
        "eyJhdWQiOiJhcGk6Ly9ndWFyZHJhaWxzLXZwYSIsImlzcyI6Imh0dHBzOi8vc3RzLndpbmRvd3MubmV0LzcyZjk4OGJmLTg2ZjEtNDFhZi05MWFiLTJkN2NkMDExZGI0Ny8iLCJpYXQiOjE3MDAwMDAwMDAsIm5iZiI6MTcwMDAwMDAwMCwiZXhwIjo0MTAyNDQ0ODAwLCJhcHBpZCI6ImFwcC1jb3BpbG90LTEiLCJhcHBpZGFjciI6IjIiLCJpZHAiOiJodHRwczovL3N0cy53aW5kb3dzLm5ldC83MmY5ODhiZi04NmYxLTQxYWYtOTFhYi0yZDdjZDAxMWRiNDcvIiwib2lkIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1Iiwic3ViIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1IiwidGlkIjoiNzJmOTg4YmYtODZmMS00MWFmLTkxYWItMmQ3Y2QwMTFkYjQ3IiwidmVyIjoiMS4wIiwianRpIjoianRpLXJzMjU2LTEifQ",
        ".",
        "VNwHqGwNddsqAEapYVSwbJ8l8fTqiBm5fkVU_4AJg85fbtLpdLDFmCCot8wEpl32icbGPJoNxAP0WeGGMbA254gVyEOOJj07L5WqoHGGj4glE1ArQsJKROM09WnAucc3xp58WUZ_up5RDOeLqTrnjTFPNS2B06w-uZUykN8U4t_AX8sxYXjR9eyh2et-2gsU4JODYP8s4-SMZqbHFyZXMkGalzyztJ5GM3vYDX3YGhADHitRm2Djcy41sPXTT7XTaKbR3x9K9UdHIvggaTmTkhK3luhpEE74JVCdokhjcPfuVX5bjJF4iSOpJ8B_DJfK-nxwwOna1HLfE5IPQgmHQw"
    );
    const TOKEN_ROTATED_KID: &str = concat!(
        "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsIng1dCI6ImtyaU1QZG1Cdng2OHNrVDgtbVBBQjNCc2VlQSIsImtpZCI6ImtpZC1yb3RhdGVkIn0",
        ".",
        "eyJhdWQiOiJhcGk6Ly9ndWFyZHJhaWxzLXZwYSIsImlzcyI6Imh0dHBzOi8vc3RzLndpbmRvd3MubmV0LzcyZjk4OGJmLTg2ZjEtNDFhZi05MWFiLTJkN2NkMDExZGI0Ny8iLCJpYXQiOjE3MDAwMDAwMDAsIm5iZiI6MTcwMDAwMDAwMCwiZXhwIjo0MTAyNDQ0ODAwLCJhcHBpZCI6ImFwcC1jb3BpbG90LTEiLCJhcHBpZGFjciI6IjIiLCJpZHAiOiJodHRwczovL3N0cy53aW5kb3dzLm5ldC83MmY5ODhiZi04NmYxLTQxYWYtOTFhYi0yZDdjZDAxMWRiNDcvIiwib2lkIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1Iiwic3ViIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1IiwidGlkIjoiNzJmOTg4YmYtODZmMS00MWFmLTkxYWItMmQ3Y2QwMTFkYjQ3IiwidmVyIjoiMS4wIiwianRpIjoianRpLXJzMjU2LTEifQ",
        ".",
        "pkxfNdxQwYl4Gl-nqM6oUByY4oEmlXpmj1oxLfBJhDKl-EbiyLJK_jSsvcW5BXp6uvKprdem89RbpZGq4lCaOuOVMMe0zOlvt1NrvTh2tm50FIkQWo8SYVNj4hFX45zaOvIbO94EC1mjaKYEqAOOit02DW_hQatMqr-s9o3ixl1v3VhEKdksxzusYEjRaUpO1NKc2W5u2SmEGhEUxfUsKX--aenvLv82c88ruAJ1rgYK5AJUSWfMSA9SB4kdvN8rgybrdwNAoV7wVI9FBypNvkzhRqDoJwvYiTG7HysCTCJVvAXfm0AtWwrRbOmQkzF3FvkANaOPb47HI-XflQga0g"
    );
    const TOKEN_UTI: &str = concat!(
        "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsIng1dCI6ImtyaU1QZG1Cdng2OHNrVDgtbVBBQjNCc2VlQSIsImtpZCI6ImtyaU1QZG1Cdng2OHNrVDgtbVBBQjNCc2VlQSJ9",
        ".",
        "eyJhdWQiOiJhcGk6Ly9ndWFyZHJhaWxzLXZwYSIsImlzcyI6Imh0dHBzOi8vc3RzLndpbmRvd3MubmV0LzcyZjk4OGJmLTg2ZjEtNDFhZi05MWFiLTJkN2NkMDExZGI0Ny8iLCJpYXQiOjE3MDAwMDAwMDAsIm5iZiI6MTcwMDAwMDAwMCwiZXhwIjo0MTAyNDQ0ODAwLCJhcHBpZCI6ImFwcC1jb3BpbG90LTEiLCJhcHBpZGFjciI6IjIiLCJpZHAiOiJodHRwczovL3N0cy53aW5kb3dzLm5ldC83MmY5ODhiZi04NmYxLTQxYWYtOTFhYi0yZDdjZDAxMWRiNDcvIiwib2lkIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1Iiwic3ViIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1IiwidGlkIjoiNzJmOTg4YmYtODZmMS00MWFmLTkxYWItMmQ3Y2QwMTFkYjQ3IiwidXRpIjoiWGszcFF6WTBXa1M4dk4xZEVYQU1QTEUiLCJ2ZXIiOiIxLjAifQ",
        ".",
        "kjRWtM--BZD5eJ1UOi0f_j0mUYd3zceGsywUm_L1tyrw0rcRjkNmXjykJ_Sd9cEZLc9YYOK2SGNfOtotIPTA4_1BupYJQWe5R2DEUrlcT7DrMHruiFqraGKUHAGepiZB4kDyq-A3ux6JMHss0h13fPPSGYpoTMW8HgFTMYyluux4ALI05CZ_uC2AmcacGw7W2rvIJ8g49h1rWz4e3TFkOEe1psLDi0fCuRgqt_4vYv32gpyvZ7_JIEPCabJmXj1kSaWcSZnTW25P2OjfvDGpaOtJmvyQKawfhwilFkWINhK2YJiaxaqUqPyaPeUIPJ9XQpFOUvkLJZL4bmZ2ujVYjg"
    );
    const NOW_SECS: i64 = 1_800_000_000;
    const MAX_KEYS: usize = 64;

    fn jwks_json() -> String {
        format!(
            r#"{{"keys":[{{"kty":"RSA","use":"sig","alg":"RS256","kid":"{KID}","n":"{KEY_N}","e":"{KEY_E}"}},{{"kty":"EC","kid":"ec-1","crv":"P-256","x":"a","y":"b"}},{{"kty":"RSA","kid":"hs-1","alg":"RS512","n":"{KEY_N}","e":"{KEY_E}"}}]}}"#
        )
    }

    fn policy_with(keys: BTreeMap<String, Vec<u8>>) -> CopilotEnvPolicy {
        CopilotEnvPolicy {
            allowed_issuers: BTreeSet::from([
                "https://sts.windows.net/72f988bf-86f1-41af-91ab-2d7cd011db47/".to_owned(),
            ]),
            allowed_audiences: BTreeSet::from(["api://guardrails-vpa".to_owned()]),
            allowed_appids: BTreeSet::from(["app-copilot-1".to_owned()]),
            trusted_jwt_ed25519_keys: BTreeMap::new(),
            trusted_jwt_hs256_keys: BTreeMap::new(),
            trusted_jwt_rs256_keys: keys,
            pseudonym_key: vec![7; 32],
            trusted_pack_keys: Vec::new(),
            vendor_on_failure: OnFailure::Open,
            shadow_mode: false,
        }
    }

    #[test]
    fn only_rs256_signing_keys_are_taken_from_a_jwks_document() {
        let keys = parse_jwks(jwks_json().as_bytes(), MAX_KEYS).expect("jwks");
        assert_eq!(keys.keys().collect::<Vec<_>>(), vec![KID]);
    }

    #[test]
    fn an_oversized_key_set_is_refused_not_truncated() {
        let one = jwks_json();
        assert!(
            parse_jwks(one.as_bytes(), 2).is_err(),
            "three keys do not fit in two"
        );
        assert_eq!(parse_jwks(one.as_bytes(), 3).expect("fits").len(), 1);
    }

    #[test]
    fn an_entra_style_rs256_token_verifies_against_its_published_key() {
        let keys = parse_jwks(jwks_json().as_bytes(), MAX_KEYS).expect("jwks");
        let policy = policy_with(keys);
        verify_copilot_bearer_jwt(TOKEN, &policy, NOW_SECS).expect("verified");
        let with_scheme = format!("Bearer {TOKEN}");
        assert!(verify_copilot_bearer_jwt(&with_scheme, &policy, NOW_SECS).is_ok());
    }

    #[test]
    fn an_entra_token_with_only_a_uti_is_accepted_and_can_be_presented_again() {
        let keys = parse_jwks(jwks_json().as_bytes(), MAX_KEYS).expect("jwks");
        let policy = policy_with(keys);
        verify_copilot_bearer_jwt(TOKEN_UTI, &policy, NOW_SECS).expect("verified");
        verify_copilot_bearer_jwt(TOKEN_UTI, &policy, NOW_SECS + 60)
            .expect("a bearer token is valid until it expires");
        let expired = i64::from(i32::MAX) * 3;
        assert!(verify_copilot_bearer_jwt(TOKEN_UTI, &policy, expired).is_err());
    }

    #[test]
    fn rs256_tokens_fail_on_a_wrong_key_a_tampered_body_or_an_unpublished_kid() {
        let keys = parse_jwks(jwks_json().as_bytes(), MAX_KEYS).expect("jwks");
        let policy = policy_with(keys);
        assert!(verify_copilot_bearer_jwt(TOKEN_ROTATED_KID, &policy, NOW_SECS).is_err());

        let mut parts: Vec<&str> = TOKEN.split('.').collect();
        let forged_claims = B64_URL.encode(
            br#"{"iss":"https://sts.windows.net/72f988bf-86f1-41af-91ab-2d7cd011db47/","aud":"api://guardrails-vpa","appid":"app-copilot-1","exp":4102444800,"jti":"forged"}"#,
        );
        parts[1] = &forged_claims;
        assert!(verify_copilot_bearer_jwt(&parts.join("."), &policy, NOW_SECS).is_err());

        let mut wrong_key = parse_jwks(jwks_json().as_bytes(), MAX_KEYS).expect("jwks");
        let mut other = wrong_key.remove(KID).expect("key");
        let last = other.len() - 1;
        other[last] ^= 0x01;
        let policy = policy_with(BTreeMap::from([(KID.to_owned(), other)]));
        assert!(verify_copilot_bearer_jwt(TOKEN, &policy, NOW_SECS).is_err());
    }

    #[test]
    fn the_key_id_is_read_from_the_token_header() {
        assert_eq!(jwt_key_id(TOKEN).as_deref(), Some(KID));
        assert_eq!(jwt_key_id(&format!("Bearer {TOKEN}")).as_deref(), Some(KID));
        assert_eq!(jwt_key_id("not-a-jwt"), None);
    }

    #[tokio::test]
    async fn the_cache_fetches_once_and_refetches_only_for_an_unknown_kid_after_the_cooldown() {
        let hits = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&hits);
        let body = jwks_json();
        let app = Router::new().route(
            "/keys",
            get(move || {
                let counter = Arc::clone(&counter);
                let body = body.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    body
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let transport = HttpTransportPolicy {
            allow_private_ranges: true,
            ..HttpTransportPolicy::default()
        };
        let cache = JwksCache::new(format!("http://{addr}/keys"), 3_600, 300, MAX_KEYS);

        let keys = cache
            .keys_for(KID, &transport, NOW_SECS)
            .await
            .expect("keys");
        assert!(keys.contains_key(KID));
        cache
            .keys_for(KID, &transport, NOW_SECS + 10)
            .await
            .expect("cached");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "a fresh cache is not refetched"
        );

        let unknown = cache
            .keys_for("kid-rotated", &transport, NOW_SECS + 20)
            .await
            .expect("cached");
        assert!(!unknown.contains_key("kid-rotated"));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "an unknown kid cannot force a refetch yet"
        );

        cache
            .keys_for("kid-rotated", &transport, NOW_SECS + 301)
            .await
            .expect("refetched");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_failing_endpoint_is_asked_once_per_cooldown() {
        let hits = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&hits);
        let app = Router::new().route(
            "/keys",
            get(move || {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let transport = HttpTransportPolicy {
            allow_private_ranges: true,
            ..HttpTransportPolicy::default()
        };
        let cache = JwksCache::new(format!("http://{addr}/keys"), 3_600, 300, MAX_KEYS);
        assert!(cache.keys_for(KID, &transport, NOW_SECS).await.is_err());
        assert!(cache.keys_for(KID, &transport, NOW_SECS + 5).await.is_err());
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "a failure is not retried at once"
        );
        assert!(
            cache
                .keys_for(KID, &transport, NOW_SECS + 301)
                .await
                .is_err()
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn the_jwks_url_goes_through_the_ssrf_guard() {
        let cache = JwksCache::new("http://127.0.0.1:9/keys", 3_600, 300, MAX_KEYS);
        let strict = HttpTransportPolicy::default();
        assert!(cache.keys_for(KID, &strict, NOW_SECS).await.is_err());
    }
}
