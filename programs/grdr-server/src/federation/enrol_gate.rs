// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What stands in front of the enrolment routes a machine calls with no console credential:
//! the per-address rate limit, the coded refusals, and the server-issued challenge a hardware
//! join must answer.

use std::net::SocketAddr;

use axum::Json;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::HeaderMap;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use grdr_crypto::{constant_time_eq, hmac_sha256, random_bytes_16};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};
use crate::device_auth::client_ip;
use crate::routes::rest::rate_limit::TrafficClass;
use grdr_proto::common::ErrorClass;

use super::attestation;
use super::runtime::{api_bad_request, api_internal, api_rate_limited};
use super::types::{FedError, FederationState};

pub(crate) const CODE_ENROL_RULE_REFUSED: &str = "GRDR-ENROL-0011";
pub(crate) const CODE_ENROL_ATTESTATION_REFUSED: &str = "GRDR-ENROL-0012";
pub(crate) const CODE_ENROL_CHALLENGE_REFUSED: &str = "GRDR-ENROL-0013";

pub(super) const RATE_BUCKET_CHALLENGE: &str = "_enrol_challenge";
pub(super) const RATE_BUCKET_WORKLOAD_OIDC: &str = "_enrol_workload_oidc";
pub(super) const RATE_BUCKET_HARDWARE: &str = "_enrol_hardware";
const CHALLENGE_DOMAIN: &[u8] = b"grdr.enrol.challenge.v2";
const NONCE_BYTES: usize = 16;
const EXPIRY_BYTES: usize = 8;
const MAC_BYTES: usize = 32;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRequest {
    pub trust_domain: String,
    pub hardware_vendor: String,
}

#[derive(Debug, Serialize)]
pub struct ChallengeResponse {
    pub challenge: String,
    pub expires_at: Timestamp,
}

/// An opened challenge: the nonce a hardware attestation must answer and its expiry.
pub(super) struct OpenedChallenge {
    pub(super) nonce: [u8; NONCE_BYTES],
    pub(super) nonce_b64: String,
    pub(super) expires_at: i64,
}

fn refusal(code: &str, reason: &str, message: &str, fix: &str) -> FedError {
    FedError(ApiError::new(ApiErrorInner {
        code: ConnectCode::PermissionDenied,
        grdr_code: code.to_owned(),
        reason: reason.to_owned(),
        class: ErrorClass::Permission,
        message: message.to_owned(),
        fix: fix.to_owned(),
        metadata: std::collections::BTreeMap::new(),
    }))
}

pub(super) fn no_rule_matched(message: &str) -> FedError {
    refusal(
        CODE_ENROL_RULE_REFUSED,
        "ENROLMENT_RULE_REFUSED",
        message,
        "Ask an administrator to add an enrolment rule under Endpoints that matches this workload or machine.",
    )
}

pub(super) fn attestation_refused(message: &str) -> FedError {
    refusal(
        CODE_ENROL_ATTESTATION_REFUSED,
        "ENROLMENT_ATTESTATION_REFUSED",
        message,
        "Check the attestation evidence, the pinned root and the challenge it answers, then try again.",
    )
}

pub(super) fn challenge_refused(message: &str) -> FedError {
    refusal(
        CODE_ENROL_CHALLENGE_REFUSED,
        "ENROLMENT_CHALLENGE_REFUSED",
        message,
        "Request a new enrolment challenge and answer it within its lifetime.",
    )
}

/// Draws one request on the caller's route-specific address bucket and returns the address the
/// ledger limits by.
pub(super) async fn admit_peer(
    st: &FederationState,
    rate_bucket: &'static str,
    headers: &HeaderMap,
    peer: Option<&ConnectInfo<SocketAddr>>,
) -> Result<String, FedError> {
    let peer_ip = client_ip(headers, peer.map(|info| info.0), &st.trusted_proxies);
    let limit = st.app.limits.server.enrolment.verify_rate_per_min_per_ip;
    let decision = st
        .enrol_limiter
        .check_with_limit(rate_bucket, &peer_ip, TrafficClass::Critical, limit)
        .await;
    if !decision.allowed {
        return Err(api_rate_limited(
            "Too many enrolment attempts from this address.",
            decision.reset_seconds,
        ));
    }
    Ok(peer_ip)
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn challenge_mac(
    key: &[u8],
    trust_domain: &str,
    hardware_vendor: &str,
    nonce: &[u8],
    expires_at: i64,
) -> [u8; MAC_BYTES] {
    let mut message = Vec::with_capacity(
        CHALLENGE_DOMAIN
            .len()
            .saturating_add(trust_domain.len())
            .saturating_add(hardware_vendor.len())
            .saturating_add(nonce.len())
            .saturating_add(EXPIRY_BYTES)
            .saturating_add(16),
    );
    message.extend_from_slice(CHALLENGE_DOMAIN);
    push_lp(&mut message, trust_domain.as_bytes());
    push_lp(&mut message, hardware_vendor.as_bytes());
    push_lp(&mut message, nonce);
    message.extend_from_slice(&expires_at.to_be_bytes());
    hmac_sha256(key, &message)
}

pub(super) async fn issue_enrolment_challenge(
    State(st): State<FederationState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, FedError> {
    st.ensure_healthy()?;
    admit_peer(
        &st,
        RATE_BUCKET_CHALLENGE,
        &headers,
        peer.as_ref().map(|Extension(info)| info),
    )
    .await?;
    let domain = req.trust_domain.trim().to_ascii_lowercase();
    if domain.is_empty()
        || domain.len() > st.app.limits.server.federation.max_rule_text_chars
        || domain.chars().any(char::is_control)
    {
        return Err(api_bad_request("trust_domain is required"));
    }
    let vendor_raw = req.hardware_vendor.trim();
    if vendor_raw.is_empty()
        || vendor_raw.chars().any(char::is_control)
        || attestation::vendor(vendor_raw).is_none()
    {
        return Err(api_bad_request(
            "hardware_vendor is not a supported attestation vendor",
        ));
    }
    let (key, ttl_secs) = {
        let rt = st.runtime.read().await;
        (
            *rt.enrol_challenge_hmac_key,
            i64::from(rt.limits.federation.enrol_challenge_ttl_secs),
        )
    };
    let expires_at = Timestamp::now().as_second().saturating_add(ttl_secs);
    let nonce: [u8; NONCE_BYTES] =
        random_bytes_16().map_err(|e| api_internal(&format!("entropy generation failed: {e}")))?;
    let mac = challenge_mac(&key, &domain, vendor_raw, &nonce, expires_at);
    let mut raw = Vec::with_capacity(NONCE_BYTES + EXPIRY_BYTES + MAC_BYTES);
    raw.extend_from_slice(&nonce);
    raw.extend_from_slice(&expires_at.to_be_bytes());
    raw.extend_from_slice(&mac);
    Ok(Json(ChallengeResponse {
        challenge: B64URL.encode(raw),
        expires_at: Timestamp::from_second(expires_at)
            .map_err(|_| api_internal("challenge expiry out of range"))?,
    }))
}

/// Opens a challenge this server issued for `trust_domain` and `hardware_vendor` that has not yet
/// expired.
pub(super) fn open_challenge(
    key: &[u8],
    trust_domain: &str,
    hardware_vendor: &str,
    challenge: &str,
    now_secs: i64,
) -> Result<OpenedChallenge, FedError> {
    let invalid = || challenge_refused("the enrolment challenge is not one this server issued");
    let domain = trust_domain.trim().to_ascii_lowercase();
    let vendor = hardware_vendor.trim();
    if domain.is_empty()
        || vendor.is_empty()
        || domain.chars().any(char::is_control)
        || vendor.chars().any(char::is_control)
    {
        return Err(invalid());
    }
    let raw = B64URL.decode(challenge.trim()).map_err(|_| invalid())?;
    let (nonce, rest) = raw.split_at_checked(NONCE_BYTES).ok_or_else(invalid)?;
    let (expiry, mac) = rest.split_at_checked(EXPIRY_BYTES).ok_or_else(invalid)?;
    let expires_at = i64::from_be_bytes(expiry.try_into().map_err(|_| invalid())?);
    let expected = challenge_mac(key, &domain, vendor, nonce, expires_at);
    if !constant_time_eq(&expected, mac) {
        return Err(invalid());
    }
    if expires_at <= now_secs {
        return Err(challenge_refused("the enrolment challenge has expired"));
    }
    Ok(OpenedChallenge {
        nonce: nonce.try_into().map_err(|_| invalid())?,
        nonce_b64: B64URL.encode(nonce),
        expires_at,
    })
}
