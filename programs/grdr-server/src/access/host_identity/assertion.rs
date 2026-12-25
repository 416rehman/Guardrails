// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The signed statement a host product makes about a user it has already signed in: who, in
//! which organisation, with which role, for how long. The key that signed it is the organisation's
//! record of the host (`trust`); everything the statement claims is checked against that record.

use grdr_identity::jwt_keys::{ExternalJwkSet, decode_unverified_claims};
use serde::Deserialize;

use super::trust::HostTrust;
use crate::access::refusal;
use crate::connect_error::ApiError;

/// The `subject_token_type` of a host assertion in an RFC 8693 token exchange.
pub(crate) const ASSERTION_TOKEN_TYPE: &str = "urn:grdr:params:oauth:token-type:host-assertion";

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct AssertionClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub org: String,
    pub role: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

/// Whose trust record decides a statement, read before its signature is checked.
#[derive(Deserialize)]
pub(crate) struct Claimant {
    #[serde(rename = "iss")]
    pub host_id: String,
    #[serde(rename = "org")]
    pub tenant: String,
}

/// What the server holds a statement to.
pub(crate) struct Expectations<'a> {
    pub audience: &'a str,
    pub now_secs: i64,
    pub skew_secs: i64,
    pub subject_max_chars: usize,
}

pub(crate) fn claimant(token: &str) -> Result<Claimant, ApiError> {
    decode_unverified_claims(token).map_err(|_| malformed())
}

/// The claims of a statement the host's keys signed, when every claim is within what the
/// organisation allowed.
pub(crate) fn verify(
    keys: &ExternalJwkSet,
    token: &str,
    trust: &HostTrust,
    expect: &Expectations<'_>,
) -> Result<AssertionClaims, ApiError> {
    let claims: AssertionClaims = keys.verify_oidc_token(token).map_err(|_| malformed())?;
    if claims.iss != trust.host_id || claims.aud != expect.audience {
        return Err(refusal::denied(
            "HOST_ASSERTION_AUDIENCE",
            "The assertion was not issued by this host for this server.".into(),
            "Sign the assertion with `iss` set to the host id and `aud` set to this server's issuer.",
        ));
    }
    check_times(&claims, trust, expect)?;
    check_text(&claims, expect.subject_max_chars)?;
    if !trust.allows(&claims.role) {
        return Err(refusal::denied(
            "HOST_ROLE_NOT_ALLOWED",
            format!(
                "The organisation does not let host `{}` assert the role `{}`.",
                trust.host_id, claims.role
            ),
            "Assert one of the roles the organisation allowed for this host, or ask an administrator to allow it.",
        ));
    }
    Ok(claims)
}

fn check_times(
    claims: &AssertionClaims,
    trust: &HostTrust,
    expect: &Expectations<'_>,
) -> Result<(), ApiError> {
    if claims.exp <= expect.now_secs {
        return Err(refusal::denied(
            "HOST_ASSERTION_EXPIRED",
            "The assertion has expired.".into(),
            "Sign a fresh assertion for each exchange.",
        ));
    }
    let lifetime = claims.exp.saturating_sub(claims.iat);
    let issued_ahead = claims.iat > expect.now_secs.saturating_add(expect.skew_secs);
    if issued_ahead || lifetime <= 0 {
        return Err(malformed());
    }
    if lifetime > i64::from(trust.max_assertion_secs) {
        return Err(refusal::denied(
            "HOST_ASSERTION_TOO_LONG_LIVED",
            format!(
                "The assertion lives {lifetime} seconds; the organisation allows {}.",
                trust.max_assertion_secs
            ),
            "Shorten the assertion's `exp` to within the allowed lifetime.",
        ));
    }
    Ok(())
}

fn check_text(claims: &AssertionClaims, subject_max_chars: usize) -> Result<(), ApiError> {
    let plain =
        |text: &str| !text.is_empty() && text.trim() == text && !text.chars().any(char::is_control);
    if !plain(&claims.sub) || claims.sub.chars().count() > subject_max_chars || !plain(&claims.jti)
    {
        return Err(malformed());
    }
    Ok(())
}

fn malformed() -> ApiError {
    refusal::invalid(
        "HOST_ASSERTION_INVALID",
        "The host assertion is malformed or its signature does not verify.".into(),
        "Sign the assertion with a key registered for the host and include iss, sub, aud, org, role, iat, exp and jti.",
    )
}
