// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What an accepted assertion buys: a short-lived Console bearer token for the host's user. The
//! token is shown once and kept only as a digest. A request that presents it is a Console request
//! of `host:<host id>:<user>` holding the one role asserted, and only while the organisation still
//! trusts the host with that role, so withdrawing the trust ends the session at once.

use axum::http::HeaderMap;
use grdr_crypto::sha256_hex;
use grdr_model::AuditEntry;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::assertion::AssertionClaims;
use super::trust::{self, HostTrust};
use crate::access::refusal;
use crate::access::service_account_token::{MintedToken, SecretKind, mint, now, token_prefix};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
use crate::auth_principals::parse_confirm_assertion;
use crate::connect_error::ApiError;
use crate::store::AppState;
use crate::store::kv::{DurableKv, Expect, KvError, tenant_key, tenant_prefix};

const SESSIONS: &str = "access.host_sessions";
const REPLAYS: &str = "access.host_assertion_jtis";
const ACCEPTED: &str = "identity.host_exchange.accepted";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostSession {
    tenant: String,
    host_id: String,
    sub: String,
    role: String,
    expires_at: Timestamp,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeenAssertion {
    keep_until: Timestamp,
}

/// A session as handed to the host once.
pub(crate) struct Accepted {
    pub token: Zeroizing<String>,
    pub principal: String,
    pub expires_in_secs: i64,
}

pub(crate) fn clock(kv: &DurableKv) -> Timestamp {
    now(kv)
}

pub(crate) fn principal_id(host_id: &str, sub: &str) -> String {
    format!("host:{host_id}:{sub}")
}

/// Accepts a verified assertion: spends its `jti`, records who was signed in, and issues the
/// session. `skew_secs` keeps the spent `jti` as long as a replica with a slow clock would
/// still accept the assertion.
pub(crate) async fn accept(
    state: &AppState,
    trust: &HostTrust,
    claims: &AssertionClaims,
    skew_secs: i64,
) -> Result<Accepted, ApiError> {
    let kv = &state.kv;
    let now = now(kv);
    let ttl_secs = i64::from(state.limits.server.federation.host_session_ttl_secs);
    let expires_at = now
        .checked_add(SignedDuration::from_secs(ttl_secs))
        .map_err(|e| {
            refusal::internal(
                "CLOCK_UNAVAILABLE",
                format!("The session expiry could not be computed: {e}."),
                "Check the server clock and try again.",
            )
        })?;
    spend_assertion(kv, trust, claims, skew_secs, now)?;
    let principal = principal_id(&trust.host_id, &claims.sub);
    state
        .record_audit(accepted_entry(&principal, claims, expires_at, now))
        .await
        .map_err(ApiError::from_coded)?;
    prune_sessions(kv, now);
    let MintedToken { secret, sha256, .. } = mint(SecretKind::HostSession)?;
    kv.put(
        SESSIONS,
        &sha256,
        Expect::Absent,
        &HostSession {
            tenant: claims.org.clone(),
            host_id: trust.host_id.clone(),
            sub: claims.sub.clone(),
            role: claims.role.clone(),
            expires_at,
        },
    )?;
    Ok(Accepted {
        token: secret,
        principal,
        expires_in_secs: ttl_secs,
    })
}

/// The Console caller a bearer token stands for, when it is a live host session whose host the
/// organisation still trusts with the session's role. Anything else is `None`.
pub(crate) fn authenticate(
    kv: &DurableKv,
    token: &str,
    headers: &HeaderMap,
) -> Option<AuthContext> {
    if !token.starts_with(&token_prefix(SecretKind::HostSession).ok()?) {
        return None;
    }
    let session = kv
        .get::<HostSession>(SESSIONS, &sha256_hex(token.as_bytes()))
        .ok()??
        .value;
    if now(kv) >= session.expires_at {
        return None;
    }
    let trust = trust::get(kv, &session.tenant, &session.host_id)
        .ok()??
        .value;
    let role_defined =
        crate::access::console_role_permissions(kv, &session.tenant, &session.role).is_some();
    (trust.allows(&session.role) && role_defined).then(|| AuthContext {
        principal_id: principal_id(&session.host_id, &session.sub),
        tenant_id: session.tenant,
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec![session.role],
        token_scopes: None,
        sponsor: None,
        confirmation: parse_confirm_assertion(headers, ConfirmAssertion::None),
    })
}

fn spend_assertion(
    kv: &DurableKv,
    trust: &HostTrust,
    claims: &AssertionClaims,
    skew_secs: i64,
    now: Timestamp,
) -> Result<(), ApiError> {
    prune_spent(kv, &claims.org, now);
    let keep_until =
        Timestamp::from_second(claims.exp.saturating_add(skew_secs)).map_err(|_| {
            refusal::invalid(
                "HOST_ASSERTION_INVALID",
                "The assertion's expiry is out of range.".into(),
                "Sign the assertion with a valid `exp`.",
            )
        })?;
    let key = tenant_key(
        &claims.org,
        &sha256_hex(format!("{}\n{}", trust.host_id, claims.jti).as_bytes()),
    );
    match kv.put(REPLAYS, &key, Expect::Absent, &SeenAssertion { keep_until }) {
        Ok(_) => Ok(()),
        Err(KvError::Mismatch { .. }) => Err(refusal::denied(
            "HOST_ASSERTION_REPLAYED",
            "This assertion was already exchanged.".into(),
            "Sign a fresh assertion with a new `jti` for each exchange.",
        )),
        Err(other) => Err(other.into()),
    }
}

fn prune_spent(kv: &DurableKv, tenant: &str, now: Timestamp) {
    let Ok(spent) = kv.list::<SeenAssertion>(REPLAYS, &tenant_prefix(tenant)) else {
        return;
    };
    for (key, _) in spent.into_iter().filter(|(_, s)| s.value.keep_until <= now) {
        drop_record(kv, REPLAYS, &key);
    }
}

fn prune_sessions(kv: &DurableKv, now: Timestamp) {
    let Ok(sessions) = kv.list::<HostSession>(SESSIONS, "") else {
        return;
    };
    for (key, _) in sessions
        .into_iter()
        .filter(|(_, s)| s.value.expires_at <= now)
    {
        drop_record(kv, SESSIONS, &key);
    }
}

fn drop_record(kv: &DurableKv, namespace: &'static str, key: &str) {
    if let Err(err) = kv.delete(namespace, key) {
        tracing::warn!(
            code = %grdr_model::error::CODE_STORE_IO,
            namespace,
            error = ?err,
            "Failed to remove an expired host identity record"
        );
    }
}

fn accepted_entry(
    principal: &str,
    claims: &AssertionClaims,
    expires_at: Timestamp,
    now: Timestamp,
) -> AuditEntry {
    AuditEntry {
        id: format!("aud_{}", Uuid::now_v7().simple()),
        timestamp: now,
        kind: ACCEPTED.to_owned(),
        actor: principal.to_owned(),
        summary: format!(
            "Host `{}` signed in user {:?} as role `{}` (assertion `{}`, session until {expires_at})",
            claims.iss, claims.sub, claims.role, claims.jti,
        ),
        target: format!("org/{}/host-trust/{}", claims.org, claims.iss),
        org_id: Some(claims.org.clone()),
        policy_change: None,
    }
}
