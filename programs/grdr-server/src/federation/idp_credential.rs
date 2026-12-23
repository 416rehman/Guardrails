// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Signing a directory in with its connection's provisioning credential. The credential is found
//! by its digest, belongs to one connection of one organisation, and carries only the permission
//! the SCIM routes name, so it works nowhere else (design/21 section 6).

use grdr_crypto::sha256_hex;
use jiff::Timestamp;

use super::idp_connection::{self, CREDENTIAL_KIND, CREDENTIAL_OWNERS, CredentialOwner};
use crate::access::perm;
use crate::access::service_account_token::{self as token, prefix_for};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
use crate::store::AppState;
use crate::store::kv::{DurableKv, Expect, tenant_key};

const LAST_USED: &str = "federation.idp_last_used";

/// What a provisioning credential may do: the catalogue permissions the SCIM routes name.
const PROVISIONING_SCOPES: &[&str] = &[perm::IDP_MANAGE];

/// The caller a provisioning credential stands for, when it is a live credential of an active
/// connection. The connection is the caller: audit records name it, and nothing else is granted.
/// An unknown, expired, replaced-and-overlapped-out or revoked credential is `None`.
pub(crate) fn authenticate(kv: &DurableKv, presented: &str) -> Option<AuthContext> {
    if !presented.starts_with(&prefix_for(CREDENTIAL_KIND).ok()?) {
        return None;
    }
    let sha256 = sha256_hex(presented.as_bytes());
    let owner = kv
        .get::<CredentialOwner>(CREDENTIAL_OWNERS, &sha256)
        .ok()??
        .value;
    let connection = idp_connection::get(kv, &owner.tenant, &owner.id)
        .ok()??
        .value;
    if connection.id != owner.id || !connection.accepts(&sha256, token::now(kv)) {
        return None;
    }
    Some(AuthContext {
        principal_id: connection.id,
        tenant_id: owner.tenant,
        plane: AuthPlane::Console,
        kind: PrincipalKind::IdentityProvider,
        roles: Vec::new(),
        token_scopes: Some(
            PROVISIONING_SCOPES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        ),
        sponsor: None,
        confirmation: ConfirmAssertion::None,
    })
}

/// Records that the connection signed in, at most once per `identity_provider_last_used_secs`, so
/// a busy directory does not write on every request.
pub(crate) fn record_use(state: &AppState, auth: &AuthContext) {
    let granularity = i64::from(state.limits.server.tenancy.identity_provider_last_used_secs);
    let key = tenant_key(&auth.tenant_id, &auth.principal_id);
    let now = token::now(&state.kv);
    let recent = last_used(&state.kv, &auth.tenant_id, &auth.principal_id)
        .is_some_and(|last| now.as_second().saturating_sub(last.as_second()) < granularity);
    if recent {
        return;
    }
    if let Err(err) = state.kv.put(LAST_USED, &key, Expect::Any, &now) {
        tracing::warn!(
            code = %grdr_model::error::CODE_STORE_IO,
            error = ?err,
            "Failed to record an identity provider connection's last use"
        );
    }
}

/// When the connection last signed in, or `None` when it never has.
pub(crate) fn last_used(kv: &DurableKv, tenant: &str, id: &str) -> Option<Timestamp> {
    kv.get::<Timestamp>(LAST_USED, &tenant_key(tenant, id))
        .ok()?
        .map(|found| found.value)
}

/// Drops the last-use record of a deleted connection.
pub(super) fn forget_use(kv: &DurableKv, tenant: &str, id: &str) {
    if let Err(err) = kv.delete(LAST_USED, &tenant_key(tenant, id)) {
        tracing::warn!(
            code = %grdr_model::error::CODE_STORE_IO,
            error = ?err,
            "Failed to remove an identity provider connection's last use"
        );
    }
}
