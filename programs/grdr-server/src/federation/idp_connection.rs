// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Identity provider connections: one directory's way in to one organisation's SCIM routes. A
//! connection holds a provisioning credential of its own, shown once when issued and kept only as
//! a digest. Rotating it keeps the previous credential working for the overlap the limits name,
//! and revoking it ends both at once, without touching any other connection, person or session
//! (design/21 section 6). Every change is stored with its audit record (`access::audited_store`).

use grdr_model::AuditEntry;
use grdr_schema::limits::ServerTenancyLimits;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::access::audited_store::AuditedNs;
use crate::access::refusal;
use crate::access::service_account_token::{self as token, MintedToken, mint_for};
use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::store::AppState;
use crate::store::kv::{DurableKv, Expect, KvError, Versioned, tenant_key, tenant_prefix};

pub(crate) const CONNECTIONS: AuditedNs = AuditedNs("federation.idp_connections");
pub(super) const CREDENTIAL_OWNERS: &str = "federation.idp_credential_owners";
pub(super) const CREDENTIAL_KIND: &str = "scim_";
const ID_PREFIX: &str = "idp_";
const SECONDS_PER_DAY: i64 = 86_400;

const CREATED: &str = "federation.idp_connection.created";
const ROTATED: &str = "federation.idp_connection.credential_rotated";
const REVOKED: &str = "federation.idp_connection.revoked";
const DELETED: &str = "federation.idp_connection.deleted";

/// What a connection lets a directory do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum IdpKind {
    Scim,
}

/// A credential as kept: its digest, enough of its start to tell credentials apart, and when it
/// ends, if it does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Credential {
    pub sha256: String,
    pub preview: String,
    pub expires_at: Option<Timestamp>,
}

/// The credential a rotation replaced, which keeps working until `valid_until`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Retiring {
    pub credential: Credential,
    pub valid_until: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum IdpState {
    Active {
        current: Credential,
        previous: Option<Retiring>,
    },
    Revoked {
        revoked_at: Timestamp,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdpConnection {
    pub id: String,
    pub name: String,
    pub kind: IdpKind,
    pub created_by: String,
    pub created_at: Timestamp,
    pub state: IdpState,
}

/// Which connection a credential digest belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CredentialOwner {
    pub tenant: String,
    pub id: String,
}

/// What a caller asks for when it creates a connection.
pub(crate) struct ConnectionDraft {
    pub name: String,
    pub kind: IdpKind,
    /// Days the first credential lives; `0` asks for one that does not expire.
    pub ttl_days: u32,
}

/// A connection with the credential issued for it, shown once.
pub(crate) struct Issued {
    pub connection: Versioned<IdpConnection>,
    pub credential: Zeroizing<String>,
}

impl IdpKind {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "scim" => Some(Self::Scim),
            _ => None,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Scim => "scim",
        }
    }
}

impl Credential {
    fn from_minted(minted: &MintedToken, expires_at: Option<Timestamp>) -> Self {
        Self {
            sha256: minted.sha256.clone(),
            preview: minted.preview.clone(),
            expires_at,
        }
    }

    fn is_live(&self, now: Timestamp) -> bool {
        self.expires_at.is_none_or(|end| now < end)
    }
}

impl IdpState {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::Active { .. } => "active",
            Self::Revoked { .. } => "revoked",
        }
    }
}

impl IdpConnection {
    /// Whether the credential with digest `sha256` signs this connection in at `now`.
    pub(super) fn accepts(&self, sha256: &str, now: Timestamp) -> bool {
        let IdpState::Active { current, previous } = &self.state else {
            return false;
        };
        let matches = |credential: &Credential| {
            grdr_crypto::constant_time_eq(credential.sha256.as_bytes(), sha256.as_bytes())
                && credential.is_live(now)
        };
        matches(current)
            || previous
                .as_ref()
                .is_some_and(|old| now < old.valid_until && matches(&old.credential))
    }

    /// Every credential digest the connection still honours, for the owner index.
    fn digests(&self) -> Vec<&str> {
        match &self.state {
            IdpState::Active { current, previous } => std::iter::once(current.sha256.as_str())
                .chain(previous.iter().map(|old| old.credential.sha256.as_str()))
                .collect(),
            IdpState::Revoked { .. } => Vec::new(),
        }
    }
}

pub(crate) fn get(
    kv: &DurableKv,
    tenant: &str,
    id: &str,
) -> Result<Option<Versioned<IdpConnection>>, KvError> {
    if !valid_id(id) {
        return Ok(None);
    }
    CONNECTIONS.get(kv, &tenant_key(tenant, id))
}

/// The organisation's connections, ordered by id.
pub(crate) fn list(
    kv: &DurableKv,
    tenant: &str,
) -> Result<Vec<Versioned<IdpConnection>>, ApiError> {
    Ok(CONNECTIONS.list(kv, &tenant_prefix(tenant))?)
}

/// Creates a connection for a caller the RPC layer has already authorised.
pub(crate) async fn create(
    state: &AppState,
    auth: &AuthContext,
    draft: ConnectionDraft,
) -> Result<Issued, ApiError> {
    let tenant = writable_tenant(auth)?;
    create_in(state, tenant, &auth.principal_id, draft).await
}

pub(crate) async fn create_in(
    state: &AppState,
    tenant: &str,
    created_by: &str,
    draft: ConnectionDraft,
) -> Result<Issued, ApiError> {
    let limits = &state.limits.server.tenancy;
    let name = checked_name(&draft.name, limits)?;
    let lifetime = credential_lifetime(draft.ttl_days, limits)?;
    let _guard = state.kv.lock().await;
    CONNECTIONS
        .deliver_pending::<IdpConnection>(state, &tenant_prefix(tenant))
        .await?;
    if u32::try_from(list(&state.kv, tenant)?.len())
        .map_or(true, |count| count >= limits.identity_providers_max)
    {
        return Err(refusal::conflict(
            "IDENTITY_PROVIDER_LIMIT",
            format!(
                "This organisation already has {} identity provider connections.",
                limits.identity_providers_max
            ),
            "Delete a revoked connection you no longer use, then try again.",
        ));
    }
    let now = token::now(&state.kv);
    let minted = mint_for(CREDENTIAL_KIND)?;
    let connection = IdpConnection {
        id: format!("{ID_PREFIX}{}", Uuid::now_v7().simple()),
        name,
        kind: draft.kind,
        created_by: created_by.to_owned(),
        created_at: now,
        state: IdpState::Active {
            current: Credential::from_minted(&minted, expiry(now, lifetime)?),
            previous: None,
        },
    };
    let entry = audit_entry(tenant, created_by, CREATED, &connection, now);
    let version = store_change(
        state,
        tenant,
        &connection.id,
        Expect::Absent,
        (None, Some(&connection)),
        entry,
    )
    .await?;
    Ok(Issued {
        connection: Versioned {
            version,
            value: connection,
        },
        credential: minted.secret,
    })
}

/// Issues the connection a new credential; the previous one keeps working for the overlap.
pub(crate) async fn rotate(
    state: &AppState,
    auth: &AuthContext,
    id: &str,
    ttl_days: u32,
) -> Result<Issued, ApiError> {
    let tenant = writable_tenant(auth)?;
    let limits = &state.limits.server.tenancy;
    let lifetime = credential_lifetime(ttl_days, limits)?;
    let _guard = state.kv.lock().await;
    CONNECTIONS
        .deliver_pending::<IdpConnection>(state, &tenant_prefix(tenant))
        .await?;
    let before = existing(state, tenant, id)?;
    let IdpState::Active { current, .. } = &before.value.state else {
        return Err(revoked_refusal(id));
    };
    let now = token::now(&state.kv);
    let overlap =
        SignedDuration::from_secs(i64::from(limits.identity_provider_rotation_overlap_secs));
    let minted = mint_for(CREDENTIAL_KIND)?;
    let retiring = current
        .is_live(now)
        .then(|| {
            Ok::<_, ApiError>(Retiring {
                credential: current.clone(),
                valid_until: later(now, overlap)?,
            })
        })
        .transpose()?;
    let connection = IdpConnection {
        state: IdpState::Active {
            current: Credential::from_minted(&minted, expiry(now, lifetime)?),
            previous: retiring,
        },
        ..before.value.clone()
    };
    let entry = audit_entry(tenant, &auth.principal_id, ROTATED, &connection, now);
    let version = store_change(
        state,
        tenant,
        id,
        Expect::Version(before.version),
        (Some(&before.value), Some(&connection)),
        entry,
    )
    .await?;
    Ok(Issued {
        connection: Versioned {
            version,
            value: connection,
        },
        credential: minted.secret,
    })
}

/// Ends every credential of the connection at once and keeps the record.
pub(crate) async fn revoke(
    state: &AppState,
    auth: &AuthContext,
    id: &str,
) -> Result<Versioned<IdpConnection>, ApiError> {
    let tenant = writable_tenant(auth)?;
    let _guard = state.kv.lock().await;
    CONNECTIONS
        .deliver_pending::<IdpConnection>(state, &tenant_prefix(tenant))
        .await?;
    let before = existing(state, tenant, id)?;
    if matches!(before.value.state, IdpState::Revoked { .. }) {
        return Err(revoked_refusal(id));
    }
    let now = token::now(&state.kv);
    let connection = IdpConnection {
        state: IdpState::Revoked { revoked_at: now },
        ..before.value.clone()
    };
    let entry = audit_entry(tenant, &auth.principal_id, REVOKED, &connection, now);
    let version = store_change(
        state,
        tenant,
        id,
        Expect::Version(before.version),
        (Some(&before.value), Some(&connection)),
        entry,
    )
    .await?;
    Ok(Versioned {
        version,
        value: connection,
    })
}

/// Removes a revoked connection's record.
pub(crate) async fn delete(state: &AppState, auth: &AuthContext, id: &str) -> Result<(), ApiError> {
    let tenant = writable_tenant(auth)?;
    let _guard = state.kv.lock().await;
    CONNECTIONS
        .deliver_pending::<IdpConnection>(state, &tenant_prefix(tenant))
        .await?;
    let before = existing(state, tenant, id)?;
    if matches!(before.value.state, IdpState::Active { .. }) {
        return Err(refusal::conflict(
            "IDENTITY_PROVIDER_ACTIVE",
            format!("The connection `{id}` still has a working credential."),
            "Revoke the connection first, then delete it.",
        ));
    }
    let entry = audit_entry(
        tenant,
        &auth.principal_id,
        DELETED,
        &before.value,
        token::now(&state.kv),
    );
    store_change(
        state,
        tenant,
        id,
        Expect::Version(before.version),
        (Some(&before.value), None),
        entry,
    )
    .await?;
    super::idp_credential::forget_use(&state.kv, tenant, id);
    Ok(())
}

/// Delivers, at start, the audit records of changes a stop interrupted.
pub(crate) async fn recover_pending_audit(state: &AppState) {
    CONNECTIONS.recover::<IdpConnection>(state).await;
}

/// Connections belong to the organisation whose Console administers them, and only a person or
/// automation of that Console may change them.
fn writable_tenant(auth: &AuthContext) -> Result<&str, ApiError> {
    crate::device_auth::require_tenant_console(auth).map_err(ApiError::from_coded)?;
    if crate::routes::gitops::GitopsStore::is_agent_lineage(auth) {
        return Err(refusal::denied(
            "AGENT_LINEAGE_FORBIDDEN",
            "Agent sessions cannot manage identity provider connections.".into(),
            "Use an authorised Console account.",
        ));
    }
    Ok(&auth.tenant_id)
}

fn valid_id(id: &str) -> bool {
    id.strip_prefix(ID_PREFIX).is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

fn existing(
    state: &AppState,
    tenant: &str,
    id: &str,
) -> Result<Versioned<IdpConnection>, ApiError> {
    get(&state.kv, tenant, id)?.ok_or_else(|| {
        refusal::not_found(
            "IDENTITY_PROVIDER_NOT_FOUND",
            format!("There is no identity provider connection `{id}`."),
            "List the organisation's connections and use one of their ids.",
        )
    })
}

fn revoked_refusal(id: &str) -> ApiError {
    refusal::conflict(
        "IDENTITY_PROVIDER_REVOKED",
        format!("The connection `{id}` is revoked."),
        "Create a new connection for the directory.",
    )
}

/// Stores the change from `before` to `after` with its audit record. The digests the change adds
/// are indexed first and removed again if it fails; the ones it drops are removed once it stands.
async fn store_change(
    state: &AppState,
    tenant: &str,
    id: &str,
    expect: Expect,
    (before, after): (Option<&IdpConnection>, Option<&IdpConnection>),
    entry: AuditEntry,
) -> Result<u64, ApiError> {
    let (old, new) = (indexed(before), indexed(after));
    let added: Vec<&str> = new.iter().filter(|d| !old.contains(d)).copied().collect();
    let dropped: Vec<&str> = old.iter().filter(|d| !new.contains(d)).copied().collect();
    for sha256 in &added {
        state.kv.put(
            CREDENTIAL_OWNERS,
            sha256,
            Expect::Absent,
            &CredentialOwner {
                tenant: tenant.to_owned(),
                id: id.to_owned(),
            },
        )?;
    }
    let committed = CONNECTIONS
        .commit(state, &tenant_key(tenant, id), expect, after, entry, || {})
        .await;
    let undone = if committed.is_ok() { &dropped } else { &added };
    for sha256 in undone {
        forget_digest(&state.kv, sha256);
    }
    Ok(committed?)
}

fn indexed(connection: Option<&IdpConnection>) -> Vec<&str> {
    connection.map(IdpConnection::digests).unwrap_or_default()
}

fn forget_digest(kv: &DurableKv, sha256: &str) {
    if let Err(err) = kv.delete(CREDENTIAL_OWNERS, sha256) {
        tracing::warn!(
            code = %grdr_model::error::CODE_STORE_IO,
            error = ?err,
            "Failed to remove an identity provider credential index entry"
        );
    }
}

fn audit_entry(
    tenant: &str,
    actor: &str,
    operation: &str,
    connection: &IdpConnection,
    now: Timestamp,
) -> AuditEntry {
    AuditEntry {
        id: format!("aud_{}", Uuid::now_v7().simple()),
        timestamp: now,
        kind: operation.to_owned(),
        actor: actor.to_owned(),
        summary: format!(
            "Identity provider connection `{}` ({:?}, {}): {}",
            connection.id,
            connection.name,
            connection.kind.label(),
            change_detail(&connection.state),
        ),
        target: format!("org/{tenant}/identity-provider/{}", connection.id),
        org_id: Some(tenant.to_owned()),
        policy_change: None,
    }
}

/// What an audit summary says of the credentials; never the credential itself.
fn change_detail(state: &IdpState) -> String {
    match state {
        IdpState::Active { current, previous } => {
            let ends = current.expires_at.map_or_else(
                || "does not expire".to_owned(),
                |end| format!("expires {end}"),
            );
            let overlap = previous.as_ref().map_or_else(String::new, |old| {
                format!(
                    "; previous {} works until {}",
                    old.credential.preview, old.valid_until
                )
            });
            format!("credential {} {ends}{overlap}", current.preview)
        }
        IdpState::Revoked { revoked_at } => format!("revoked at {revoked_at}"),
    }
}

fn checked_name(name: &str, limits: &ServerTenancyLimits) -> Result<String, ApiError> {
    let name = name.trim();
    let max = limits.identity_provider_name_max_chars;
    let too_long = usize::try_from(max).is_ok_and(|max| name.chars().count() > max);
    if name.is_empty() || too_long || name.chars().any(char::is_control) {
        return Err(refusal::invalid(
            "IDENTITY_PROVIDER_NAME_INVALID",
            format!("A connection needs a name of up to {max} characters."),
            "Name the directory it belongs to, such as `Okta`.",
        ));
    }
    Ok(name.to_owned())
}

/// The lifetime of a credential asked for in days, where `0` asks for none.
fn credential_lifetime(
    ttl_days: u32,
    limits: &ServerTenancyLimits,
) -> Result<Option<SignedDuration>, ApiError> {
    if ttl_days > limits.identity_provider_credential_max_days {
        return Err(refusal::invalid(
            "IDENTITY_PROVIDER_TTL_TOO_LONG",
            format!(
                "A credential lives at most {} days.",
                limits.identity_provider_credential_max_days
            ),
            "Ask for a shorter lifetime and rotate the credential before it ends.",
        ));
    }
    Ok((ttl_days > 0)
        .then(|| SignedDuration::from_secs(i64::from(ttl_days).saturating_mul(SECONDS_PER_DAY))))
}

fn expiry(now: Timestamp, lifetime: Option<SignedDuration>) -> Result<Option<Timestamp>, ApiError> {
    lifetime.map(|lifetime| later(now, lifetime)).transpose()
}

fn later(now: Timestamp, after: SignedDuration) -> Result<Timestamp, ApiError> {
    now.checked_add(after).map_err(|e| {
        refusal::internal(
            "CLOCK_UNAVAILABLE",
            format!("A credential time could not be computed: {e}."),
            "Check the server clock and try again.",
        )
    })
}

/// A working provisioning credential for `tenant`, for tests that call the SCIM routes.
#[cfg(test)]
pub(crate) async fn issue_credential_for_test(state: &AppState, tenant: &str) -> String {
    let draft = ConnectionDraft {
        name: "Okta".into(),
        kind: IdpKind::Scim,
        ttl_days: 0,
    };
    let issued = create_in(state, tenant, "acc_test", draft)
        .await
        .expect("connection");
    issued.credential.to_string()
}
