// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Service accounts: automation an organisation gives roles and a bearer token. The account is
//! its own role binding, so one record says who it is and what it may do, and a change to its
//! roles applies to its next request. Accounts belong to the organisation and survive their
//! creator (design/21 section 6, design/23 section 5). Every change is checked against the
//! caller (`service_account_guard`) and stored with its audit record (`audited_store`).

use std::collections::BTreeMap;

use grdr_model::AuditEntry;
use grdr_schema::limits::ServerTenancyLimits;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::audited_store::AuditedNs;
use super::refusal;
use super::service_account_guard::{self as guard, AccountChange, audit_entry};
use super::service_account_token::{
    self as token, MintedToken, SecretKind, TOKEN_INDEX, TokenOwner,
};
use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::store::AppState;
use crate::store::kv::{
    DurableKv, Expect, KvError, Versioned, parse_tenant_key, tenant_key, tenant_prefix,
};

const ACCOUNTS: AuditedNs = AuditedNs("access.service_accounts");
const ID_PREFIX: &str = "acc_";
const SECONDS_PER_DAY: i64 = 86_400;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServiceAccount {
    pub id: String,
    pub name: String,
    pub roles: Vec<String>,
    /// Digest of the current token; the token itself is never stored.
    pub token_sha256: String,
    /// The start of the token, enough to tell tokens apart.
    pub token_preview: String,
    pub created_by: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

/// What a caller asks for when it creates an account.
pub(crate) struct AccountDraft {
    pub name: String,
    pub roles: Vec<String>,
    /// Days the first token lives; `0` takes the deployment's default.
    pub ttl_days: u32,
}

/// An account with the token minted for it, shown once.
pub(crate) struct Issued {
    pub account: Versioned<ServiceAccount>,
    pub token: Zeroizing<String>,
}

pub(crate) fn get(
    kv: &DurableKv,
    tenant: &str,
    id: &str,
) -> Result<Option<Versioned<ServiceAccount>>, KvError> {
    if !valid_id(id) {
        return Ok(None);
    }
    ACCOUNTS.get(kv, &tenant_key(tenant, id))
}

/// The organisation's service accounts, ordered by id.
pub(crate) fn list(
    kv: &DurableKv,
    tenant: &str,
) -> Result<Vec<Versioned<ServiceAccount>>, ApiError> {
    Ok(ACCOUNTS.list(kv, &tenant_prefix(tenant))?)
}

/// Count of live service accounts holding each `(tenant, role)` pair across all organisations.
pub(super) fn bound_roles(kv: &DurableKv) -> BTreeMap<(String, String), usize> {
    let mut counts = BTreeMap::new();
    let Ok(records) = ACCOUNTS.list_with_keys::<ServiceAccount>(kv, "") else {
        return counts;
    };
    for (key, account) in records {
        let Some((tenant, _)) = parse_tenant_key(&key) else {
            continue;
        };
        for role in account.value.roles {
            *counts.entry((tenant.to_owned(), role)).or_default() += 1;
        }
    }
    counts
}

/// The accounts of `accounts` that hold role `role`, by id.
pub(crate) fn holders(accounts: &[Versioned<ServiceAccount>], role: &str) -> Vec<String> {
    accounts
        .iter()
        .filter(|a| a.value.roles.iter().any(|r| r == role))
        .map(|a| a.value.id.clone())
        .collect()
}

pub(crate) async fn create(
    state: &AppState,
    auth: &AuthContext,
    draft: AccountDraft,
) -> Result<Issued, ApiError> {
    let limits = &state.limits.server.tenancy;
    let tenant = writable_tenant(auth)?;
    let name = checked_name(&draft.name, limits)?;
    let lifetime = token_lifetime(draft.ttl_days, limits)?;
    let _guard = state.kv.lock().await;
    ACCOUNTS
        .deliver_pending::<ServiceAccount>(state, &tenant_prefix(tenant))
        .await?;
    if u32::try_from(list(&state.kv, tenant)?.len())
        .map_or(true, |count| count >= limits.service_accounts_max)
    {
        return Err(refusal::conflict(
            "SERVICE_ACCOUNT_LIMIT",
            format!(
                "This organisation already has {} service accounts.",
                limits.service_accounts_max
            ),
            "Delete a service account you no longer use, then try again.",
        ));
    }
    let id = format!("{ID_PREFIX}{}", Uuid::now_v7().simple());
    let (roles, role_permissions) = guard::checked_roles(&state.kv, tenant, &draft.roles)?;
    let added = guard::authorise_binding(&state.kv, auth, &id, &[], &role_permissions)?;
    let now = token::now(&state.kv);
    let minted = token::mint(SecretKind::ServiceAccount)?;
    let account = ServiceAccount {
        id,
        name,
        roles,
        token_sha256: minted.sha256.clone(),
        token_preview: minted.preview.clone(),
        created_by: auth.principal_id.clone(),
        created_at: now,
        expires_at: expiry(now, lifetime)?,
    };
    state.kv.put(
        TOKEN_INDEX,
        &minted.sha256,
        Expect::Absent,
        &TokenOwner {
            tenant: tenant.to_owned(),
            id: account.id.clone(),
        },
    )?;
    let entry = audit_entry(
        auth,
        &AccountChange::Created {
            account: &account,
            added_permissions: &added,
        },
        now,
    );
    let version = match commit(
        state,
        tenant,
        &account.id,
        Expect::Absent,
        Some(&account),
        entry,
    )
    .await
    {
        Ok(version) => version,
        Err(err) => {
            cleanup_token_index(&state.kv, &minted.sha256, "create");
            return Err(err.into());
        }
    };
    Ok(Issued {
        account: Versioned {
            version,
            value: account,
        },
        token: minted.secret,
    })
}

/// Replaces an account's name and roles.
pub(crate) async fn update(
    state: &AppState,
    auth: &AuthContext,
    id: &str,
    name: &str,
    asked_roles: &[String],
    version: u64,
) -> Result<Versioned<ServiceAccount>, ApiError> {
    let tenant = writable_tenant(auth)?;
    let name = checked_name(name, &state.limits.server.tenancy)?;
    let _guard = state.kv.lock().await;
    ACCOUNTS
        .deliver_pending::<ServiceAccount>(state, &tenant_prefix(tenant))
        .await?;
    let before = existing(state, tenant, id)?;
    let (roles, role_permissions) = guard::checked_roles(&state.kv, tenant, asked_roles)?;
    let added =
        guard::authorise_binding(&state.kv, auth, id, &before.value.roles, &role_permissions)?;
    let account = ServiceAccount {
        name,
        roles,
        ..before.value.clone()
    };
    let entry = audit_entry(
        auth,
        &AccountChange::Updated {
            before: &before.value,
            after: &account,
            added_permissions: &added,
        },
        token::now(&state.kv),
    );
    let version = commit(
        state,
        tenant,
        id,
        Expect::Version(version),
        Some(&account),
        entry,
    )
    .await?;
    Ok(Versioned {
        version,
        value: account,
    })
}

/// Replaces an account's token, which stops working at once, and returns the new one.
pub(crate) async fn rotate_token(
    state: &AppState,
    auth: &AuthContext,
    id: &str,
    ttl_days: u32,
    version: u64,
) -> Result<Issued, ApiError> {
    let tenant = writable_tenant(auth)?;
    let lifetime = token_lifetime(ttl_days, &state.limits.server.tenancy)?;
    let _guard = state.kv.lock().await;
    ACCOUNTS
        .deliver_pending::<ServiceAccount>(state, &tenant_prefix(tenant))
        .await?;
    let before = existing(state, tenant, id)?;
    let (_, role_permissions) = guard::checked_roles(&state.kv, tenant, &before.value.roles)?;
    let authorised = guard::authorise_binding(&state.kv, auth, id, &[], &role_permissions)?;
    if version != before.version {
        return Err(KvError::Mismatch {
            current: Some(before.version),
        }
        .into());
    }
    let MintedToken {
        secret,
        sha256,
        preview,
    } = token::mint(SecretKind::ServiceAccount)?;
    let now = token::now(&state.kv);
    let account = ServiceAccount {
        token_sha256: sha256.clone(),
        token_preview: preview,
        expires_at: expiry(now, lifetime)?,
        ..before.value.clone()
    };
    state.kv.put(
        TOKEN_INDEX,
        &sha256,
        Expect::Absent,
        &TokenOwner {
            tenant: tenant.to_owned(),
            id: id.to_owned(),
        },
    )?;
    let entry = audit_entry(
        auth,
        &AccountChange::TokenRotated {
            before: &before.value,
            after: &account,
            authorised_permissions: &authorised,
        },
        now,
    );
    let version = match commit(
        state,
        tenant,
        id,
        Expect::Version(version),
        Some(&account),
        entry,
    )
    .await
    {
        Ok(version) => version,
        Err(err) => {
            cleanup_token_index(&state.kv, &sha256, "rotate");
            return Err(err.into());
        }
    };
    cleanup_token_index(&state.kv, &before.value.token_sha256, "rotate_old");
    Ok(Issued {
        account: Versioned {
            version,
            value: account,
        },
        token: secret,
    })
}

pub(crate) async fn delete(state: &AppState, auth: &AuthContext, id: &str) -> Result<(), ApiError> {
    let tenant = writable_tenant(auth)?;
    let _guard = state.kv.lock().await;
    ACCOUNTS
        .deliver_pending::<ServiceAccount>(state, &tenant_prefix(tenant))
        .await?;
    let before = existing(state, tenant, id)?;
    guard::authorise_binding(&state.kv, auth, id, &before.value.roles, &[])?;
    let entry = audit_entry(
        auth,
        &AccountChange::Deleted(&before.value),
        token::now(&state.kv),
    );
    commit(
        state,
        tenant,
        id,
        Expect::Version(before.version),
        None,
        entry,
    )
    .await?;
    cleanup_token_index(&state.kv, &before.value.token_sha256, "delete");
    Ok(())
}

/// Delivers, at start, the audit records of account changes a stop interrupted.
pub(crate) async fn recover_pending_audit(state: &AppState) {
    ACCOUNTS.recover::<ServiceAccount>(state).await;
}

/// Accounts are organisation data: they are kept in the store of the organisation whose Console
/// administers them, and their changes in that organisation's audit log.
fn writable_tenant(auth: &AuthContext) -> Result<&str, ApiError> {
    crate::device_auth::require_tenant_console(auth).map_err(ApiError::from_coded)?;
    if crate::routes::gitops::GitopsStore::is_agent_lineage(auth) {
        return Err(refusal::denied(
            "AGENT_LINEAGE_FORBIDDEN",
            "Agent sessions cannot manage service accounts.".into(),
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

fn cleanup_token_index(kv: &DurableKv, sha256: &str, op: &'static str) {
    if let Err(err) = kv.delete(TOKEN_INDEX, sha256) {
        tracing::warn!(
            code = %grdr_model::error::CODE_STORE_IO,
            operation = op,
            error = ?err,
            "Failed to remove service account token index entry"
        );
    }
}

fn existing(
    state: &AppState,
    tenant: &str,
    id: &str,
) -> Result<Versioned<ServiceAccount>, ApiError> {
    get(&state.kv, tenant, id)?.ok_or_else(|| {
        refusal::not_found(
            "SERVICE_ACCOUNT_NOT_FOUND",
            format!("There is no service account `{id}`."),
            "List the organisation's service accounts and use one of their ids.",
        )
    })
}

async fn commit(
    state: &AppState,
    tenant: &str,
    id: &str,
    expect: Expect,
    account: Option<&ServiceAccount>,
    entry: AuditEntry,
) -> Result<u64, KvError> {
    ACCOUNTS
        .commit(
            state,
            &tenant_key(tenant, id),
            expect,
            account,
            entry,
            || {},
        )
        .await
}

fn checked_name(name: &str, limits: &ServerTenancyLimits) -> Result<String, ApiError> {
    let name = name.trim();
    let max = limits.service_account_name_max_chars;
    let too_long = usize::try_from(max).is_ok_and(|max| name.chars().count() > max);
    if name.is_empty() || too_long || name.chars().any(char::is_control) {
        return Err(refusal::invalid(
            "ACCOUNT_NAME_INVALID",
            format!("A service account needs a name of up to {max} characters."),
            "Name what the automation is for, such as `nightly-audit-export`.",
        ));
    }
    Ok(name.to_owned())
}

/// The lifetime of a token asked for in days, where `0` asks for the default.
fn token_lifetime(ttl_days: u32, limits: &ServerTenancyLimits) -> Result<SignedDuration, ApiError> {
    let days = match ttl_days {
        0 => limits.service_account_token_default_days,
        asked => asked,
    };
    if days > limits.service_account_token_max_days {
        return Err(refusal::invalid(
            "ACCOUNT_TOKEN_TTL_TOO_LONG",
            format!(
                "A token lives at most {} days.",
                limits.service_account_token_max_days
            ),
            "Ask for a shorter lifetime and rotate the token before it ends.",
        ));
    }
    Ok(SignedDuration::from_secs(
        i64::from(days).saturating_mul(SECONDS_PER_DAY),
    ))
}

fn expiry(now: Timestamp, lifetime: SignedDuration) -> Result<Timestamp, ApiError> {
    now.checked_add(lifetime).map_err(|e| {
        refusal::internal(
            "CLOCK_UNAVAILABLE",
            format!("The token expiry could not be computed: {e}."),
            "Check the server clock and try again.",
        )
    })
}
