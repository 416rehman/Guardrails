// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Host trust: an organisation's record of a host product whose signed statements about its own
//! signed-in users Guardrails accepts. The record fixes whose key signs them and the most the
//! host may assert, so the organisation, not the host, bounds the access (design/26, design/21
//! section 6). Every change is stored with its audit record (`audited_store`).

use std::collections::BTreeSet;

use grdr_identity::jwt_keys::ExternalJwkSet;
use grdr_model::AuditEntry;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::access::audited_store::AuditedNs;
use crate::access::refusal;
use crate::access::role_guard::actor_suffix;
use crate::access::service_account_guard::authorise_binding;
use crate::access::service_account_token::now;
use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::routes::gitops::GitopsStore;
use crate::store::AppState;
use crate::store::kv::{DurableKv, Expect, KvError, Versioned, tenant_key, tenant_prefix};

const TRUSTS: AuditedNs = AuditedNs("access.host_trusts");
const REGISTERED: &str = "access.host_trust.registered";
const WITHDRAWN: &str = "access.host_trust.withdrawn";

/// Where the host's signing keys come from.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum HostKeys {
    /// A key set the organisation imported, which an air-gapped site supplies from a file.
    Imported(ExternalJwkSet),
    /// A key set the host publishes at this address.
    Url(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HostTrust {
    pub host_id: String,
    pub keys: HostKeys,
    /// The roles the host may assert for its users, each defined by this organisation.
    pub allowed_roles: Vec<String>,
    pub max_assertion_secs: u32,
    pub registered_by: String,
    pub registered_at: Timestamp,
}

/// What a caller asks for when it registers a host.
pub(crate) struct TrustDraft {
    pub host_id: String,
    pub keys: HostKeys,
    pub allowed_roles: Vec<String>,
    /// Seconds a host-signed assertion may live; `None` takes the deployment's ceiling.
    pub max_assertion_secs: Option<u32>,
}

impl HostTrust {
    pub(crate) fn allows(&self, role: &str) -> bool {
        self.allowed_roles.iter().any(|allowed| allowed == role)
    }

    fn key_summary(&self) -> String {
        match &self.keys {
            HostKeys::Imported(keys) => format!("imported keys {}", keys.key_ids().join(", ")),
            HostKeys::Url(url) => format!("keys at {url}"),
        }
    }
}

pub(crate) fn get(
    kv: &DurableKv,
    tenant: &str,
    host_id: &str,
) -> Result<Option<Versioned<HostTrust>>, KvError> {
    TRUSTS.get(kv, &tenant_key(tenant, host_id))
}

/// The organisation's trust in `host_id`. A host that was never registered, or was withdrawn, is
/// one answer, so a caller learns nothing about which hosts an organisation holds.
pub(crate) fn require_trust(
    kv: &DurableKv,
    tenant: &str,
    host_id: &str,
) -> Result<Versioned<HostTrust>, ApiError> {
    get(kv, tenant, host_id)?.ok_or_else(|| {
        refusal::denied(
            "HOST_NOT_TRUSTED",
            "This organisation does not trust that host.".into(),
            "Ask an administrator of the organisation to register the host's signing key.",
        )
    })
}

/// The organisation's host trusts, ordered by host id.
pub(crate) fn list(kv: &DurableKv, tenant: &str) -> Result<Vec<Versioned<HostTrust>>, ApiError> {
    Ok(TRUSTS.list(kv, &tenant_prefix(tenant))?)
}

/// Registers a host, or replaces its keys, roles and lifetime when it is already registered.
pub(crate) async fn register(
    state: &AppState,
    auth: &AuthContext,
    draft: TrustDraft,
) -> Result<Versioned<HostTrust>, ApiError> {
    let limits = &state.limits.server.federation;
    let tenant = auth.tenant_id.as_str();
    require_human_console(auth)?;
    let host_id = checked_host_id(&draft.host_id, limits.max_host_id_chars)?;
    let max_assertion_secs =
        checked_lifetime(draft.max_assertion_secs, limits.host_assertion_max_secs)?;
    let _guard = state.kv.lock().await;
    TRUSTS
        .deliver_pending::<HostTrust>(state, &tenant_prefix(tenant))
        .await?;
    let before = get(&state.kv, tenant, &host_id)?;
    let held = list(&state.kv, tenant)?.len();
    if before.is_none() && held >= limits.max_host_trusts {
        return Err(refusal::conflict(
            "HOST_TRUST_LIMIT",
            format!(
                "This organisation already trusts {} host products.",
                limits.max_host_trusts
            ),
            "Withdraw a host product you no longer use, then try again.",
        ));
    }
    let (allowed_roles, permissions) = resolved_roles(&state.kv, tenant, &draft.allowed_roles)?;
    let before_roles = before
        .as_ref()
        .map(|b| b.value.allowed_roles.clone())
        .unwrap_or_default();
    authorise_binding(&state.kv, auth, &host_id, &before_roles, &permissions)?;
    let now = now(&state.kv);
    let trust = HostTrust {
        host_id,
        keys: draft.keys,
        allowed_roles,
        max_assertion_secs,
        registered_by: auth.principal_id.clone(),
        registered_at: now,
    };
    let entry = audit_entry(auth, REGISTERED, &trust, now);
    let expect = before.map_or(Expect::Absent, |b| Expect::Version(b.version));
    let version = commit(state, tenant, &trust.host_id, expect, Some(&trust), entry).await?;
    Ok(Versioned {
        version,
        value: trust,
    })
}

/// Withdraws a host: its next exchange is refused and every session it bought stops working.
pub(crate) async fn withdraw(
    state: &AppState,
    auth: &AuthContext,
    host_id: &str,
) -> Result<(), ApiError> {
    let tenant = auth.tenant_id.as_str();
    require_human_console(auth)?;
    let _guard = state.kv.lock().await;
    TRUSTS
        .deliver_pending::<HostTrust>(state, &tenant_prefix(tenant))
        .await?;
    let before = get(&state.kv, tenant, host_id)?.ok_or_else(|| {
        refusal::not_found(
            "HOST_TRUST_NOT_FOUND",
            format!("There is no host trust `{host_id}`."),
            "List the organisation's host trusts and use one of their ids.",
        )
    })?;
    let entry = audit_entry(auth, WITHDRAWN, &before.value, now(&state.kv));
    commit(
        state,
        tenant,
        host_id,
        Expect::Version(before.version),
        None,
        entry,
    )
    .await?;
    Ok(())
}

/// Delivers, at start, the audit records of host trust changes a stop interrupted.
pub(crate) async fn recover_pending_audit(state: &AppState) {
    TRUSTS.recover::<HostTrust>(state).await;
}

fn require_human_console(auth: &AuthContext) -> Result<(), ApiError> {
    if GitopsStore::is_agent_lineage(auth) {
        return Err(refusal::denied(
            "AGENT_LINEAGE_FORBIDDEN",
            "Agent sessions cannot manage host trusts.".into(),
            "Use an authorised Console account.",
        ));
    }
    Ok(())
}

fn checked_host_id(host_id: &str, max_chars: usize) -> Result<String, ApiError> {
    let valid = !host_id.is_empty()
        && host_id.chars().count() <= max_chars
        && host_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !valid {
        return Err(refusal::invalid(
            "HOST_ID_INVALID",
            format!("A host id is up to {max_chars} letters, digits, dots, dashes or underscores."),
            "Use the id the host puts in the `iss` claim of its assertions.",
        ));
    }
    Ok(host_id.to_owned())
}

fn checked_lifetime(asked: Option<u32>, ceiling: u32) -> Result<u32, ApiError> {
    match asked {
        None => Ok(ceiling),
        Some(secs) if (1..=ceiling).contains(&secs) => Ok(secs),
        Some(_) => Err(refusal::invalid(
            "HOST_ASSERTION_LIFETIME_INVALID",
            format!("An assertion may live from 1 to {ceiling} seconds."),
            "Ask for a shorter lifetime, or leave it out for the deployment's maximum.",
        )),
    }
}

/// The deduplicated role ids and the union of their permissions, failing on a role this
/// organisation does not define.
fn resolved_roles(
    kv: &DurableKv,
    tenant: &str,
    asked: &[String],
) -> Result<(Vec<String>, Vec<String>), ApiError> {
    let roles: BTreeSet<&str> = asked.iter().map(String::as_str).collect();
    if roles.is_empty() {
        return Err(refusal::invalid(
            "HOST_ROLES_EMPTY",
            "A host trust names at least one role the host may assert.".into(),
            "Name the roles the host's users need, such as `auditor`.",
        ));
    }
    let mut permissions = BTreeSet::new();
    for id in &roles {
        let granted = crate::access::console_role_permissions(kv, tenant, id).ok_or_else(|| {
            refusal::invalid(
                "HOST_ROLE_UNKNOWN",
                format!("`{id}` is not a role of this organisation."),
                "List the organisation's roles and name built-in or custom role ids.",
            )
        })?;
        permissions.extend(granted);
    }
    Ok((
        roles.into_iter().map(str::to_owned).collect(),
        permissions.into_iter().collect(),
    ))
}

fn audit_entry(auth: &AuthContext, kind: &str, trust: &HostTrust, now: Timestamp) -> AuditEntry {
    AuditEntry {
        id: format!("aud_{}", Uuid::now_v7().simple()),
        timestamp: now,
        kind: kind.to_owned(),
        actor: auth.principal_id.clone(),
        summary: format!(
            "Host trust `{}`: may assert roles {}; assertions live at most {}s; {}; {}",
            trust.host_id,
            trust.allowed_roles.join(", "),
            trust.max_assertion_secs,
            trust.key_summary(),
            actor_suffix(auth),
        ),
        target: format!("org/{}/host-trust/{}", auth.tenant_id, trust.host_id),
        org_id: Some(auth.tenant_id.clone()),
        policy_change: None,
    }
}

async fn commit(
    state: &AppState,
    tenant: &str,
    host_id: &str,
    expect: Expect,
    trust: Option<&HostTrust>,
    entry: AuditEntry,
) -> Result<u64, KvError> {
    TRUSTS
        .commit(
            state,
            &tenant_key(tenant, host_id),
            expect,
            trust,
            entry,
            || {},
        )
        .await
}
