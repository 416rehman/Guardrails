// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use grdr_crypto::fill_random;
use grdr_identity::attest::{AgentInstanceAliasMap, SponsorState};
use grdr_identity::broker_types::{Ceiling, CredentialClass};
use grdr_identity::jwt_keys::{MAX_ACCESS_TOKEN_TTL_SECS, TokenKeyRing};
use grdr_identity::registry_correlation::Agent365LicenseState;
use grdr_identity::spiffe::AgentLifecycle;
use grdr_identity::standards_adapters::{SecurityEventToken, TokenStatusList};
use grdr_model::error::{
    CODE_CONFLICT, CODE_NOT_FOUND, CODE_POLICY_DENIED, CODE_STORE_CORRUPT, CODE_STORE_IO,
    CODE_UNAUTHORIZED,
};
use grdr_model::{AuditEntry, CodedError};
use grdr_proto::common::ErrorClass;
use jiff::Timestamp;
use tokio::sync::RwLock;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::auth::{AuthContext, AuthPlane};
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, CODE_API_INTERNAL, ConnectCode,
};
use crate::routes::rest::rate_limit::{RateLimitConfig, TenantRateLimiter};
use crate::store::AppState;

use super::ledger::TokenUseLedger;
use super::ledger_revocation::{RevokedTarget, RevokedTargetKind};
use super::persist::{load_snapshot_strict, persist_snapshot_atomic, resolve_state_dir};
use super::types::{
    ActiveServerLease, FedError, FederationLimits, FederationRuntime, FederationState,
    MAX_LOCAL_CEILING_TTL_SECS, SsfStreamState, TenantFederationState,
};

#[derive(Default)]
pub struct OrphanOutcome {
    pub orphaned_agis: Vec<String>,
    pub revoked: Vec<(String, i64)>,
    pub targets: Vec<RevokedTarget>,
}

impl OrphanOutcome {
    pub fn merge(&mut self, other: Self) {
        for agi in other.orphaned_agis {
            if !self.orphaned_agis.contains(&agi) {
                self.orphaned_agis.push(agi);
            }
        }
        for target in other.targets {
            if !self.targets.contains(&target) {
                self.targets.push(target);
            }
        }
        for (jti, exp) in other.revoked {
            match self.revoked.iter_mut().find(|(seen, _)| *seen == jti) {
                Some(existing) => existing.1 = existing.1.max(exp),
                None => self.revoked.push((jti, exp)),
            }
        }
    }
}

impl TenantFederationState {
    pub fn new(tenant_id: &str, ssf_events: &[String]) -> Self {
        let trusted_spiffe_domains = BTreeSet::from([tenant_trust_domain(tenant_id)]);
        let status_list = TokenStatusList::with_capacity_bits(4096);
        let status_list_bytes = status_list.as_bytes().to_vec();
        Self {
            tenant_id: tenant_id.to_owned(),
            trusted_spiffe_domains,
            trusted_idp_keys_by_issuer: BTreeMap::new(),
            trusted_ssf_keys_by_issuer: BTreeMap::new(),
            workload_trust_anchors: BTreeMap::new(),
            trusted_hardware_roots: BTreeMap::new(),
            enrolment_rules: BTreeMap::new(),
            user_bindings: BTreeMap::new(),
            scim_users: BTreeMap::new(),
            scim_groups: BTreeMap::new(),
            instances: BTreeMap::new(),
            instance_ceilings: BTreeMap::new(),
            alias_map: AgentInstanceAliasMap::default(),
            leases: Vec::new(),
            next_status_index: 1,
            status_list_bytes,
            status_list,
            ssf_stream: SsfStreamState {
                stream_id: format!("ssf-stream-{tenant_id}"),
                audience_override: None,
                delivery_method: "urn:ietf:rfc:8936".to_string(),
                events_requested: ssf_events.to_vec(),
            },
            ssf_events: Vec::new(),
            outward_receipts: Vec::new(),
            enrolled_devices: BTreeMap::new(),
            adopted_credentials: Vec::new(),
            external_registries: Vec::new(),
            agent365_license: Agent365LicenseState::Licensed,
        }
    }
}

impl FederationRuntime {
    pub fn tenant_mut(&mut self, tenant_id: &str) -> &mut TenantFederationState {
        self.tenants.entry(tenant_id.to_owned()).or_insert_with(|| {
            TenantFederationState::new(tenant_id, &self.limits.federation.ssf_events_requested)
        })
    }

    pub fn tenant(&self, tenant_id: &str) -> Option<&TenantFederationState> {
        self.tenants.get(tenant_id)
    }
}

impl FederationState {
    pub fn try_new(
        app: AppState,
        issuer_url: String,
        limits: FederationLimits,
    ) -> Result<Self, CodedError> {
        Self::open(app, issuer_url, limits)
    }

    pub async fn for_organisation(&self, app: AppState) -> Result<Self, CodedError> {
        let (issuer, limits) = {
            let runtime = self.runtime.read().await;
            (runtime.issuer_url.clone(), runtime.limits.clone())
        };
        Self::open(app, issuer, limits)
    }

    fn open(
        app: AppState,
        issuer_url: String,
        limits: FederationLimits,
    ) -> Result<Self, CodedError> {
        let state = build_federation_state(app, issuer_url, limits);
        match state.load_error {
            Some(err) => Err(err),
            None => Ok(state),
        }
    }

    /// Sets the issuer to the Console origin of the address the listen bound.
    pub async fn set_issuer(&self, issuer_url: String) {
        self.runtime.write().await.issuer_url = issuer_url;
    }

    #[cfg(test)]
    pub const TEST_PUBLIC_URL: &str = "https://grdr.example.internal";

    #[cfg(test)]
    pub fn from_app(app: AppState) -> Self {
        build_federation_state(app, Self::TEST_PUBLIC_URL.to_owned(), test_limits())
    }

    pub fn ensure_healthy(&self) -> Result<(), FedError> {
        if let Some(ref err) = self.load_error {
            if err.code == CODE_STORE_CORRUPT || err.code == CODE_STORE_IO {
                return Err(FedError(ApiError::new(ApiErrorInner {
                    code: ConnectCode::Internal,
                    grdr_code: err.code.clone(),
                    reason: "FEDERATION_STORE_UNHEALTHY".into(),
                    class: ErrorClass::Internal,
                    message: err.message.clone(),
                    fix: err.next_step.clone(),
                    metadata: BTreeMap::new(),
                })));
            }
            return Err(FedError(ApiError::from_coded(err.clone())));
        }
        Ok(())
    }

    pub fn ensure_org_non_deleted(&self) -> Result<(), FedError> {
        let state = self
            .app
            .organisation_directory
            .current(self.app.org_id())
            .map_err(|e| FedError(ApiError::from_coded(e)))?;
        if state.as_ref().is_some_and(|org| org.has_tenant_data()) {
            return Ok(());
        }
        Err(FedError(crate::rpc::permission_denied_err(
            "This organisation is unavailable.",
            "Check the organisation's lifecycle state.",
        )))
    }

    pub fn ensure_org_active(&self) -> Result<(), FedError> {
        let state = self
            .app
            .organisation_directory
            .current(self.app.org_id())
            .map_err(|e| FedError(ApiError::from_coded(e)))?;
        if matches!(
            state.as_ref().map(|o| o.state),
            Some(crate::store::organisation::OrganisationState::Active)
        ) {
            return Ok(());
        }
        Err(FedError(crate::rpc::permission_denied_err(
            "This organisation cannot issue new federation tokens in its current state.",
            "Check the organisation's lifecycle state.",
        )))
    }

    pub fn persist_runtime(&self, rt: &FederationRuntime) -> Result<(), FedError> {
        self.ensure_healthy()?;
        let Some(dir) = &self.state_dir else {
            return Ok(());
        };
        persist_snapshot_atomic(dir, rt)
    }

    pub async fn append_audit(
        &self,
        _org_id: &str,
        kind: &str,
        actor: &str,
        summary: String,
        target: String,
    ) -> Result<(), FedError> {
        let mut guard = self.app.inner.write().await;
        guard.audit.insert(
            0,
            AuditEntry {
                organisation: None,
                policy_change: None,
                id: format!("aud-{}", Uuid::now_v7().simple()),
                kind: kind.to_owned(),
                actor: actor.to_owned(),
                summary,
                target,
                timestamp: Timestamp::now(),
            },
        );
        self.app.persist_store(&mut guard).map_err(|err| {
            FedError(ApiError::from_coded(CodedError::new(
                CODE_STORE_IO,
                err.message,
                "Verify persistence storage health and retry.",
            )))
        })
    }
}

fn build_federation_state(
    app: AppState,
    issuer_url: String,
    limits: FederationLimits,
) -> FederationState {
    let state_dir = resolve_state_dir(&app.backend);
    let max_bytes = limits.federation.max_snapshot_bytes;
    let snapshot_key = app.signing_key.derive_aead_key("grdr.fed.snapshot.v1");
    let mut rt = empty_runtime(&app, issuer_url, limits);
    let load_error = state_dir
        .as_ref()
        .and_then(|dir| load_snapshot_strict(dir, &snapshot_key, max_bytes, &mut rt).err());
    if load_error.is_none() {
        for (tenant_id, tenant) in &rt.tenants {
            for lease in &tenant.leases {
                if !lease.revoked {
                    app.bind_session_sponsor(tenant_id, &lease.session_id, &lease.sponsor_id);
                }
            }
        }
    }
    let ledger = TokenUseLedger::from_app(&app);
    let enrol_limiter = TenantRateLimiter::new(RateLimitConfig::from_limits(&app.limits));
    FederationState {
        app,
        runtime: Arc::new(RwLock::new(rt)),
        ledger,
        enrol_limiter,
        trusted_proxies: Arc::default(),
        state_dir,
        load_error,
        prune_stop: Arc::new((
            std::sync::atomic::AtomicBool::new(false),
            tokio::sync::Notify::new(),
        )),
        #[cfg(test)]
        prune_started: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    }
}

fn empty_runtime(
    app: &AppState,
    issuer_url: String,
    limits: FederationLimits,
) -> FederationRuntime {
    let org_sig = app
        .signing_key
        .sign_bytes("grdr.fed.org.v1", b"org-hmac-key");
    let dev_sig = app
        .signing_key
        .sign_bytes("grdr.fed.dev.v1", b"dev-hmac-key");
    let challenge_sig = app
        .signing_key
        .sign_bytes("grdr.fed.enrol_challenge.v1", b"enrol-challenge-hmac-key");
    let org_hmac_key = Zeroizing::new(grdr_crypto::sha256_digest(org_sig.as_bytes()));
    let device_hmac_key = Zeroizing::new(grdr_crypto::sha256_digest(dev_sig.as_bytes()));
    let enrol_challenge_hmac_key =
        Zeroizing::new(grdr_crypto::sha256_digest(challenge_sig.as_bytes()));
    let snapshot_key = app.signing_key.derive_aead_key("grdr.fed.snapshot.v1");
    let key_ring = TokenKeyRing::from_active(Arc::new(app.signing_key.clone()));
    FederationRuntime {
        issuer_url,
        limits,
        org_hmac_key,
        device_hmac_key,
        enrol_challenge_hmac_key,
        snapshot_key,
        key_ring,
        tenants: BTreeMap::new(),
    }
}

/// The organisation whose trust domain is `trust_domain`, which a machine names to say where it joins.
pub(super) fn tenant_for_trust_domain<'a>(
    rt: &'a FederationRuntime,
    trust_domain: &str,
) -> Option<&'a str> {
    let wanted = trust_domain.trim().to_ascii_lowercase();
    let mut matches = rt
        .tenants
        .keys()
        .map(String::as_str)
        .filter(|tenant_id| tenant_trust_domain(tenant_id) == wanted);
    let only = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(only)
}

pub fn tenant_trust_domain(tenant_id: &str) -> String {
    let lower = tenant_id.trim().to_ascii_lowercase();
    if lower.starts_with("org-") {
        lower
    } else {
        format!("org-{lower}")
    }
}

pub fn random_token_hex(prefix: &str, bytes: usize) -> Result<String, FedError> {
    let mut raw = vec![0u8; bytes];
    fill_random(&mut raw).map_err(|e| api_internal(&format!("entropy generation failed: {e}")))?;
    Ok(format!("{prefix}{}", grdr_crypto::encode_lower_hex(&raw)))
}

pub fn push_bounded_ssf_event(
    events: &mut Vec<SecurityEventToken>,
    max_events: usize,
    event: SecurityEventToken,
) {
    if events.len() >= max_events && max_events > 0 {
        let keep = max_events / 2;
        let drop_count = events.len().saturating_sub(keep);
        events.drain(..drop_count);
    }
    events.push(event);
}

pub fn planned_lease_revocations(
    tenant: &TenantFederationState,
    now_sec: i64,
    predicate: impl Fn(&ActiveServerLease) -> bool,
) -> Vec<(String, i64)> {
    tenant
        .leases
        .iter()
        .filter(|lease| !lease.revoked && predicate(lease))
        .map(|lease| {
            (
                lease.jti.clone(),
                lease
                    .expires_at
                    .max(now_sec.saturating_add(MAX_ACCESS_TOKEN_TTL_SECS)),
            )
        })
        .collect()
}

pub fn revoke_tenant_leases(
    tenant: &mut TenantFederationState,
    now_sec: i64,
    predicate: impl Fn(&ActiveServerLease) -> bool,
) -> Result<Vec<(String, i64)>, FedError> {
    let mut revoked = Vec::new();
    for lease in &mut tenant.leases {
        if !lease.revoked && predicate(lease) {
            lease.revoked = true;
            let expires_at = lease
                .expires_at
                .max(now_sec.saturating_add(MAX_ACCESS_TOKEN_TTL_SECS));
            tenant
                .status_list
                .set_revoked(lease.status_index, true)
                .map_err(|e| api_internal(&e.to_string()))?;
            revoked.push((lease.jti.clone(), expires_at));
        }
    }
    tenant.status_list_bytes = tenant.status_list.as_bytes().to_vec();
    Ok(revoked)
}

pub fn orphan_sponsor_instances(
    tenant: &mut TenantFederationState,
    sponsor_id: &str,
    now: Timestamp,
) -> Result<OrphanOutcome, FedError> {
    orphan_sponsor_instances_matching(tenant, sponsor_id, SponsorMatch::Exact, now)
}

/// How an instance's recorded sponsor id is compared with the sponsor being removed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SponsorMatch {
    Exact,
    IgnoreAsciiCase,
}

impl SponsorMatch {
    fn matches(self, recorded: &str, sponsor_id: &str) -> bool {
        match self {
            Self::Exact => recorded == sponsor_id,
            Self::IgnoreAsciiCase => recorded.eq_ignore_ascii_case(sponsor_id),
        }
    }
}

pub fn orphan_sponsor_instances_matching(
    tenant: &mut TenantFederationState,
    sponsor_id: &str,
    how: SponsorMatch,
    now: Timestamp,
) -> Result<OrphanOutcome, FedError> {
    let mut orphaned_agis = Vec::new();
    for inst in tenant.instances.values_mut() {
        let matches = inst
            .sponsor
            .as_ref()
            .is_some_and(|s| how.matches(&s.sponsor_id, sponsor_id));
        if matches && inst.lifecycle != AgentLifecycle::Retired {
            let _ = inst.transition_lifecycle(AgentLifecycle::Orphaned, now);
            if let Some(sp) = inst.sponsor.as_mut() {
                sp.state = SponsorState::Deprovisioned;
            }
            orphaned_agis.push(inst.agi_id.clone());
        }
    }
    let revoked = revoke_tenant_leases(tenant, now.as_second(), |lease| {
        how.matches(&lease.sponsor_id, sponsor_id) || orphaned_agis.contains(&lease.instance_agi_id)
    })?;
    let targets = std::iter::once(RevokedTarget::new(RevokedTargetKind::Sponsor, sponsor_id))
        .chain(
            orphaned_agis
                .iter()
                .map(|agi| RevokedTarget::new(RevokedTargetKind::Instance, agi)),
        )
        .collect();
    Ok(OrphanOutcome {
        orphaned_agis,
        revoked,
        targets,
    })
}

pub(super) fn update_tenant_persisted<T, E: From<FedError>>(
    st: &FederationState,
    rt: &mut FederationRuntime,
    tenant_id: &str,
    change: impl FnOnce(&mut TenantFederationState) -> Result<T, E>,
) -> Result<T, E> {
    let mut candidate = rt.tenant(tenant_id).cloned().unwrap_or_else(|| {
        TenantFederationState::new(tenant_id, &rt.limits.federation.ssf_events_requested)
    });
    let result = change(&mut candidate)?;
    let previous = rt.tenants.insert(tenant_id.to_owned(), candidate);
    if let Err(err) = st.persist_runtime(rt) {
        if let Some(previous) = previous {
            rt.tenants.insert(tenant_id.to_owned(), previous);
        } else {
            rt.tenants.remove(tenant_id);
        }
        return Err(err.into());
    }
    Ok(result)
}

pub fn require_console_permission<'a>(
    roles: &dyn crate::access::RoleSource,
    auth: Option<&'a AuthContext>,
    permission: &str,
) -> Result<&'a AuthContext, FedError> {
    let ctx = console_caller(auth)?;
    crate::access::require(roles, ctx, permission).map_err(FedError)?;
    Ok(ctx)
}

/// The console principal calling a federation route, whose permission `routes.json` names and
/// the route layer has already checked.
pub fn console_caller(auth: Option<&AuthContext>) -> Result<&AuthContext, FedError> {
    let ctx = auth.ok_or_else(|| api_unauthorized("authenticated console principal required"))?;
    if ctx.plane != AuthPlane::Console {
        return Err(api_denied("a Console principal is required"));
    }
    Ok(ctx)
}

pub fn auth_actor(auth: Option<&AuthContext>) -> &str {
    auth.map_or("federation", |ctx| ctx.principal_id.as_str())
}

pub fn api_bad_request(msg: &str) -> FedError {
    FedError(ApiError::from_coded(CodedError::new(
        CODE_API_BAD_REQUEST,
        msg,
        "Verify federation request parameters and retry.",
    )))
}

pub fn api_denied(msg: &str) -> FedError {
    FedError(ApiError::from_coded(CodedError::new(
        CODE_POLICY_DENIED,
        msg,
        "Satisfy policy requirements or re-authenticate.",
    )))
}

pub fn api_not_found(msg: &str) -> FedError {
    FedError(ApiError::from_coded(CodedError::new(
        CODE_NOT_FOUND,
        msg,
        "Verify the target identifier and retry.",
    )))
}

pub fn api_conflict(msg: &str) -> FedError {
    FedError(ApiError::from_coded(CodedError::new(
        CODE_CONFLICT,
        msg,
        "Resolve state conflict before retrying.",
    )))
}

pub fn api_unauthorized(msg: &str) -> FedError {
    FedError(ApiError::from_coded(CodedError::new(
        CODE_UNAUTHORIZED,
        msg,
        "Provide a valid bearer credential.",
    )))
}

pub fn api_internal(msg: &str) -> FedError {
    FedError(ApiError::new(ApiErrorInner {
        code: ConnectCode::Internal,
        grdr_code: CODE_API_INTERNAL.into(),
        reason: "INTERNAL_ERROR".into(),
        class: ErrorClass::Internal,
        message: msg.to_owned(),
        fix: "Inspect server logs and retry.".into(),
        metadata: BTreeMap::new(),
    }))
}

pub fn api_rate_limited(msg: &str, retry_after_secs: i64) -> FedError {
    FedError(ApiError::rate_limited(
        msg,
        "Retry after the window resets; raise server.federation.token_uses_per_principal_per_min or token_uses_per_org_per_min if the load is expected.",
        retry_after_secs,
    ))
}

pub fn default_instance_ceiling(issuer_url: &str) -> Ceiling {
    Ceiling {
        allowed_classes: BTreeSet::from([CredentialClass::Model, CredentialClass::Forge]),
        allowed_accounts: BTreeSet::from(["default".to_string()]),
        allowed_actions: BTreeSet::from(["read".to_string(), "invoke".to_string()]),
        allowed_resource_prefixes: vec![issuer_url.trim_end_matches('/').to_owned()],
        max_ttl_secs: MAX_LOCAL_CEILING_TTL_SECS,
        max_depth: 4,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
pub(super) fn test_limits() -> FederationLimits {
    super::load_limits(None).expect("embedded limits")
}
