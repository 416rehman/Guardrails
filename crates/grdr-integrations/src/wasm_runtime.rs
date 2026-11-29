// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use grdr_crypto::SigningKeypair;
use grdr_model::{AssuranceLevel, ProvenanceSource};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroize;

use crate::IntegrationError;
use crate::egress::{is_valid_dns_suffix, matches_dns_suffix};
use crate::manifest::SecretRef;
pub use crate::plugin_creds::{
    HighWaterCursor, MintedShortLivedCredential, PluginCredentialKind, PluginRegistration,
    PortableIntegrationMember, ReconcilePlan, ReconcilerObject, TenantIntegrationBundle,
    filter_post_import_replay, mint_short_lived_plugin_credential, plan_siem_reconcile,
    verify_bundle_secret_free,
};
use crate::transport::{HttpRequestSpec, HttpTransportPolicy, execute_pinned_http};
pub use crate::wasm_verify::validate_wasm_component_bytes;

const DEFAULT_MAX_FUEL: u64 = 1_000_000;
const MAX_SEND_CALLS_PER_INVOCATION: u32 = 100;
const MAX_EMITTED_RECORDS: usize = 10_000;
const MAX_INSTANCE_KV_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmGrant {
    Egress,
    Sign,
    State,
    Emit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmExportKind {
    Deliver,
    Poll,
    Transform,
    Plan,
    Apply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentLifecycle {
    Active,
    PausedWideningGrant,
    FailingThreeAborts,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmComponentLimits {
    pub max_memory_bytes: u64,
    pub max_fuel: u64,
    pub max_wall_time_ms: u64,
    pub max_send_calls: u32,
    pub max_emitted_records: usize,
    pub max_kv_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmComponentManifest {
    pub world: String,
    pub wasm_sha256: String,
    pub grants: BTreeSet<WasmGrant>,
    pub allowed_hosts: Vec<String>,
    pub allowed_secret_refs: BTreeSet<String>,
    pub exported_entry: WasmExportKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmittedConnectorRecord {
    pub record: Value,
    pub provenance: ProvenanceSource,
    pub assurance: AssuranceLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmInvocationReport {
    pub fuel_consumed: u64,
    pub send_calls_made: u32,
    pub emitted_records: Vec<EmittedConnectorRecord>,
    pub log_lines: Vec<String>,
    pub lifecycle: ComponentLifecycle,
    pub coverage_gap_raised: bool,
}

#[derive(Clone)]
pub struct WasmComponentRuntime {
    pub manifest: WasmComponentManifest,
    pub limits: WasmComponentLimits,
    pub lifecycle: ComponentLifecycle,
    pub pending_upgrade: Option<WasmComponentManifest>,
    pub consecutive_aborts: u32,
    pub send_calls_in_invocation: u32,
    pub fuel_consumed_in_invocation: u64,
    pub invocation_started_at: Option<Timestamp>,
    pub kv_store: BTreeMap<String, Vec<u8>>,
    pub secrets: BTreeMap<String, String>,
    pub signing_key: SigningKeypair,
}

impl std::fmt::Debug for WasmComponentRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmComponentRuntime")
            .field("world", &self.manifest.world)
            .field("lifecycle", &self.lifecycle)
            .field("consecutive_aborts", &self.consecutive_aborts)
            .field("has_pending_upgrade", &self.pending_upgrade.is_some())
            .field("signing_key_id", &self.signing_key.key_id())
            .finish()
    }
}

impl Drop for WasmComponentRuntime {
    fn drop(&mut self) {
        for secret in self.secrets.values_mut() {
            secret.zeroize();
        }
    }
}

impl Default for WasmComponentLimits {
    fn default() -> Self {
        Self {
            max_memory_bytes: crate::wasm_verify::MAX_WASM_MEMORY_BYTES,
            max_fuel: DEFAULT_MAX_FUEL,
            max_wall_time_ms: 30_000,
            max_send_calls: MAX_SEND_CALLS_PER_INVOCATION,
            max_emitted_records: MAX_EMITTED_RECORDS,
            max_kv_bytes: MAX_INSTANCE_KV_BYTES,
        }
    }
}

#[must_use]
pub fn detect_grant_widening(
    old_grants: &BTreeSet<WasmGrant>,
    new_grants: &BTreeSet<WasmGrant>,
) -> bool {
    new_grants.iter().any(|g| !old_grants.contains(g))
}

#[must_use]
pub fn detect_manifest_widening(old: &WasmComponentManifest, next: &WasmComponentManifest) -> bool {
    if detect_grant_widening(&old.grants, &next.grants) {
        return true;
    }
    if !old.allowed_hosts.is_empty() && next.allowed_hosts.is_empty() {
        return true;
    }
    let old_hosts: BTreeSet<String> = old
        .allowed_hosts
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    if next
        .allowed_hosts
        .iter()
        .any(|h| !old_hosts.contains(&h.trim().to_ascii_lowercase()))
    {
        return true;
    }
    next.allowed_secret_refs
        .iter()
        .any(|s| !old.allowed_secret_refs.contains(s))
}

fn intersect_host_constraints(
    policy_hosts: &[String],
    manifest_hosts: &[String],
) -> Result<Vec<String>, IntegrationError> {
    if manifest_hosts.is_empty() {
        return Err(IntegrationError::ForbiddenScope(
            "component with `egress` grant must declare non-empty allowed_hosts".to_owned(),
        ));
    }
    if policy_hosts.is_empty() {
        return Ok(manifest_hosts.to_vec());
    }
    let mut narrowed = Vec::new();
    for p in policy_hosts {
        let p_norm = p.trim().trim_start_matches('.').to_ascii_lowercase();
        if is_valid_dns_suffix(p)
            && manifest_hosts
                .iter()
                .any(|m| matches_dns_suffix(&p_norm, m))
            && !narrowed.contains(p)
        {
            narrowed.push(p.clone());
        }
    }
    for m in manifest_hosts {
        let m_norm = m.trim().trim_start_matches('.').to_ascii_lowercase();
        if is_valid_dns_suffix(m)
            && policy_hosts.iter().any(|p| matches_dns_suffix(&m_norm, p))
            && !narrowed.contains(m)
        {
            narrowed.push(m.clone());
        }
    }
    if narrowed.is_empty() {
        return Err(IntegrationError::ForbiddenScope(
            "component allowed_hosts has no intersection with transport policy host_constraints"
                .to_owned(),
        ));
    }
    Ok(narrowed)
}

impl WasmComponentRuntime {
    #[must_use]
    pub fn new(
        manifest: WasmComponentManifest,
        limits: WasmComponentLimits,
        secrets: BTreeMap<String, String>,
        signing_key: SigningKeypair,
    ) -> Self {
        Self {
            manifest,
            limits,
            lifecycle: ComponentLifecycle::Active,
            pending_upgrade: None,
            consecutive_aborts: 0,
            send_calls_in_invocation: 0,
            fuel_consumed_in_invocation: 0,
            invocation_started_at: None,
            kv_store: BTreeMap::new(),
            secrets,
            signing_key,
        }
    }

    pub fn start_invocation(&mut self, now: Timestamp) {
        self.send_calls_in_invocation = 0;
        self.fuel_consumed_in_invocation = 0;
        self.invocation_started_at = Some(now);
    }

    pub fn upgrade_grants(&mut self, new_grants: BTreeSet<WasmGrant>) -> ComponentLifecycle {
        let mut next = self.manifest.clone();
        next.grants = new_grants;
        self.upgrade_manifest(next)
    }

    pub fn upgrade_manifest(&mut self, next: WasmComponentManifest) -> ComponentLifecycle {
        if detect_manifest_widening(&self.manifest, &next) {
            self.pending_upgrade = Some(next);
            self.lifecycle = ComponentLifecycle::PausedWideningGrant;
        } else {
            self.manifest = next;
            self.pending_upgrade = None;
        }
        self.lifecycle
    }

    pub fn approve_pending_upgrade(&mut self) -> Result<ComponentLifecycle, IntegrationError> {
        let pending = self.pending_upgrade.take().ok_or_else(|| {
            IntegrationError::OutboxState("no pending component upgrade to approve".to_owned())
        })?;
        self.manifest = pending;
        self.lifecycle = ComponentLifecycle::Active;
        self.consecutive_aborts = 0;
        Ok(self.lifecycle)
    }

    fn ensure_active_and_charge(&mut self, fuel_cost: u64) -> Result<(), IntegrationError> {
        if self.lifecycle != ComponentLifecycle::Active {
            return Err(IntegrationError::OutboxState(
                "component instance is paused or failing".to_owned(),
            ));
        }
        if let Some(started) = self.invocation_started_at {
            let elapsed_ms = Timestamp::now()
                .as_millisecond()
                .saturating_sub(started.as_millisecond());
            if elapsed_ms > i64::try_from(self.limits.max_wall_time_ms).unwrap_or(i64::MAX) {
                self.record_abort();
                return Err(IntegrationError::OutboxState(
                    "component exceeded max_wall_time_ms budget".to_owned(),
                ));
            }
        }
        let next_fuel = self.fuel_consumed_in_invocation.saturating_add(fuel_cost);
        if next_fuel > self.limits.max_fuel {
            self.record_abort();
            return Err(IntegrationError::OutboxState(
                "component exceeded max_fuel budget".to_owned(),
            ));
        }
        self.fuel_consumed_in_invocation = next_fuel;
        Ok(())
    }

    pub async fn host_send(
        &mut self,
        req: &HttpRequestSpec,
        secret_ref: Option<&SecretRef>,
        transport_policy: &HttpTransportPolicy,
    ) -> Result<Value, IntegrationError> {
        self.ensure_active_and_charge(1_000)?;
        if !self.manifest.grants.contains(&WasmGrant::Egress) {
            self.record_abort();
            return Err(IntegrationError::ForbiddenScope(
                "component lacks `egress` grant for host send()".to_owned(),
            ));
        }
        if self.send_calls_in_invocation >= self.limits.max_send_calls {
            self.record_abort();
            return Err(IntegrationError::ForbiddenScope(
                "component exceeded max_send_calls invocation limit".to_owned(),
            ));
        }
        self.send_calls_in_invocation = self.send_calls_in_invocation.saturating_add(1);

        let mut pinned_policy = transport_policy.clone();
        pinned_policy.host_constraints = intersect_host_constraints(
            &transport_policy.host_constraints,
            &self.manifest.allowed_hosts,
        )?;
        pinned_policy.timeout_ms = pinned_policy
            .timeout_ms
            .min(self.limits.max_wall_time_ms.max(1));

        let mut req_with_secret = req.clone();
        if let Some(sref) = secret_ref {
            if !self.manifest.allowed_secret_refs.contains(&sref.key) {
                self.record_abort();
                return Err(IntegrationError::ForbiddenScope(format!(
                    "undeclared secret_ref `{}` requested by component",
                    sref.key
                )));
            }
            let secret = self.secrets.get(&sref.key).ok_or_else(|| {
                IntegrationError::UnknownConnector(format!("missing secret `{}`", sref.key))
            })?;
            req_with_secret
                .headers
                .retain(|k, _| !k.eq_ignore_ascii_case("authorization"));
            req_with_secret
                .headers
                .insert("authorization".to_owned(), format!("Bearer {secret}"));
        }

        match execute_pinned_http(&req_with_secret, &pinned_policy).await {
            Ok(resp) => {
                self.consecutive_aborts = 0;
                Ok(json!({
                    "http_status": resp.http_status,
                    "body_len": resp.body.len(),
                }))
            }
            Err(e) => {
                self.record_abort();
                Err(e)
            }
        }
    }

    pub fn host_sign(
        &mut self,
        secret_ref: &SecretRef,
        payload: &[u8],
    ) -> Result<[u8; 32], IntegrationError> {
        self.ensure_active_and_charge(500)?;
        if !self.manifest.grants.contains(&WasmGrant::Sign) {
            self.record_abort();
            return Err(IntegrationError::ForbiddenScope(
                "component lacks `sign` grant".to_owned(),
            ));
        }
        if !self.manifest.allowed_secret_refs.contains(&secret_ref.key) {
            self.record_abort();
            return Err(IntegrationError::ForbiddenScope(format!(
                "undeclared secret_ref `{}`",
                secret_ref.key
            )));
        }
        let secret = self.secrets.get(&secret_ref.key).ok_or_else(|| {
            IntegrationError::UnknownConnector(format!("missing secret `{}`", secret_ref.key))
        })?;
        Ok(grdr_crypto::hmac_sha256(secret.as_bytes(), payload))
    }

    pub fn host_kv_put(&mut self, key: &str, val: Vec<u8>) -> Result<(), IntegrationError> {
        self.ensure_active_and_charge(200)?;
        if !self.manifest.grants.contains(&WasmGrant::State) {
            self.record_abort();
            return Err(IntegrationError::ForbiddenScope(
                "component lacks `state` grant".to_owned(),
            ));
        }
        let total: usize = self
            .kv_store
            .iter()
            .filter(|(k, _)| k.as_str() != key)
            .map(|(k, v)| k.len().saturating_add(v.len()))
            .fold(key.len().saturating_add(val.len()), |acc, item| {
                acc.saturating_add(item)
            });
        if total > self.limits.max_kv_bytes {
            return Err(IntegrationError::InvalidManifest(
                "component state store exceeds 1 MiB quota".to_owned(),
            ));
        }
        self.kv_store.insert(key.to_owned(), val);
        Ok(())
    }

    pub fn host_emit(
        &mut self,
        records: Vec<Value>,
    ) -> Result<Vec<EmittedConnectorRecord>, IntegrationError> {
        let fuel_cost = 100_u64.saturating_mul(u64::try_from(records.len()).unwrap_or(u64::MAX));
        self.ensure_active_and_charge(fuel_cost.max(100))?;
        if !self.manifest.grants.contains(&WasmGrant::Emit) {
            self.record_abort();
            return Err(IntegrationError::ForbiddenScope(
                "component lacks `emit` grant".to_owned(),
            ));
        }
        if records.len() > self.limits.max_emitted_records {
            self.record_abort();
            return Err(IntegrationError::InvalidManifest(
                "emitted record batch exceeds 10,000 limit".to_owned(),
            ));
        }
        Ok(records
            .into_iter()
            .map(|record| EmittedConnectorRecord {
                record,
                provenance: ProvenanceSource::Claimed,
                assurance: AssuranceLevel::Al1Observed,
            })
            .collect())
    }

    pub fn record_abort(&mut self) -> ComponentLifecycle {
        self.consecutive_aborts = self.consecutive_aborts.saturating_add(1);
        if self.consecutive_aborts >= 3 {
            self.lifecycle = ComponentLifecycle::FailingThreeAborts;
        }
        self.lifecycle
    }
}
