// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod adapters;
mod browser;
mod connect;
mod connect_mdm;
mod decision_state;
mod init;
mod integrity;
#[cfg(test)]
mod integrity_tests;
pub(crate) mod kv;
pub(crate) mod organisation;
#[cfg(test)]
pub(crate) mod organisation_tests;
mod overview;
mod persistence;
mod policy_ops;
pub mod profile;
mod query_ir;
mod receipt_audit;
mod response_ops;
mod session_evidence;
mod session_ops;
mod surfaces_comply;
mod surfaces_comply_helpers;
mod surfaces_comply_seed;
mod surfaces_exports;
mod surfaces_holds;
mod surfaces_operator;
mod surfaces_operator_helpers;
mod surfaces_operator_ops;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond_cacao;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond_hunts;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond_ops;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond_playbooks;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond_soar_sup;
mod surfaces_respond_store;
#[cfg(test)]
mod surfaces_respond_tests;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond_triage;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Exposed via RPC/routes in Post-Wave Integration (#145/#144); tracked in integration_seams.md"
    )
)]
mod surfaces_respond_webauthn;
mod surfaces_review;
mod surfaces_types;
mod surfaces_why;
pub(crate) mod users;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tokio::sync::{RwLock, broadcast};
use uuid::Uuid;

use grdr_crypto::{AeadKey, SigningKeypair};
use grdr_model::error::CODE_STORE_IO;
use grdr_model::{
    ActionAttempt, ApprovalRequest, AuditEntry, BrowserAppPolicy, CodedError, DecisionReceipt,
    DeploymentKey, Device, Finding, Grant, IntegrationEntry, KillSwitchState, LiveEvent,
    OrgPrivacyConfig, OtlpFanoutConfig, PolicyPack, Verdict,
};
use grdr_ports::{ErasureReceipt, OrgId};
#[cfg(test)]
use grdr_ports::{
    LakeCompactionResult, LakeFlushResult, LakeManifest, LakeQueryIr, LakeQueryResult,
};
use grdr_proto::common::CollectionKind;

use crate::aip::revision::RevisionTable;
use crate::fleet_reply::FleetReplySigner;
use organisation::{Organisation, OrganisationDirectory};
use persistence::EmbeddedStorage;
#[cfg(test)]
pub use profile::{
    BlobAdapterKind, BusAdapterKind, CODE_STORE_PROFILE_MISMATCH, LakeAdapterKind,
    ProfileAdapterSet, RelationalAdapterKind, validate_profile_adapters,
};
pub use profile::{StorageBackend, validate_backend_endpoints};

pub(crate) const MAX_RETAINED_EVENTS: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreData {
    pub packs: Vec<PolicyPack>,
    #[serde(default)]
    pub user_directory: Vec<users::DirectoryUserRecord>,
    #[serde(default)]
    pub privacy: OrgPrivacyConfig,
    #[serde(default)]
    pub deployment_keys: Vec<DeploymentKey>,
    #[serde(default)]
    pub integrations: Vec<IntegrationEntry>,
    #[serde(default)]
    pub otlp_config: OtlpFanoutConfig,
    #[serde(default)]
    pub browser_policies: Vec<BrowserAppPolicy>,
    pub devices: Vec<Device>,
    pub attempts: Vec<ActionAttempt>,
    pub receipts: Vec<DecisionReceipt>,
    pub approvals: Vec<ApprovalRequest>,
    pub grants: Vec<Grant>,
    pub findings: Vec<Finding>,
    pub kill_switch: KillSwitchState,
    pub audit: Vec<AuditEntry>,
    #[serde(default)]
    pub surfaces: surfaces_types::SurfacesGovernanceState,
    #[serde(default)]
    pub respond: surfaces_respond::RespondOperationsState,
}

#[derive(Debug, Clone)]
pub(crate) struct LiveStreamTicket {
    pub ctx: crate::auth::AuthContext,
    pub expires_at: Timestamp,
}

#[derive(Clone)]
pub struct AppState {
    pub(crate) organisation: Arc<Organisation>,
    pub(crate) organisation_directory: Arc<OrganisationDirectory>,
    pub inner: Arc<RwLock<StoreData>>,
    pub live_tx: broadcast::Sender<LiveEvent>,
    pub(crate) storage: Option<Arc<EmbeddedStorage>>,
    pub backend: StorageBackend,
    pub signing_key: SigningKeypair,
    pub(crate) fleet_replies: Arc<FleetReplySigner>,
    pub page_key: AeadKey,
    pub revisions: Arc<RevisionTable>,
    pub(crate) live_tickets: Arc<Mutex<BTreeMap<String, LiveStreamTicket>>>,
    pub limits: Arc<grdr_schema::limits::LimitsConfig>,
    pub kv: kv::DurableKv,
}

impl Default for StoreData {
    fn default() -> Self {
        Self {
            packs: Vec::new(),
            user_directory: Vec::new(),
            privacy: OrgPrivacyConfig::default(),
            deployment_keys: Vec::new(),
            integrations: Vec::new(),
            otlp_config: OtlpFanoutConfig::default(),
            browser_policies: Vec::new(),
            devices: Vec::new(),
            attempts: Vec::new(),
            receipts: Vec::new(),
            approvals: Vec::new(),
            grants: Vec::new(),
            findings: Vec::new(),
            kill_switch: KillSwitchState::Inactive,
            audit: Vec::new(),
            surfaces: surfaces_types::SurfacesGovernanceState::default(),
            respond: surfaces_respond::RespondOperationsState::default(),
        }
    }
}

impl AppState {
    pub(crate) fn org_id(&self) -> &OrgId {
        &self.organisation.id
    }

    pub(crate) fn issue_live_ticket(
        &self,
        ctx: crate::auth::AuthContext,
    ) -> Result<String, CodedError> {
        let now = Timestamp::now();
        let expires_at = Timestamp::from_second(now.as_second().saturating_add(30)).unwrap_or(now);
        let nonce =
            crate::auth::random_csprng_hex("grdr.live.ticket.v1", ctx.principal_id.as_bytes())
                .ok_or_else(|| {
                    CodedError::new(
                        CODE_STORE_IO,
                        "OS CSPRNG entropy failure generating live stream ticket.",
                        "Check system entropy source and retry.",
                    )
                })?;
        let ticket = format!("{}.{}", self.org_id(), nonce);
        if let Ok(mut guard) = self.live_tickets.lock() {
            guard.retain(|_, v| v.expires_at > now);
            if guard.len() >= 1024
                && let Some(first) = guard.keys().next().cloned()
            {
                guard.remove(&first);
            }
            guard.insert(ticket.clone(), LiveStreamTicket { ctx, expires_at });
        }
        Ok(ticket)
    }

    pub(crate) fn consume_live_ticket(&self, ticket: &str) -> Option<crate::auth::AuthContext> {
        let now = Timestamp::now();
        let mut guard = self.live_tickets.lock().ok()?;
        guard.retain(|_, v| v.expires_at > now);
        guard
            .remove(ticket)
            .filter(|entry| entry.expires_at > now)
            .map(|entry| entry.ctx)
    }

    pub(crate) fn bump_revision(&self, collection: CollectionKind) -> u64 {
        self.revisions.bump(collection)
    }

    pub(crate) fn persist_store(&self, data: &mut StoreData) -> Result<(), CodedError> {
        data.bind_organisation(self.org_id())?;
        if let Some(store) = &self.storage {
            store.persist_store_data(data)?;
        }
        surfaces_respond_store::save_persisted_respond(
            &self.backend,
            &self.signing_key,
            &data.respond,
        )?;
        Ok(())
    }

    pub(crate) fn emit_live(&self, topic: &str, summary: String, verdict: Option<Verdict>) {
        let _ = self.live_tx.send(LiveEvent {
            id: format!("evt_{}", Uuid::now_v7().simple()),
            topic: topic.into(),
            summary,
            verdict,
            timestamp: Timestamp::now(),
        });
    }

    #[cfg(test)]
    pub(crate) fn flush_lake(&self, now_ms: i64) -> Result<LakeFlushResult, CodedError> {
        let Some(store) = &self.storage else {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "Lake flush requires disk-backed EmbeddedStorage.",
                "Initialize server with StorageBackend::Disk.",
            ));
        };
        store.flush_lake(now_ms)
    }

    #[cfg(test)]
    pub(crate) fn compact_lake(&self, now_ms: i64) -> Result<LakeCompactionResult, CodedError> {
        let Some(store) = &self.storage else {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "Lake compaction requires disk-backed EmbeddedStorage.",
                "Initialize server with StorageBackend::Disk.",
            ));
        };
        store.compact_lake(now_ms)
    }

    #[cfg(test)]
    pub(crate) fn query_lake(&self, query: &LakeQueryIr) -> Result<LakeQueryResult, CodedError> {
        let Some(store) = &self.storage else {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "Lake query requires disk-backed EmbeddedStorage.",
                "Initialize server with StorageBackend::Disk.",
            ));
        };
        store.query_lake(query)
    }

    pub(crate) fn erase_lake_session(
        &self,
        root_session_id: &str,
        reason: &str,
        now_ms: i64,
    ) -> Result<ErasureReceipt, CodedError> {
        let Some(store) = &self.storage else {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "Lake session erasure requires disk-backed EmbeddedStorage.",
                "Initialize server with StorageBackend::Disk.",
            ));
        };
        store.erase_lake_session(root_session_id, reason, now_ms)
    }

    #[cfg(test)]
    pub(crate) fn lake_manifest(&self) -> Result<Option<LakeManifest>, CodedError> {
        let Some(store) = &self.storage else {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "Lake manifest requires disk-backed EmbeddedStorage.",
                "Initialize server with StorageBackend::Disk.",
            ));
        };
        store.lake_manifest()
    }
}
