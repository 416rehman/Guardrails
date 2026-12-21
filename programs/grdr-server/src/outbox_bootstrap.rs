// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::Path;
use std::sync::Arc;

use grdr_crypto::AeadKey;
use grdr_egress::OrgEgressSettings;
use grdr_identity::openbao_store::OpenBaoSecretStore;
use grdr_jobs::SqliteJobJournal;
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
use grdr_ports::{JobPort, OrgId};
use grdr_rel_postgres::PostgresRelationalStore;
use jiff::Timestamp;
use serde::Deserialize;

use super::OutboxWorker;
use super::dispatch::OutboxDestinationSpec;
use super::egress::DESTINATIONS_FILE_ACTOR;
use super::engine::{OutboxEngineState, egress_policy_for};
use super::env_grants::EnvSecretGrants;
use super::plugin_validate::normalize_plugin_ipc_endpoint;
use super::secrets::open_openbao;
use super::sink_registry::load_declared_sinks;
use super::store::{OutboxStore, SharedMetadata};
use super::tuning::tuning;
use crate::store::{AppState, OutboxMode, StorageBackend};

const DESTINATIONS_FILE_ENV: &str = "GRDR_OUTBOX_DESTINATIONS_FILE";
const OUTBOX_KEY_FILE_ENV: &str = "GRDR_OUTBOX_KEY_FILE";

/// One destination declared in the operator-owned destinations file (bootstrap source).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct DeclaredDestination {
    organisation_id: String,
    #[serde(flatten)]
    destination: OutboxDestinationSpec,
}

/// An organisation's egress settings declared in the destinations file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeclaredOrganisation {
    organisation_id: String,
    #[serde(default)]
    egress: OrgEgressSettings,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct DestinationsFile {
    #[serde(default)]
    organisations: Vec<DeclaredOrganisation>,
    #[serde(default)]
    destinations: Vec<DeclaredDestination>,
}

/// What the destinations file declares, checked and keyed by organisation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeclaredOutbox {
    pub organisations: Vec<(OrgId, OrgEgressSettings)>,
    pub destinations: Vec<(OrgId, OutboxDestinationSpec)>,
}

/// What a delivery worker is built from that needs no socket or store, so a start refuses a bad
/// setting before any port opens.
pub struct OutboxInputs {
    pub(super) shared_key: Option<AeadKey>,
    pub(super) openbao: Option<Arc<OpenBaoSecretStore>>,
    pub(super) env_grants: EnvSecretGrants,
    pub(super) declared: DeclaredOutbox,
}

/// The delivery store, opened and loaded before any port opens so a store that cannot open,
/// an unreadable queue row, or a shared key that cannot open the cluster's signing seed refuses
/// the start without listening.
pub struct OpenedOutbox {
    pub(super) journal: Arc<dyn JobPort + Send + Sync>,
    pub(super) store: OutboxStore,
    pub(super) engine: OutboxEngineState,
    pub(super) openbao: Option<Arc<OpenBaoSecretStore>>,
    pub(super) env_grants: EnvSecretGrants,
    pub(super) declared: DeclaredOutbox,
}

impl OutboxInputs {
    /// Reads the shared outbox key (shared servers only) and the OpenBao settings, and checks
    /// `declared`.
    pub fn read(state: &AppState, declared: DeclaredOutbox) -> Result<Self, CodedError> {
        let shared_key = (state.outbox_mode() == OutboxMode::Shared)
            .then(|| read_shared_key(state.outbox_key_file.as_deref()))
            .transpose()?;
        for (_, settings) in &declared.organisations {
            egress_policy_for(settings)?;
        }
        Ok(Self {
            shared_key,
            openbao: open_openbao()?,
            env_grants: EnvSecretGrants::from_environment()?,
            declared,
        })
    }

    /// Opens the delivery store and loads its queue read-only. A shared store saves the cluster
    /// signing seed when none is saved yet (the first replica's wins) and refuses a key that
    /// cannot open it.
    pub fn open(self, state: &AppState) -> Result<OpenedOutbox, CodedError> {
        let shared = state
            .storage
            .as_ref()
            .and_then(|storage| storage.postgres())
            .cloned()
            .map(|pg| {
                let metadata: Arc<dyn SharedMetadata> = pg.clone();
                (pg, metadata)
            });
        self.open_with_shared(state, shared)
    }

    pub(crate) fn open_with_shared(
        self,
        state: &AppState,
        shared: Option<(Arc<PostgresRelationalStore>, Arc<dyn SharedMetadata>)>,
    ) -> Result<OpenedOutbox, CodedError> {
        let (journal, store) = match shared_parts(shared, self.shared_key)? {
            Some(((pg, metadata), key)) => {
                let journal: Arc<dyn JobPort + Send + Sync> = pg.clone();
                (
                    journal,
                    OutboxStore::shared_with_metadata(pg, metadata, key)?,
                )
            }
            None => open_journal_and_store(&state.backend)?,
        };
        let now = Timestamp::now();
        let cutoff = now
            .as_second()
            .saturating_sub(tuning()?.dead_letter_retention_secs());
        let engine = OutboxEngineState::load_from_store(&store, cutoff, now)?;
        Ok(OpenedOutbox {
            journal,
            store,
            engine,
            openbao: self.openbao,
            env_grants: self.env_grants,
            declared: self.declared,
        })
    }
}

impl OpenedOutbox {
    /// Refuses, before bind, organisations the opened store cannot serve: those the
    /// destinations file names and `pollers`, whose sources save cursors in it. Otherwise the
    /// worker or a poller would save for one after bind and refuse the next.
    pub fn check_declared_organisations(&self, pollers: &[OrgId]) -> Result<(), CodedError> {
        let DeclaredOutbox {
            organisations,
            destinations,
        } = &self.declared;
        self.store.check_serves(
            organisations
                .iter()
                .map(|(org, _)| org)
                .chain(destinations.iter().map(|(org, _)| org))
                .chain(pollers),
        )
    }

    #[cfg(test)]
    pub(crate) fn shared_signer_public_key_b64(&self) -> Option<String> {
        self.store
            .shared_signer()
            .map(grdr_crypto::SigningKeypair::public_key_b64)
    }
}

impl AppState {
    /// What the delivery worker is built from, read before any port opens; none when nothing
    /// at start needs a worker: delivery is disabled and no poller, vendor hook or chat
    /// callback is declared.
    pub fn outbox_inputs(&self, worker_needed: bool) -> Result<Option<OutboxInputs>, CodedError> {
        if self.outbox_mode() == OutboxMode::Disabled && !worker_needed {
            return Ok(None);
        }
        OutboxInputs::read(self, OutboxWorker::serving_declaration(self)?).map(Some)
    }

    /// Builds the worker from the store opened before bind and, unless delivery is disabled or
    /// shared, brings the declared egress settings into force, each change audited before it
    /// is saved. Starts nothing.
    pub async fn install_outbox_delivery(
        &self,
        opened: Option<OpenedOutbox>,
    ) -> Result<Option<Arc<OutboxWorker>>, CodedError> {
        let worker = opened
            .map(|opened| OutboxWorker::with_opened(self, || Ok(opened)))
            .transpose()?;
        if let Some(worker) = &worker
            && matches!(
                self.outbox_mode(),
                OutboxMode::Ephemeral | OutboxMode::Embedded
            )
        {
            self.apply_egress_settings(worker, worker.declared_egress(), DESTINATIONS_FILE_ACTOR)
                .await?;
        }
        Ok(worker)
    }

    /// Starts delivering through `worker`, unless delivery is disabled. A disabled server may
    /// still hold a worker, built for its pollers, vendor hooks or chat callbacks, that it does
    /// not start.
    pub fn start_outbox_delivery(&self, worker: Option<&Arc<OutboxWorker>>) {
        if self.outbox_mode() == OutboxMode::Disabled {
            tracing::warn!(
                "Delivery worker disabled with memory storage. Pass --ephemeral-outbox to acknowledge that queued deliveries are lost on restart."
            );
        } else if let Some(worker) = worker {
            tracing::info!(public_key = %worker.signing_key.public_key_b64(), "Outbox webhook verification key");
            worker.ensure_background_loop(self.clone());
        }
    }
}

pub fn storage_key_for_state(state: &AppState) -> String {
    match &state.backend {
        StorageBackend::Memory => format!(
            "mem:{:p}:{}",
            Arc::as_ptr(&state.inner),
            state.signing_key.key_id()
        ),
        StorageBackend::Disk(dir) => format!("disk:{}", dir.display()),
        StorageBackend::Ha { state_dir, .. } => format!("ha:{}", state_dir.display()),
        StorageBackend::Distributed { state_dir, .. } => format!("dist:{}", state_dir.display()),
    }
}

pub fn open_journal_and_store(
    backend: &StorageBackend,
) -> Result<(Arc<dyn JobPort + Send + Sync>, OutboxStore), CodedError> {
    let journal = match backend {
        StorageBackend::Memory => SqliteJobJournal::open_in_memory()?,
        StorageBackend::Disk(dir) => {
            SqliteJobJournal::open(&dir.join(grdr_server_config::state_layout::OUTBOX_JOBS_FILE))?
        }
        StorageBackend::Ha { .. } | StorageBackend::Distributed { .. } => {
            return Err(missing_postgres());
        }
    };
    let journal = Arc::new(journal);
    let store = OutboxStore::open_for_backend(backend, Arc::clone(&journal))?;
    Ok((journal, store))
}

pub fn missing_postgres() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "The shared outbox requires the PostgreSQL relational store.",
        "Check the server storage profile.",
    )
}

/// The PostgreSQL store and shared key a shared outbox is built from, or `None` for a local
/// one. A shared store needs both, so either alone is refused.
pub(super) fn shared_parts<P, K>(
    pg: Option<P>,
    key: Option<K>,
) -> Result<Option<(P, K)>, CodedError> {
    match (pg, key) {
        (Some(pg), Some(key)) => Ok(Some((pg, key))),
        (Some(_), None) => Err(missing_shared_key()),
        (None, Some(_)) => Err(missing_postgres()),
        (None, None) => Ok(None),
    }
}

fn missing_shared_key() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "The shared outbox key file is missing or unreadable.",
        "Set storage.outbox.key_file or GRDR_OUTBOX_KEY_FILE to a private file containing the same 32-byte key on every replica.",
    )
}

pub(super) fn read_shared_key(configured: Option<&Path>) -> Result<AeadKey, CodedError> {
    let env_path = configured
        .is_none()
        .then(|| std::env::var_os(OUTBOX_KEY_FILE_ENV))
        .flatten();
    let path = configured
        .or(env_path.as_deref().map(Path::new))
        .ok_or_else(missing_shared_key)?;
    let file =
        grdr_peer_os::fs_open::open_private_key_file(path).map_err(|_| missing_shared_key())?;
    grdr_server_config::outbox_key::read_outbox_key(file).map_err(|_| missing_shared_key())
}

pub fn resolve_org_id(raw: &str) -> Result<OrgId, CodedError> {
    OrgId::new(raw)
}

pub fn declared_outbox() -> Result<DeclaredOutbox, CodedError> {
    load_declared_sinks()?;
    let Some(path) = std::env::var_os(DESTINATIONS_FILE_ENV) else {
        return Ok(DeclaredOutbox::default());
    };
    let text = read_trusted_destinations_file(Path::new(&path))?;
    parse_declared_outbox(&text)
}

pub(super) fn shared_outbox_declaration() -> Result<DeclaredOutbox, CodedError> {
    load_declared_sinks()?;
    let path = std::env::var_os(DESTINATIONS_FILE_ENV).ok_or_else(|| {
        CodedError::new(
            CODE_INVALID_INPUT,
            "The shared outbox destinations file is required to apply delivery settings.",
            "Set GRDR_OUTBOX_DESTINATIONS_FILE for --apply-outbox-config.",
        )
    })?;
    parse_declared_outbox(&read_trusted_destinations_file(Path::new(&path))?)
}

pub(super) fn check_shared_serving_config() -> Result<(), CodedError> {
    if std::env::var_os(DESTINATIONS_FILE_ENV).is_some() {
        return Err(CodedError::new(
            CODE_INVALID_INPUT,
            "A serving replica reads its delivery settings from PostgreSQL.",
            "Set GRDR_OUTBOX_DESTINATIONS_FILE only for --apply-outbox-config.",
        ));
    }
    Ok(())
}

/// The file decides where alerts and evidence are sent, so it must be a regular file that only
/// the server user or root can write, and it must stay small.
pub(crate) fn read_trusted_destinations_file(path: &Path) -> Result<String, CodedError> {
    read_trusted_file(path, tuning()?.outbox.max_destinations_file_bytes)
}

/// Reads an operator-declared file that steers outbound traffic: a regular file only the server
/// user or root can write, no larger than `max_bytes`.
pub(crate) fn read_trusted_file(path: &Path, max_bytes: u64) -> Result<String, CodedError> {
    let refuse = |why: String| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Operator declaration file refused: {why}"),
            "Use a regular file owned by the server user or root, writable by no one else.",
        )
    };
    let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0)
        .map_err(|e| refuse(e.to_string()))?;
    let declared_len = file.metadata().map_err(|e| refuse(e.to_string()))?.len();
    if declared_len > max_bytes {
        return Err(refuse(format!("larger than {max_bytes} bytes")));
    }
    verify_open_file_trust(&file, false).map_err(|e| refuse(e.to_string()))?;
    let mut text = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(|e| refuse(e.to_string()))?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(refuse(format!("larger than {max_bytes} bytes")));
    }
    Ok(text)
}

pub(crate) fn parse_declared_outbox(text: &str) -> Result<DeclaredOutbox, CodedError> {
    let declared: DestinationsFile = serde_json::from_str(text).map_err(|e| {
        CodedError::new(
            CODE_INVALID_INPUT,
            format!("Outbox destinations file is not valid: {e}"),
            "Fix the destinations file.",
        )
    })?;
    let organisations = declared
        .organisations
        .into_iter()
        .map(|o| {
            egress_policy_for(&o.egress)?;
            Ok((resolve_org_id(&o.organisation_id)?, o.egress))
        })
        .collect::<Result<_, CodedError>>()?;
    let mut seen_endpoints: BTreeMap<String, (OrgId, String)> = BTreeMap::new();
    let destinations = declared
        .destinations
        .into_iter()
        .map(|d| {
            let org = resolve_org_id(&d.organisation_id)?;
            d.destination.validate()?;
            if let Some(plugin) = &d.destination.sink_kind.settings.plugin {
                let norm = normalize_plugin_ipc_endpoint(&plugin.ipc_endpoint);
                if let Some((other_org, other_dest)) = seen_endpoints.get(&norm)
                    && (other_org != &org || other_dest != &d.destination.destination_id)
                {
                    return Err(CodedError::new(
                        CODE_INVALID_INPUT,
                        format!(
                            "Duplicate gRPC plugin ipc_endpoint `{}` shared with `{}/{}`.",
                            plugin.ipc_endpoint,
                            other_org.as_str(),
                            other_dest
                        ),
                        "Assign a distinct ipc_endpoint to each organisation and destination.",
                    ));
                }
                seen_endpoints.insert(norm, (org.clone(), d.destination.destination_id.clone()));
            }
            Ok((org, d.destination))
        })
        .collect::<Result<_, CodedError>>()?;
    Ok(DeclaredOutbox {
        organisations,
        destinations,
    })
}
