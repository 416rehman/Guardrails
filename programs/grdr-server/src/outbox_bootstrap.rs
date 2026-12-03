// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::Read as _;
use std::path::Path;
use std::sync::Arc;

use grdr_crypto::AeadKey;
use grdr_egress::OrgEgressSettings;
use grdr_jobs::SqliteJobJournal;
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
use grdr_ports::{JobPort, OrgId};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::dispatch::OutboxDestinationSpec;
use super::engine::egress_policy_for;
use super::secrets::validate_secret_refs;
use super::store::OutboxStore;
use super::tuning::tuning;
use crate::store::{AppState, StorageBackend};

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
        StorageBackend::Disk(dir) => SqliteJobJournal::open(&dir.join("outbox-jobs.sqlite3"))?,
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

pub(super) fn read_shared_key() -> Result<AeadKey, CodedError> {
    let invalid = || {
        CodedError::new(
            CODE_STORE_IO,
            "The shared outbox key file is missing or unreadable.",
            "Set GRDR_OUTBOX_KEY_FILE to a private file containing the same 32-byte key on every replica.",
        )
    };
    let path = std::env::var_os(OUTBOX_KEY_FILE_ENV).ok_or_else(invalid)?;
    let mut file = open_nofollow_file(Path::new(&path), OpenNofollowAccess::ReadOnly, 0)
        .map_err(|_| invalid())?;
    #[cfg(windows)]
    grdr_peer_os::fs_open::verify_open_private_file(&file).map_err(|_| invalid())?;
    #[cfg(not(windows))]
    verify_open_file_trust(&file, false).map_err(|_| invalid())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let metadata = file.metadata().map_err(|_| invalid())?;
        let mode = metadata.permissions().mode();
        let (_, service_group) =
            grdr_peer_os::unix_peer::current_effective_ids().ok_or_else(invalid)?;
        if mode & 0o007 != 0 || (mode & 0o040 != 0 && metadata.gid() != service_group) {
            return Err(invalid());
        }
    }
    let mut key = Zeroizing::new([0_u8; 32]);
    file.read_exact(key.as_mut()).map_err(|_| invalid())?;
    if file.read(&mut [0_u8; 1]).map_err(|_| invalid())? != 0 {
        return Err(invalid());
    }
    Ok(AeadKey::from_bytes(*key))
}

pub fn resolve_org_id(raw: &str) -> Result<OrgId, CodedError> {
    OrgId::new(raw)
}

pub fn declared_outbox() -> Result<DeclaredOutbox, CodedError> {
    let Some(path) = std::env::var_os(DESTINATIONS_FILE_ENV) else {
        return Ok(DeclaredOutbox::default());
    };
    let text = read_trusted_destinations_file(Path::new(&path))?;
    parse_declared_outbox(&text)
}

pub(super) fn shared_outbox_declaration() -> Result<DeclaredOutbox, CodedError> {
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
    let destinations = declared
        .destinations
        .into_iter()
        .map(|d| {
            validate_secret_refs(&d.destination)?;
            Ok((resolve_org_id(&d.organisation_id)?, d.destination))
        })
        .collect::<Result<_, CodedError>>()?;
    Ok(DeclaredOutbox {
        organisations,
        destinations,
    })
}
