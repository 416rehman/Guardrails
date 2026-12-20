// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! How the `ha` and `distributed` profiles get the signing key and lake KEK: wrapped records in
//! the shared database, opened through the Keys back end the boot settings name. No replica
//! writes either key to its own disk.

use std::path::Path;
use std::sync::Arc;

use grdr_crypto::{AeadKey, SigningKeypair};
use grdr_keys::{KeyBackendConfig, KvSecretRecords, ServerSecrets, open_key_port};
use grdr_model::CodedError;
use grdr_ports::{KeyPort, OrgId, SingleCtx};
use grdr_server_config::state_layout::ROOT_KEY_FILE;

use super::ServerRelational;

/// What the cluster's replicas share for one organisation: its signing key and the key its
/// lake's data keys derive from.
pub(super) struct ClusterSecrets {
    pub(super) signing_key: SigningKeypair,
    pub(super) lake_kek: AeadKey,
}

/// Opens the Keys back end `settings` names (a JSON document, as `grdr server keys` takes), or
/// the `local` root key in `state_dir` when the server has none.
pub(super) fn open_back_end(
    state_dir: &Path,
    settings: Option<&str>,
) -> Result<Arc<dyn KeyPort>, CodedError> {
    let config = match settings {
        Some(text) => KeyBackendConfig::from_json(text)?,
        None => KeyBackendConfig::default(),
    };
    let limits = super::open::limits()?.server.keys;
    Ok(open_key_port(
        &config,
        &state_dir.join(ROOT_KEY_FILE),
        &limits,
    )?)
}

/// Opens `org`'s secrets through `port`, creating each the first time any replica opens `org`.
pub(super) fn open_secrets(
    relational: &ServerRelational,
    org: &OrgId,
    port: &dyn KeyPort,
    lake_kek_domain: &str,
) -> Result<ClusterSecrets, CodedError> {
    let ctx = SingleCtx::new(org.clone());
    let records = KvSecretRecords::new(relational.kv_repo(), ctx);
    let secrets = ServerSecrets::open_or_create(port, &records)?;
    Ok(ClusterSecrets {
        signing_key: secrets.signing_key().clone(),
        lake_kek: secrets.lake_kek().derive_aead_key(lake_kek_domain),
    })
}

/// Destroys `org`'s wrapped signing key and lake KEK records in the shared relational store.
pub(crate) fn destroy_secrets(
    relational: &dyn grdr_ports::KvSnapshotRepo,
    org: &OrgId,
) -> Result<(), CodedError> {
    let ctx = SingleCtx::new(org.clone());
    let records = KvSecretRecords::new(relational, ctx);
    Ok(ServerSecrets::destroy(&records)?)
}

#[cfg(test)]
#[path = "persistence_keys_tests.rs"]
mod tests;
