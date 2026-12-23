// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! How the `ha` and `distributed` profiles get the signing key and lake KEK: wrapped records in
//! the shared database, opened through the Keys back end the boot settings name. No replica
//! writes either key to its own disk.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use grdr_crypto::{AeadKey, SigningKeypair};
use grdr_keys::{
    KeyBackendConfig, KvSecretRecords, ServerSecrets, open_existing_key_port, open_key_port,
};
use grdr_model::CodedError;
use grdr_ports::{KeyFailure, KeyPort, RootBinding, SingleCtx, WrappedRootSecret};
use grdr_server_config::state_layout::{EMBEDDED_ORG_ID, ROOT_KEY_FILE};

use super::ServerRelational;

const SNAPSHOT_BINDING_ORG: &str = "grdr:server:runtime-settings";
const SNAPSHOT_KEY_VERSION: u32 = 1;

fn snapshot_binding() -> RootBinding<'static> {
    RootBinding {
        organisation: SNAPSHOT_BINDING_ORG,
        kek_version: SNAPSHOT_KEY_VERSION,
    }
}

/// What the cluster's replicas share: the fleet signing key and the key the lake's data keys
/// derive from.
pub(super) struct ClusterSecrets {
    pub(super) signing_key: SigningKeypair,
    pub(super) lake_kek: AeadKey,
}

/// Why a root-wrapped snapshot could not be opened.
pub(in crate::store) enum SnapshotOpenError {
    Corrupt,
    Other(CodedError),
}

/// Keeps the `KeyPort` boundary inside `persistence_keys` so operator-realm modules never
/// reference `KeyPort`, `root_unwrap` or `SecretBytes` (`ARCH-026`).
pub(in crate::store) struct SnapshotKey {
    state_dir: PathBuf,
    keys_config: Option<String>,
    port: Mutex<Option<Arc<dyn KeyPort>>>,
}

impl SnapshotKey {
    pub(in crate::store) fn for_backend(state_dir: &Path, keys_config: Option<&str>) -> Self {
        Self::new(state_dir, keys_config, None)
    }

    pub(in crate::store) fn with_port(
        state_dir: &Path,
        keys_config: Option<&str>,
        port: Arc<dyn KeyPort>,
    ) -> Self {
        Self::new(state_dir, keys_config, Some(port))
    }

    fn new(state_dir: &Path, keys_config: Option<&str>, port: Option<Arc<dyn KeyPort>>) -> Self {
        Self {
            state_dir: state_dir.to_path_buf(),
            keys_config: keys_config.map(str::to_owned),
            port: Mutex::new(port),
        }
    }

    fn port(&self, create_local_if_missing: bool) -> Result<Arc<dyn KeyPort>, CodedError> {
        if let Some(port) = self
            .port
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            return Ok(port);
        }
        let port = if create_local_if_missing {
            open_back_end(&self.state_dir, self.keys_config.as_deref())?
        } else {
            open_existing_back_end(&self.state_dir, self.keys_config.as_deref())?
        };
        *self.port.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&port));
        Ok(port)
    }

    pub(in crate::store) fn seal(&self, payload: &[u8]) -> Result<WrappedRootSecret, CodedError> {
        self.seal_inner(&snapshot_binding(), payload)
    }

    #[cfg(test)]
    pub(in crate::store) fn seal_with_binding(
        &self,
        binding: &RootBinding<'_>,
        payload: &[u8],
    ) -> Result<WrappedRootSecret, CodedError> {
        self.seal_inner(binding, payload)
    }

    fn seal_inner(
        &self,
        binding: &RootBinding<'_>,
        payload: &[u8],
    ) -> Result<WrappedRootSecret, CodedError> {
        let port = self.port(true)?;
        port.root_wrap(binding, payload).map_err(|err| err.error)
    }

    pub(in crate::store) fn open_json<T: serde::de::DeserializeOwned>(
        &self,
        wrapped: &WrappedRootSecret,
    ) -> Result<T, SnapshotOpenError> {
        // Fail closed when the root key is absent instead of creating a fresh local root key.
        let port = self.port(false).map_err(SnapshotOpenError::Other)?;
        if wrapped.backend != port.backend() || wrapped.key_ref != port.key_ref() {
            return Err(SnapshotOpenError::Corrupt);
        }
        let plaintext = port
            .root_unwrap(&snapshot_binding(), wrapped)
            .map_err(|err| match err.failure {
                KeyFailure::Integrity | KeyFailure::Invalid => SnapshotOpenError::Corrupt,
                KeyFailure::Unavailable | KeyFailure::Denied => SnapshotOpenError::Other(err.error),
            })?;
        serde_json::from_slice(plaintext.expose()).map_err(|_| SnapshotOpenError::Corrupt)
    }

    #[cfg(test)]
    pub(in crate::store) fn init_port_for_test(&self) -> Result<(), CodedError> {
        self.port(true).map(|_| ())
    }
}

fn parse_keys_config(settings: Option<&str>) -> Result<KeyBackendConfig, CodedError> {
    Ok(match settings {
        Some(text) => KeyBackendConfig::from_json(text)?,
        None => KeyBackendConfig::default(),
    })
}

/// Opens the Keys back end `settings` names (a JSON document, as `grdr server keys` takes), or
/// the `local` root key in `state_dir` when the server has none.
pub(super) fn open_back_end(
    state_dir: &Path,
    settings: Option<&str>,
) -> Result<Arc<dyn KeyPort>, CodedError> {
    let config = parse_keys_config(settings)?;
    let limits = super::open::limits()?.server.keys;
    Ok(open_key_port(
        &config,
        &state_dir.join(ROOT_KEY_FILE),
        &limits,
    )?)
}

/// Opens an already-initialized Keys back end without creating a new `local` root key file.
fn open_existing_back_end(
    state_dir: &Path,
    settings: Option<&str>,
) -> Result<Arc<dyn KeyPort>, CodedError> {
    let config = parse_keys_config(settings)?;
    let limits = super::open::limits()?.server.keys;
    Ok(open_existing_key_port(
        &config,
        &state_dir.join(ROOT_KEY_FILE),
        &limits,
    )?)
}

/// Opens the cluster's secrets through `port`, creating each the first time any replica starts.
pub(super) fn open_secrets(
    relational: &ServerRelational,
    port: &dyn KeyPort,
    lake_kek_domain: &str,
) -> Result<ClusterSecrets, CodedError> {
    let ctx = SingleCtx::new(grdr_ports::OrgId::new(EMBEDDED_ORG_ID)?);
    let records = KvSecretRecords::new(relational.kv_repo(), ctx);
    let secrets = ServerSecrets::open_or_create(port, &records)?;
    Ok(ClusterSecrets {
        signing_key: secrets.signing_key().clone(),
        lake_kek: secrets.lake_kek().derive_aead_key(lake_kek_domain),
    })
}

#[cfg(test)]
#[path = "persistence_keys_tests.rs"]
mod tests;
