// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The ceremony and vouch steps that touch the online deployment keys: `place` exports their
//! public halves with a digest custodians compare out of band, `draft` and `sign` read that
//! export back, and the vouch commands pick the server-held fleet key or custodian key files.

use std::path::{Path, PathBuf};

use grdr_crypto::{SigningKeypair, sha256_hex};
use grdr_update::{OnlineKeyContribution, RootMetadata, tuf_role_name};
use serde::Serialize;

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_bundle_tuf::load_deployment_signers;
use crate::airgap::server_keys::{KeyStore, refused};
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::{atomic_write_bytes, read_bounded_regular};

/// One online key as `place`, `draft` and `sign` report it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OnlineKeySummary {
    pub role: String,
    pub key_id: String,
}

/// An online key export and the SHA-256 of its exact bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnlineKeysFile {
    pub keys: Vec<OnlineKeyContribution>,
    pub sha256: String,
}

/// Where a freshness statement's fleet signature comes from.
pub enum FleetSource<'a> {
    /// The fleet key the server holds in its Keys back end, refused when it is bound to
    /// another deployment than `expected`.
    Server {
        store: &'a KeyStore,
        expected: Option<&'a str>,
    },
    /// Custodian key files, for a deployment that signs everything offline.
    KeyFiles {
        key_dir: Option<&'a Path>,
        keys: &'a [PathBuf],
        deployment_id: &'a str,
    },
}

impl OnlineKeysFile {
    pub fn summary(&self) -> Result<Vec<OnlineKeySummary>, AirgapCliError> {
        self.keys
            .iter()
            .map(|k| {
                Ok(OnlineKeySummary {
                    role: tuf_role_name(k.role)?,
                    key_id: k.key_id.clone(),
                })
            })
            .collect()
    }

    /// Writes the export to `out`; the digest is of the bytes written.
    pub fn write(out: &Path, keys: Vec<OnlineKeyContribution>) -> Result<Self, AirgapCliError> {
        let bytes = serde_json::to_vec_pretty(&keys).map_err(|e| refused(e.to_string()))?;
        atomic_write_bytes(out, &bytes, false).map_err(|e| io_err(out, &e.to_string()))?;
        Ok(Self {
            keys,
            sha256: sha256_hex(&bytes),
        })
    }

    pub fn read(path: &Path) -> Result<Self, AirgapCliError> {
        let raw = read_bounded_regular(path, airgap_limits()?.max_ceremony_json_bytes)
            .map_err(|e| io_err(path, &e.to_string()))?;
        let keys = serde_json::from_slice(&raw).map_err(|e| {
            refused(format!(
                "`{}` is not an online key export: {e}",
                path.display()
            ))
        })?;
        Ok(Self {
            keys,
            sha256: sha256_hex(&raw),
        })
    }
}

impl<'a> FleetSource<'a> {
    /// The source the flags name: the opened server store, or the custodian key files.
    pub fn select(
        store: Option<&'a KeyStore>,
        key_dir: Option<&'a Path>,
        key_files: &'a [PathBuf],
        deployment_id: Option<&'a str>,
    ) -> Result<Option<Self>, AirgapCliError> {
        let has_files = key_dir.is_some() || !key_files.is_empty();
        match (store, has_files) {
            (Some(_), true) => Err(refused(
                "sign with the server's fleet key or with key files, not both".into(),
            )),
            (Some(store), false) => Ok(Some(Self::Server {
                store,
                expected: deployment_id,
            })),
            (None, true) => Ok(Some(Self::KeyFiles {
                key_dir,
                keys: key_files,
                deployment_id: deployment_id.ok_or_else(|| {
                    AirgapCliError::InvalidInput(
                        "pass --deployment-id, or server storage flags (--data-dir, or --profile with --object-store-dir, and optional --keys-config)"
                            .into(),
                    )
                })?,
            })),
            (None, false) => Ok(None),
        }
    }

    /// The deployment id and fleet signers a statement under `dep_root` uses.
    pub fn signers(
        &self,
        dep_root: &RootMetadata,
    ) -> Result<(String, Vec<SigningKeypair>), AirgapCliError> {
        match self {
            Self::Server { store, expected } => {
                let (held, fleet) = store.fleet_signer()?;
                if expected.is_some_and(|id| id != held) {
                    return Err(refused(format!(
                        "this server's online keys are for deployment `{held}`"
                    )));
                }
                Ok((held, vec![fleet]))
            }
            Self::KeyFiles {
                key_dir,
                keys,
                deployment_id,
            } => Ok((
                (*deployment_id).to_owned(),
                load_deployment_signers(*key_dir, keys, dep_root)?,
            )),
        }
    }
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
        denied: false,
    }
}
