// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Where a root custodian's private threshold key is held. By default it is an owner-only
//! `<role>.key` file. With `--keys-config` the key is held through a Keys back end (PKCS#11
//! hardware, a cloud KMS, OpenBao) and only a wrapped `<role>.custody.json` is stored, so the host
//! never holds a copy that signs without the back end.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Args;
use grdr_crypto::SigningKeypair;
use grdr_keys::{CustodianKeyRecord, KeyBackendConfig, open_existing_key_port, open_key_port};
use grdr_ports::KeyPort;
use grdr_update::KeyCustody;

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_bundle_sign::refuse_shared_key_file_directory;
use crate::airgap::airgap_bundle_tuf::load_existing_private_keypair;
use crate::airgap::server_keys::keys_limits;
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::{
    atomic_write_bytes, load_or_create_private_keypair, path_exists_nofollow, read_bounded_regular,
    reject_symlinks_on_existing_prefixes,
};

const CUSTODY_FILE_SUFFIX: &str = "custody.json";

/// Holds the custodian's key through the Keys back end these settings name.
#[derive(Debug, Clone, Default, Args)]
pub struct CustodyArgs {
    /// Keys back end settings (JSON, as in the grdr-keys README) that hold this custodian's key.
    /// `--key` is then the custody file `contribute` wrote; without it `--key` is a key file.
    #[arg(long)]
    pub keys_config: Option<PathBuf>,
}

/// Whether opening a Keys back end may create its `local` root key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootAccess {
    CreateIfMissing,
    ExistingOnly,
}

/// A custodian's key and how it is held.
pub struct HeldKey {
    pub keypair: SigningKeypair,
    pub custody: KeyCustody,
}

pub enum KeyHolder {
    File,
    Keys(Arc<dyn KeyPort>),
}

impl CustodyArgs {
    pub fn holder(&self, access: RootAccess) -> Result<KeyHolder, AirgapCliError> {
        KeyHolder::open(self.keys_config.as_deref(), access)
    }
}

impl KeyHolder {
    /// Key files without settings; with a settings file, the Keys back end it names.
    pub fn open(keys_config: Option<&Path>, access: RootAccess) -> Result<Self, AirgapCliError> {
        let Some(path) = keys_config else {
            return Ok(Self::File);
        };
        let max = airgap_limits()?.max_ceremony_json_bytes;
        let raw = read_bounded_regular(path, max).map_err(|e| io_err(path, &e.to_string()))?;
        let config: KeyBackendConfig = serde_json::from_slice(&raw).map_err(|e| {
            AirgapCliError::InvalidInput(format!(
                "`{}` is not a Keys back end setting: {e}",
                path.display()
            ))
        })?;
        if matches!(
            config,
            KeyBackendConfig::Local {
                key_file: None,
                systemd_credential: None
            }
        ) {
            return Err(AirgapCliError::InvalidInput(format!(
                "`{}` names the local back end without a root: set key_file or systemd_credential, apart from the custody file",
                path.display()
            )));
        }
        let limits = keys_limits()?;
        let port = match access {
            // A local back end named a root above, so the default root file is never read.
            RootAccess::CreateIfMissing => open_key_port(&config, path, &limits)?,
            RootAccess::ExistingOnly => open_existing_key_port(&config, path, &limits)?,
        };
        Ok(Self::Keys(port))
    }

    /// Where this holder keeps `role`'s key inside `dir`.
    pub fn key_path(&self, dir: &Path, role: &str) -> PathBuf {
        match self {
            Self::File => dir.join(format!("{role}.key")),
            Self::Keys(_) => dir.join(format!("{role}.{CUSTODY_FILE_SUFFIX}")),
        }
    }

    /// Two custodians never share a key directory when their keys are files; a custody file is
    /// useless without the back end, so no such rule applies to it.
    pub fn refuse_shared_directory(&self, key_path: &Path) -> Result<(), AirgapCliError> {
        match self {
            Self::File => refuse_shared_key_file_directory(key_path),
            Self::Keys(_) => Ok(()),
        }
    }

    pub fn load_or_create(&self, dir: &Path, role: &str) -> Result<HeldKey, AirgapCliError> {
        let path = self.key_path(dir, role);
        match self {
            Self::File => {
                let keypair = load_or_create_private_keypair(&path)
                    .map_err(|e| io_err(dir, &e.to_string()))?;
                Ok(HeldKey {
                    keypair,
                    custody: KeyCustody::File,
                })
            }
            Self::Keys(port) => {
                if path_exists_nofollow(&path).map_err(|e| io_err(&path, &e.to_string()))? {
                    let (found_role, held) = open_record(port.as_ref(), &path)?;
                    if found_role != role {
                        return Err(AirgapCliError::InvalidInput(format!(
                            "GRDR-AIRGAP-0003: custody file `{}` holds the key of `{found_role}`, not `{role}`",
                            path.display()
                        )));
                    }
                    return Ok(held);
                }
                let (record, keypair) = CustodianKeyRecord::place(port.as_ref(), role)?;
                let encoded = serde_json::to_vec_pretty(&record)
                    .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
                atomic_write_bytes(&path, &encoded, true)
                    .map_err(|e| io_err(&path, &e.to_string()))?;
                Ok(HeldKey {
                    keypair,
                    custody: KeyCustody::Keys(record.backend()),
                })
            }
        }
    }

    pub fn load_existing(&self, path: &Path) -> Result<HeldKey, AirgapCliError> {
        match self {
            Self::File => Ok(HeldKey {
                keypair: load_existing_private_keypair(path)?,
                custody: KeyCustody::File,
            }),
            Self::Keys(port) => open_record(port.as_ref(), path).map(|(_, held)| held),
        }
    }
}

/// The custody file's role and key, unwrapped by `port`.
fn open_record(port: &dyn KeyPort, path: &Path) -> Result<(String, HeldKey), AirgapCliError> {
    reject_symlinks_on_existing_prefixes(path).map_err(|e| io_err(path, &e.to_string()))?;
    let max = airgap_limits()?.max_key_file_bytes;
    let raw = read_bounded_regular(path, max).map_err(|e| {
        AirgapCliError::InvalidInput(format!(
            "GRDR-AIRGAP-0003: missing required custody file `{}` ({e}); create it with `grdr server keys init --ceremony --phase contribute --keys-config <file>`",
            path.display()
        ))
    })?;
    let record: CustodianKeyRecord = serde_json::from_slice(&raw).map_err(|e| {
        AirgapCliError::InvalidInput(format!("`{}` is not a custody file: {e}", path.display()))
    })?;
    let keypair = record.open(port)?;
    let held = HeldKey {
        keypair,
        custody: KeyCustody::Keys(record.backend()),
    };
    Ok((record.role, held))
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}
