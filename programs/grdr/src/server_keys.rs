// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The deployment's online keys through the server's Keys back end: `keys init --ceremony
//! --phase place` creates them, `mirror vouch --data-dir` signs with the fleet key, and
//! `keys rotate-root` starts a new root key version and rewraps the deployment KEK under it.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Args;
use grdr_crypto::{KeyFileScope, write_private_key_bytes, write_private_key_bytes_no_clobber};
use grdr_keys::{
    DEPLOYMENT_KEYS_FILE, KeyBackendConfig, OnlineKeySet, OnlineSigners, open_key_port,
};
use grdr_ports::KeyPort;
use grdr_schema::limits::load_embedded_limits;
use grdr_server_config::state_layout::DEPLOYMENT_ID_FILE;
use grdr_update::{
    DEPLOYMENT_ONLINE_ROLES, OnlineKeyContribution, SignatureAlgorithm, TufRole, tuf_role_name,
    validate_deployment_id,
};
use jiff::Timestamp;
use serde::Serialize;

use crate::airgap::AirgapCliError;
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::read_bounded_regular;

/// Where the server keeps its state and which Keys back end holds its root key.
#[derive(Debug, Clone, Default, Args)]
pub struct KeysBackendArgs {
    /// The server data directory (`server.data_dir`), which holds the deployment id and the
    /// wrapped deployment keys, and the `local` root key unless --keys-config names another.
    #[arg(long)]
    pub data_dir: Option<PathBuf>,
    /// Keys back end settings (JSON, as in the grdr-keys README); defaults to a `local` root key
    /// file in --data-dir.
    #[arg(long, requires = "data_dir")]
    pub keys_config: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct KeysRotateRootArgs {
    #[command(flatten)]
    pub keys: KeysBackendArgs,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RotateRootOutcome {
    pub backend: String,
    pub root_version: u32,
    pub deployment_keys_rewrapped: bool,
}

/// The configured Keys back end, opened over `data_dir`.
struct KeyStore {
    data_dir: PathBuf,
    port: Arc<dyn KeyPort>,
}

impl KeysBackendArgs {
    pub fn is_set(&self) -> bool {
        self.data_dir.is_some()
    }

    fn open(&self) -> Result<KeyStore, AirgapCliError> {
        let data_dir = self.data_dir.clone().ok_or_else(|| {
            AirgapCliError::InvalidInput("pass --data-dir, the server data directory".into())
        })?;
        let config = match &self.keys_config {
            Some(path) => {
                let raw = read_bounded_regular(path, airgap_limits()?.max_ceremony_json_bytes)
                    .map_err(|e| io_err(path, &e.to_string()))?;
                serde_json::from_slice::<KeyBackendConfig>(&raw).map_err(|e| {
                    AirgapCliError::InvalidInput(format!(
                        "`{}` is not a Keys back end setting: {e}",
                        path.display()
                    ))
                })?
            }
            None => KeyBackendConfig::default(),
        };
        let limits = load_embedded_limits()
            .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?
            .server
            .keys;
        let port = open_key_port(&config, &data_dir, &limits)?;
        Ok(KeyStore { data_dir, port })
    }
}

impl KeyStore {
    fn keys_file(&self) -> PathBuf {
        self.data_dir.join(DEPLOYMENT_KEYS_FILE)
    }

    fn load(&self) -> Result<Option<OnlineKeySet>, AirgapCliError> {
        let path = self.keys_file();
        if !path.exists() {
            return Ok(None);
        }
        let raw = read_bounded_regular(&path, airgap_limits()?.max_ceremony_json_bytes)
            .map_err(|e| io_err(&path, &e.to_string()))?;
        serde_json::from_slice(&raw).map(Some).map_err(|e| {
            AirgapCliError::InvalidInput(format!("`{}` is unreadable: {e}", path.display()))
        })
    }

    /// The deployment id devices pin: the server's own when it has one, else `requested`,
    /// written so the server adopts it on its first start.
    fn deployment_id(&self, requested: Option<&str>) -> Result<String, AirgapCliError> {
        let path = self.data_dir.join(DEPLOYMENT_ID_FILE);
        if path.exists() {
            let raw = read_bounded_regular(&path, airgap_limits()?.max_key_file_bytes)
                .map_err(|e| io_err(&path, &e.to_string()))?;
            let stored = String::from_utf8_lossy(&raw).trim().to_owned();
            validate_deployment_id(&stored)?;
            if requested.is_some_and(|r| r != stored) {
                return Err(AirgapCliError::InvalidInput(format!(
                    "this server is deployment `{stored}`; drop --deployment-id or pass `{stored}`"
                )));
            }
            return Ok(stored);
        }
        let id = requested.ok_or_else(|| {
            AirgapCliError::InvalidInput(format!(
                "`{}` has no deployment id yet; pass --deployment-id",
                self.data_dir.display()
            ))
        })?;
        validate_deployment_id(id)?;
        if !grdr_wire::fleet_response::is_valid_rfc9421_token(id) {
            return Err(AirgapCliError::InvalidInput(format!(
                "deployment id `{id}` must be printable ASCII without quotes or backslashes"
            )));
        }
        std::fs::create_dir_all(&self.data_dir)
            .map_err(|e| io_err(&self.data_dir, &e.to_string()))?;
        let created = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut file| std::io::Write::write_all(&mut file, id.as_bytes()));
        match created {
            Ok(()) => Ok(id.to_owned()),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                self.deployment_id(Some(id))
            }
            Err(err) => Err(io_err(&path, &err.to_string())),
        }
    }
}

/// Creates the online deployment keys in the Keys back end and returns their public halves
/// for the root ceremony. Refuses when this server already holds a set.
pub fn place_online_keys(
    keys: &KeysBackendArgs,
    ceremony_id: &str,
    requested_deployment_id: Option<&str>,
) -> Result<Vec<OnlineKeyContribution>, AirgapCliError> {
    let store = keys.open()?;
    let path = store.keys_file();
    if path.exists() {
        return Err(AirgapCliError::InvalidInput(format!(
            "`{}` already holds the online keys the deployment root certifies; a second placement would replace them",
            path.display()
        )));
    }
    let deployment_id = store.deployment_id(requested_deployment_id)?;
    let names: Vec<String> = DEPLOYMENT_ONLINE_ROLES
        .iter()
        .map(|r| tuf_role_name(*r))
        .collect::<Result<_, _>>()?;
    let roles: Vec<&str> = names.iter().map(String::as_str).collect();
    let set = OnlineKeySet::place(
        store.port.as_ref(),
        &deployment_id,
        &roles,
        Timestamp::now(),
    )?;
    let bytes =
        serde_json::to_vec_pretty(&set).map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    if !write_private_key_bytes_no_clobber(&path, &bytes, KeyFileScope::User)
        .map_err(|e| io_err(&path, &e.to_string()))?
    {
        return Err(AirgapCliError::InvalidInput(format!(
            "`{}` was placed by another run at the same time; keep that one",
            path.display()
        )));
    }
    let custody = store.port.backend().as_str();
    Ok(DEPLOYMENT_ONLINE_ROLES
        .iter()
        .zip(&set.keys)
        .map(|(role, record)| contribution(ceremony_id, &deployment_id, *role, custody, record))
        .collect())
}

/// Opens the online keys this server holds, for signing.
pub fn open_online_signers(
    keys: &KeysBackendArgs,
) -> Result<(String, OnlineSigners), AirgapCliError> {
    let store = keys.open()?;
    let set = store.load()?.ok_or_else(|| {
        AirgapCliError::InvalidInput(format!(
            "`{}` holds no online keys; run `grdr server keys init --ceremony --phase place`",
            store.data_dir.display()
        ))
    })?;
    let signers = set.open(store.port.as_ref())?;
    Ok((set.deployment_id, signers))
}

pub fn rotate_root(args: &KeysRotateRootArgs) -> Result<RotateRootOutcome, AirgapCliError> {
    let store = args.keys.open()?;
    let current = store.load()?;
    let root_version = store.port.rotate_root()?;
    let rewrapped = match current {
        Some(set) => {
            let next = set.rewrap(store.port.as_ref())?;
            let bytes = serde_json::to_vec_pretty(&next)
                .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
            let path = store.keys_file();
            write_private_key_bytes(&path, &bytes, KeyFileScope::User, true)
                .map_err(|e| io_err(&path, &e.to_string()))?;
            true
        }
        None => false,
    };
    Ok(RotateRootOutcome {
        backend: store.port.backend().as_str().to_owned(),
        root_version,
        deployment_keys_rewrapped: rewrapped,
    })
}

fn contribution(
    ceremony_id: &str,
    deployment_id: &str,
    role: TufRole,
    custody: &str,
    record: &grdr_keys::OnlineKeyRecord,
) -> OnlineKeyContribution {
    OnlineKeyContribution {
        ceremony_id: ceremony_id.trim().to_owned(),
        deployment_id: deployment_id.to_owned(),
        role,
        custody: custody.to_owned(),
        key_id: record.key_id.clone(),
        public_key_b64: record.public_key_b64.clone(),
        algorithm: SignatureAlgorithm::Ed25519,
    }
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}
