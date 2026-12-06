// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The deployment's online keys through the server's Keys back end: `keys init --ceremony
//! --phase place` creates them, `mirror vouch` and `airgap import` sign freshness statements with
//! the fleet key, and `keys rotate-root` starts a new root key version and rewraps the
//! deployment KEK under it. Everything lives in the server's identity directory, the same one
//! the server adopts its deployment id from.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Args, ValueEnum};
use grdr_crypto::{
    KeyFileScope, SigningKeypair, read_verified_key_bytes, write_private_key_bytes,
    write_private_key_bytes_no_clobber,
};
use grdr_keys::{KeyBackendConfig, OnlineKeyRecord, OnlineKeySet, OnlineSigners, open_key_port};
use grdr_ports::{KeyPort, ProfileKind};
use grdr_schema::limits::{ServerKeysLimits, load_embedded_limits};
use grdr_server_config::identity::{
    adopt_or_create_deployment_id, identity_dir, new_deployment_id, read_deployment_id,
};
use grdr_server_config::state_layout::{
    DEPLOYMENT_KEYS_FILE, DEPLOYMENT_KEYS_LOCK_FILE, ROOT_KEY_FILE,
};
use grdr_update::{
    DEPLOYMENT_ONLINE_ROLES, OnlineKeyContribution, SignatureAlgorithm, TufRole, tuf_role_name,
    validate_deployment_id,
};
use jiff::Timestamp;
use serde::Serialize;

use crate::airgap::{AirgapCliError, CODE_ONLINE_KEYS};
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::{StateDirLock, acquire_dir_lock_file, read_bounded_regular};

/// The server storage profile, as `server.profile` names it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum ServerProfileArg {
    #[default]
    Embedded,
    Ha,
    Distributed,
}

/// Where the server keeps its state and which Keys back end holds its root key.
#[derive(Debug, Clone, Default, Args)]
pub struct KeysBackendArgs {
    /// The server's storage profile (`server.profile`).
    #[arg(long, value_enum, default_value_t = ServerProfileArg::Embedded)]
    pub profile: ServerProfileArg,
    /// The server data directory (`server.data_dir`).
    #[arg(long)]
    pub data_dir: Option<PathBuf>,
    /// The `ha` or `distributed` server's object-store directory (`storage.object_store.dir`).
    #[arg(long)]
    pub object_store_dir: Option<PathBuf>,
    /// Keys back end settings (JSON, as in the grdr-keys README); defaults to a `local`
    /// `root.key` in the server's state directory.
    #[arg(long)]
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

/// The public halves `place` exports for the root ceremony.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedKeys {
    pub deployment_id: String,
    pub keys: Vec<OnlineKeyContribution>,
}

/// The configured Keys back end, opened over the server's identity directory.
pub struct KeyStore {
    dir: PathBuf,
    port: Arc<dyn KeyPort>,
    limits: ServerKeysLimits,
}

impl From<ServerProfileArg> for ProfileKind {
    fn from(arg: ServerProfileArg) -> Self {
        match arg {
            ServerProfileArg::Embedded => Self::Embedded,
            ServerProfileArg::Ha => Self::Ha,
            ServerProfileArg::Distributed => Self::Distributed,
        }
    }
}

impl KeysBackendArgs {
    pub fn is_set(&self) -> bool {
        self.data_dir.is_some()
            || self.object_store_dir.is_some()
            || self.keys_config.is_some()
            || self.profile != ServerProfileArg::Embedded
    }

    /// The directory the server keeps its deployment id in for this profile.
    pub fn identity_dir(&self) -> Result<PathBuf, AirgapCliError> {
        Ok(identity_dir(
            self.profile.into(),
            self.data_dir.clone(),
            self.object_store_dir.clone(),
            CODE_ONLINE_KEYS,
        )?)
    }

    pub fn open(&self) -> Result<KeyStore, AirgapCliError> {
        let dir = self.identity_dir()?;
        let config = match &self.keys_config {
            Some(path) => {
                let raw = read_bounded_regular(path, airgap_limits()?.max_ceremony_json_bytes)
                    .map_err(|e| io_err(path, &e.to_string()))?;
                serde_json::from_slice::<KeyBackendConfig>(&raw).map_err(|e| {
                    refused(format!(
                        "`{}` is not a Keys back end setting: {e}",
                        path.display()
                    ))
                })?
            }
            None => KeyBackendConfig::default(),
        };
        let limits = keys_limits()?;
        let port = open_key_port(&config, &dir.join(ROOT_KEY_FILE), &limits)?;
        Ok(KeyStore { dir, port, limits })
    }
}

impl KeyStore {
    /// A store over `dir` with an already opened back end.
    #[cfg(test)]
    pub(crate) fn new(dir: PathBuf, port: Arc<dyn KeyPort>) -> Result<Self, AirgapCliError> {
        Ok(Self {
            dir,
            port,
            limits: keys_limits()?,
        })
    }

    fn keys_file(&self) -> PathBuf {
        self.dir.join(DEPLOYMENT_KEYS_FILE)
    }

    fn load(&self) -> Result<Option<OnlineKeySet>, AirgapCliError> {
        let path = self.keys_file();
        let max = usize::try_from(self.limits.max_deployment_key_set_bytes).unwrap_or(usize::MAX);
        let Some(raw) = read_verified_key_bytes(&path, max, KeyFileScope::User)
            .map_err(|e| io_err(&path, &e.to_string()))?
        else {
            return Ok(None);
        };
        serde_json::from_slice(&raw)
            .map(Some)
            .map_err(|e| refused(format!("`{}` is unreadable: {e}", path.display())))
    }

    fn stored_deployment_id(&self) -> Result<Option<String>, AirgapCliError> {
        Ok(read_deployment_id(
            &self.dir,
            self.limits.max_deployment_id_bytes,
        )?)
    }

    fn adopt_deployment_id(&self, candidate: &str) -> Result<String, AirgapCliError> {
        Ok(adopt_or_create_deployment_id(
            &self.dir,
            candidate,
            self.limits.max_deployment_id_bytes,
        )?)
    }

    fn lock_deployment_keys(&self) -> Result<StateDirLock, AirgapCliError> {
        acquire_dir_lock_file(&self.dir, DEPLOYMENT_KEYS_LOCK_FILE)
            .map_err(|e| io_err(&self.dir, &e.to_string()))
    }

    fn candidate_deployment_id(&self, requested: Option<&str>) -> Result<String, AirgapCliError> {
        match (self.stored_deployment_id()?, requested) {
            (Some(stored), Some(id)) if stored != id => Err(other_deployment(&stored)),
            (Some(stored), _) => Ok(stored),
            (None, Some(id)) => Ok(id.to_owned()),
            (None, None) => Ok(new_deployment_id()?),
        }
    }

    /// Creates the online keys and returns their public halves for the ceremony. When this
    /// server already holds a set it is checked and exported again for `ceremony_id`.
    pub fn place(
        &self,
        ceremony_id: &str,
        requested: Option<&str>,
    ) -> Result<PlacedKeys, AirgapCliError> {
        let _lock = self.lock_deployment_keys()?;
        if let Some(id) = requested {
            validate_deployment_id(id)?;
        }
        let roles = online_roles()?;
        let names: Vec<&str> = roles.iter().map(|(_, name)| name.as_str()).collect();
        if let Some(set) = self.load()? {
            set.open(self.port.as_ref(), &names)?;
            let stored = self.stored_deployment_id()?;
            if let Some(pinned) = stored.as_deref() {
                self.check_pinned(&set, Some(pinned))?;
            }
            if requested.is_some_and(|r| r != set.deployment_id) {
                return Err(other_deployment(&set.deployment_id));
            }
            if stored.is_none() {
                let adopted = self.adopt_deployment_id(&set.deployment_id)?;
                self.check_pinned(&set, Some(&adopted))?;
            }
            return self.export(&set, &roles, ceremony_id);
        }
        let candidate = self.candidate_deployment_id(requested)?;
        let set = OnlineKeySet::place(self.port.as_ref(), &candidate, &names, Timestamp::now())?;
        let bytes = serde_json::to_vec_pretty(&set).map_err(|e| refused(e.to_string()))?;
        let adopted = self.adopt_deployment_id(&candidate)?;
        if adopted != candidate {
            return Err(other_deployment(&adopted));
        }
        let path = self.keys_file();
        if !write_private_key_bytes_no_clobber(&path, &bytes, KeyFileScope::User)
            .map_err(|e| io_err(&path, &e.to_string()))?
        {
            return Err(refused(format!(
                "`{}` was placed by another run at the same time; run place again to export it",
                path.display()
            )));
        }
        self.export(&set, &roles, ceremony_id)
    }

    fn export(
        &self,
        set: &OnlineKeySet,
        roles: &[(TufRole, String)],
        ceremony_id: &str,
    ) -> Result<PlacedKeys, AirgapCliError> {
        let names: Vec<&str> = roles.iter().map(|(_, name)| name.as_str()).collect();
        set.check_roles(&names)?;
        let custody = self.port.backend().as_str();
        let keys = set
            .keys
            .iter()
            .map(|record| {
                let role = roles
                    .iter()
                    .find(|(_, name)| *name == record.role)
                    .map(|(role, _)| *role)
                    .ok_or_else(|| {
                        refused(format!(
                            "the key file names an unknown role `{}`",
                            record.role
                        ))
                    })?;
                Ok(contribution(
                    ceremony_id,
                    &set.deployment_id,
                    role,
                    custody,
                    record,
                ))
            })
            .collect::<Result<Vec<_>, AirgapCliError>>()?;
        Ok(PlacedKeys {
            deployment_id: set.deployment_id.clone(),
            keys,
        })
    }

    /// Opens the online keys this server holds, for signing; refuses keys bound to another
    /// deployment than the one the server pins.
    pub fn open_signers(&self) -> Result<(String, OnlineSigners), AirgapCliError> {
        let set = self.load()?.ok_or_else(|| {
            refused(format!(
                "`{}` holds no online keys; run `grdr server keys init --ceremony --phase place`",
                self.dir.display()
            ))
        })?;
        self.check_pinned(&set, self.stored_deployment_id()?.as_deref())?;
        let roles = online_roles()?;
        let names: Vec<&str> = roles.iter().map(|(_, name)| name.as_str()).collect();
        let signers = set.open(self.port.as_ref(), &names)?;
        Ok((set.deployment_id, signers))
    }

    fn check_pinned(&self, set: &OnlineKeySet, pinned: Option<&str>) -> Result<(), AirgapCliError> {
        if pinned == Some(set.deployment_id.as_str()) {
            return Ok(());
        }
        Err(refused(format!(
            "the online keys in `{}` are for deployment `{}`, but the server pins `{}`",
            self.dir.display(),
            set.deployment_id,
            pinned.unwrap_or("none")
        )))
    }

    /// The fleet key and the deployment id it signs for.
    pub fn fleet_signer(&self) -> Result<(String, SigningKeypair), AirgapCliError> {
        let (deployment_id, signers) = self.open_signers()?;
        let fleet = signers
            .signer(&tuf_role_name(TufRole::Fleet)?)
            .cloned()
            .ok_or_else(|| refused("this server holds no fleet key".into()))?;
        Ok((deployment_id, fleet))
    }

    fn verify_loaded_set(&self, set: &OnlineKeySet, names: &[&str]) -> Result<(), AirgapCliError> {
        let pinned = self.stored_deployment_id()?;
        self.check_pinned(set, pinned.as_deref())?;
        set.open(self.port.as_ref(), names)?;
        Ok(())
    }

    pub fn rotate_root(&self) -> Result<RotateRootOutcome, AirgapCliError> {
        let _lock = self.lock_deployment_keys()?;
        let roles = online_roles()?;
        let names: Vec<&str> = roles.iter().map(|(_, name)| name.as_str()).collect();
        if let Some(set) = self.load()? {
            self.verify_loaded_set(&set, &names)?;
        }
        let root_version = self.port.rotate_root()?;
        let rewrapped = match self.load()? {
            Some(set) => {
                self.verify_loaded_set(&set, &names)?;
                let next = set.rewrap(self.port.as_ref())?;
                let bytes = serde_json::to_vec_pretty(&next).map_err(|e| refused(e.to_string()))?;
                let path = self.keys_file();
                write_private_key_bytes(&path, &bytes, KeyFileScope::User, true)
                    .map_err(|e| io_err(&path, &e.to_string()))?;
                true
            }
            None => false,
        };
        Ok(RotateRootOutcome {
            backend: self.port.backend().as_str().to_owned(),
            root_version,
            deployment_keys_rewrapped: rewrapped,
        })
    }
}

pub fn rotate_root(args: &KeysRotateRootArgs) -> Result<RotateRootOutcome, AirgapCliError> {
    args.keys.open()?.rotate_root()
}

/// Each online role and the name it is written with.
fn online_roles() -> Result<Vec<(TufRole, String)>, AirgapCliError> {
    DEPLOYMENT_ONLINE_ROLES
        .iter()
        .map(|role| Ok((*role, tuf_role_name(*role)?)))
        .collect()
}

fn keys_limits() -> Result<ServerKeysLimits, AirgapCliError> {
    Ok(load_embedded_limits()
        .map_err(|e| refused(e.to_string()))?
        .server
        .keys)
}

fn contribution(
    ceremony_id: &str,
    deployment_id: &str,
    role: TufRole,
    custody: &str,
    record: &OnlineKeyRecord,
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

fn other_deployment(stored: &str) -> AirgapCliError {
    refused(format!(
        "this server is deployment `{stored}`; drop --deployment-id or pass `{stored}`"
    ))
}

pub(crate) fn refused(detail: String) -> AirgapCliError {
    AirgapCliError::OnlineKeys(detail)
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}
