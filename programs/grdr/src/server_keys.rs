// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The deployment's online keys through the server's Keys back end: `keys init --ceremony
//! --phase place` creates them, `mirror vouch` and `airgap import` sign freshness statements with
//! the fleet key, and `keys rotate-root` starts a new root key version and rewraps the
//! deployment KEK under it. Everything lives in the server's identity directory, the same one
//! the server adopts its deployment id from.

use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use grdr_crypto::{KeyFileScope, read_verified_key_bytes};
use grdr_keys::{KeyBackendConfig, OnlineKeySet, open_existing_key_port, open_key_port};
use grdr_ports::ProfileKind;
use grdr_schema::limits::{ServerKeysLimits, load_embedded_limits};
use grdr_server_config::identity::{identity_dir, read_deployment_id};
use grdr_server_config::state_layout::{
    DEPLOYMENT_KEYS_FILE, DEPLOYMENT_KEYS_LOCK_FILE, ROOT_KEY_FILE,
};
use grdr_update::{
    DEPLOYMENT_ONLINE_ROLES, OnlineKeyContribution, TufRole, tuf_role_name, validate_deployment_id,
};
use serde::Serialize;

pub use crate::airgap::server_keys_store::KeyStore;

use crate::airgap::AirgapCliError;
use crate::airgap::CODE_ONLINE_KEYS;
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::{
    acquire_shared_dir_lock_file, is_regular_file_nofollow, read_bounded_regular,
};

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
    /// Rewrap `deployment-keys.json` under the back end's current root version without
    /// starting a new rotation.
    #[arg(long, default_value_t = false)]
    pub rewrap_only: bool,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RotateRootOutcome {
    pub backend: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_version: Option<u32>,
    pub deployment_keys_rewrapped: bool,
}

/// The public halves `place` exports for the root ceremony.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedKeys {
    pub deployment_id: String,
    pub keys: Vec<OnlineKeyContribution>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SetPresence {
    Optional,
    Required,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinPolicy {
    AllowUnpinned,
    RequirePinned,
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

    fn load_config(&self) -> Result<(PathBuf, KeyBackendConfig, ServerKeysLimits), AirgapCliError> {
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
        Ok((dir, config, keys_limits()?))
    }

    #[cfg(test)]
    pub(crate) fn open(&self) -> Result<KeyStore, AirgapCliError> {
        let (dir, config, limits) = self.load_config()?;
        let port = open_key_port(&config, &dir.join(ROOT_KEY_FILE), &limits)?;
        Ok(KeyStore::from_parts(dir, port, limits))
    }

    /// Validates `place` inputs and existing server state before creating `root.key` or locks.
    pub fn open_for_place(
        &self,
        ceremony_id: &str,
        requested: Option<&str>,
    ) -> Result<KeyStore, AirgapCliError> {
        check_ceremony_id(ceremony_id)?;
        if let Some(id) = requested {
            validate_deployment_id(id)?;
        }
        let (dir, config, limits) = self.load_config()?;
        let has_set = precheck_dir_before_open(
            &dir,
            &config,
            &limits,
            requested,
            self.keys_config.is_none(),
            SetPresence::Optional,
            PinPolicy::AllowUnpinned,
        )?;
        let root_file = dir.join(ROOT_KEY_FILE);
        let port = if has_set {
            open_existing_key_port(&config, &root_file, &limits)?
        } else {
            open_key_port(&config, &root_file, &limits)?
        };
        Ok(KeyStore::from_parts(dir, port, limits))
    }

    /// Opens an existing deployment key store for signing without creating a local root key.
    pub fn open_for_signing(&self) -> Result<KeyStore, AirgapCliError> {
        self.open_existing(SetPresence::Required)
    }

    /// Opens an existing Keys back end for `rotate-root` or `--rewrap-only`.
    pub fn open_for_rotate(&self, rewrap_only: bool) -> Result<KeyStore, AirgapCliError> {
        let presence = if rewrap_only {
            SetPresence::Required
        } else {
            SetPresence::Optional
        };
        self.open_existing(presence)
    }

    fn open_existing(&self, presence: SetPresence) -> Result<KeyStore, AirgapCliError> {
        let (dir, config, limits) = self.load_config()?;
        let _ = precheck_dir_before_open(
            &dir,
            &config,
            &limits,
            None,
            self.keys_config.is_none(),
            presence,
            PinPolicy::RequirePinned,
        )?;
        let port = open_existing_key_port(&config, &dir.join(ROOT_KEY_FILE), &limits)?;
        Ok(KeyStore::from_parts(dir, port, limits))
    }
}

pub fn rotate_root(args: &KeysRotateRootArgs) -> Result<RotateRootOutcome, AirgapCliError> {
    let store = args.keys.open_for_rotate(args.rewrap_only)?;
    if args.rewrap_only {
        store.rewrap_current()
    } else {
        store.rotate_root()
    }
}

pub(crate) fn check_ceremony_id(ceremony_id: &str) -> Result<(), AirgapCliError> {
    if ceremony_id.trim().is_empty() {
        return Err(AirgapCliError::InvalidInput(
            "`--ceremony-id` cannot be empty".into(),
        ));
    }
    Ok(())
}

fn precheck_dir_before_open(
    dir: &Path,
    config: &KeyBackendConfig,
    limits: &ServerKeysLimits,
    requested: Option<&str>,
    using_default_local: bool,
    presence: SetPresence,
    pin_policy: PinPolicy,
) -> Result<bool, AirgapCliError> {
    let stored = read_deployment_id(dir, limits.max_deployment_id_bytes)?;
    if let Some(ref id) = stored
        && requested.is_some_and(|r| r != id)
    {
        return Err(other_deployment(id));
    }
    let Some(set) = load_key_set_if_present(dir, limits)? else {
        return match presence {
            SetPresence::Required => Err(missing_online_keys(dir)),
            SetPresence::Optional => Ok(false),
        };
    };
    if pin_policy == PinPolicy::RequirePinned || stored.is_some() {
        check_pinned_in(dir, &set, stored.as_deref())?;
    }
    if requested.is_some_and(|r| r != set.deployment_id) {
        return Err(other_deployment(&set.deployment_id));
    }
    let roles = online_roles()?;
    let names = role_names(&roles);
    set.check_roles(&names)?;
    let configured = config.backend_kind();
    if set.kek.backend != configured {
        return Err(backend_mismatch(
            dir,
            set.kek.backend.as_str(),
            configured.as_str(),
            using_default_local,
        ));
    }
    Ok(true)
}

pub(crate) fn has_key_set_or_lock(dir: &Path) -> Result<bool, AirgapCliError> {
    let has_keys = is_regular_file_nofollow(&dir.join(DEPLOYMENT_KEYS_FILE))
        .map_err(|e| io_err(dir, &e.to_string()))?;
    if has_keys {
        return Ok(true);
    }
    is_regular_file_nofollow(&dir.join(DEPLOYMENT_KEYS_LOCK_FILE))
        .map_err(|e| io_err(dir, &e.to_string()))
}

pub(crate) fn load_key_set(
    dir: &Path,
    limits: &ServerKeysLimits,
) -> Result<Option<OnlineKeySet>, AirgapCliError> {
    let path = dir.join(DEPLOYMENT_KEYS_FILE);
    let max = usize::try_from(limits.max_deployment_key_set_bytes).unwrap_or(usize::MAX);
    let Some(raw) = read_verified_key_bytes(&path, max, KeyFileScope::User)
        .map_err(|e| io_err(&path, &e.to_string()))?
    else {
        return Ok(None);
    };
    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|e| refused(format!("`{}` is unreadable: {e}", path.display())))
}

pub(crate) fn load_key_set_if_present(
    dir: &Path,
    limits: &ServerKeysLimits,
) -> Result<Option<OnlineKeySet>, AirgapCliError> {
    let has_lock = is_regular_file_nofollow(&dir.join(DEPLOYMENT_KEYS_LOCK_FILE))
        .map_err(|e| io_err(dir, &e.to_string()))?;
    if has_lock {
        let _lock = acquire_shared_dir_lock_file(dir, DEPLOYMENT_KEYS_LOCK_FILE)
            .map_err(|e| io_err(dir, &e.to_string()))?;
        return load_key_set(dir, limits);
    }
    let has_keys = is_regular_file_nofollow(&dir.join(DEPLOYMENT_KEYS_FILE))
        .map_err(|e| io_err(dir, &e.to_string()))?;
    if !has_keys {
        return Ok(None);
    }
    load_key_set(dir, limits)
}

pub(crate) fn check_pinned_in(
    dir: &Path,
    set: &OnlineKeySet,
    pinned: Option<&str>,
) -> Result<(), AirgapCliError> {
    if pinned == Some(set.deployment_id.as_str()) {
        return Ok(());
    }
    Err(refused(format!(
        "the online keys in `{}` are for deployment `{}`, but the server pins `{}`",
        dir.display(),
        set.deployment_id,
        pinned.unwrap_or("none")
    )))
}

pub(crate) fn missing_online_keys(dir: &Path) -> AirgapCliError {
    refused(format!(
        "`{}` holds no online keys; run `grdr server keys init --ceremony --phase place`",
        dir.display()
    ))
}

pub(crate) fn backend_mismatch(
    dir: &Path,
    expected: &str,
    configured: &str,
    using_default_local: bool,
) -> AirgapCliError {
    if using_default_local {
        refused(format!(
            "the online keys in `{}` use the `{expected}` back end; pass --keys-config for that back end",
            dir.display()
        ))
    } else {
        refused(format!(
            "the online keys in `{}` use the `{expected}` back end, not `{configured}`",
            dir.display()
        ))
    }
}

pub(crate) fn role_names(roles: &[(TufRole, String)]) -> Vec<&str> {
    roles.iter().map(|(_, name)| name.as_str()).collect()
}

/// Each online role and the name it is written with.
pub(crate) fn online_roles() -> Result<Vec<(TufRole, String)>, AirgapCliError> {
    DEPLOYMENT_ONLINE_ROLES
        .iter()
        .map(|role| Ok((*role, tuf_role_name(*role)?)))
        .collect()
}

pub(crate) fn keys_limits() -> Result<ServerKeysLimits, AirgapCliError> {
    Ok(load_embedded_limits()
        .map_err(|e| refused(e.to_string()))?
        .server
        .keys)
}

pub(crate) fn other_deployment(stored: &str) -> AirgapCliError {
    refused(format!(
        "this server is deployment `{stored}`; drop --deployment-id or pass `{stored}`"
    ))
}

pub(crate) fn refused(detail: String) -> AirgapCliError {
    AirgapCliError::OnlineKeys(detail)
}

pub(crate) fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}
