// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! KeyStore operations over a deployment's identity directory: placing online keys, opening
//! signers with shared locking, rotating root keys, and recovering interrupted rewraps.

use std::path::PathBuf;
use std::sync::Arc;

use grdr_crypto::{
    KeyFileScope, SigningKeypair, write_private_key_bytes, write_private_key_bytes_no_clobber,
};
#[cfg(test)]
use grdr_keys::OnlineSigners;
use grdr_keys::{OnlineKeyRecord, OnlineKeySet};
use grdr_ports::{KeyError, KeyPort};
use grdr_schema::limits::ServerKeysLimits;
use grdr_server_config::identity::{
    adopt_or_create_deployment_id, new_deployment_id, read_deployment_id,
};
use grdr_server_config::state_layout::{
    DEPLOYMENT_ID_FILE, DEPLOYMENT_KEYS_FILE, DEPLOYMENT_KEYS_LOCK_FILE,
};
use grdr_update::{
    KeyCustody, OnlineKeyContribution, SignatureAlgorithm, TufRole, tuf_role_name,
    validate_deployment_id,
};
use jiff::Timestamp;

use crate::airgap::server_keys::{
    PinPolicy, PlacedKeys, RotateRootOutcome, backend_mismatch, check_ceremony_id, check_pinned_in,
    has_key_set_or_lock, load_key_set, load_key_set_if_present, missing_online_keys, online_roles,
    other_deployment, refused, role_names,
};
use crate::airgap::{AirgapCliError, io_err};
use crate::fs_safe::{StateDirLock, acquire_dir_lock_file, acquire_shared_dir_lock_file};

/// The configured Keys back end, opened over the server's identity directory.
pub struct KeyStore {
    dir: PathBuf,
    port: Arc<dyn KeyPort>,
    limits: ServerKeysLimits,
}

impl KeyStore {
    pub(crate) fn from_parts(
        dir: PathBuf,
        port: Arc<dyn KeyPort>,
        limits: ServerKeysLimits,
    ) -> Self {
        Self { dir, port, limits }
    }

    /// A store over `dir` with an already opened back end.
    #[cfg(test)]
    pub(crate) fn new(dir: PathBuf, port: Arc<dyn KeyPort>) -> Result<Self, AirgapCliError> {
        Ok(Self {
            dir,
            port,
            limits: crate::airgap::server_keys::keys_limits()?,
        })
    }

    fn keys_file(&self) -> PathBuf {
        self.dir.join(DEPLOYMENT_KEYS_FILE)
    }

    fn load(&self) -> Result<Option<OnlineKeySet>, AirgapCliError> {
        load_key_set(&self.dir, &self.limits)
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
            .map_err(|e| io_err(&self.dir, &e))
    }

    fn lock_deployment_keys_shared(&self) -> Result<StateDirLock, AirgapCliError> {
        acquire_shared_dir_lock_file(&self.dir, DEPLOYMENT_KEYS_LOCK_FILE)
            .map_err(|e| io_err(&self.dir, &e))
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
        Ok(self.place_tracking_created(ceremony_id, requested)?.0)
    }

    /// Same as [`Self::place`], also returning paths this call newly created under the placement
    /// lock (never lock files) so callers can roll back without deleting a concurrent writer's
    /// keys.
    pub(crate) fn place_tracking_created(
        &self,
        ceremony_id: &str,
        requested: Option<&str>,
    ) -> Result<(PlacedKeys, Vec<PathBuf>), AirgapCliError> {
        check_ceremony_id(ceremony_id)?;
        if let Some(id) = requested {
            validate_deployment_id(id)?;
        }
        let roles = online_roles()?;
        let names = role_names(&roles);
        if let Some(stored) = self.stored_deployment_id()?
            && requested.is_some_and(|r| r != stored)
        {
            return Err(other_deployment(&stored));
        }
        if let Some(set) = load_key_set_if_present(&self.dir, &self.limits)? {
            self.check_existing_set_metadata(&set, requested, &names, PinPolicy::AllowUnpinned)?;
        }

        let _lock = self.lock_deployment_keys()?;
        if let Some(set) = self.load()? {
            let stored = self.check_existing_set_metadata(
                &set,
                requested,
                &names,
                PinPolicy::AllowUnpinned,
            )?;
            set.open(self.port.as_ref(), &names)?;
            if stored.is_none() {
                let adopted = self.adopt_deployment_id(&set.deployment_id)?;
                self.check_pinned(&set, Some(&adopted))?;
            }
            return Ok((self.export(&set, &roles, ceremony_id)?, Vec::new()));
        }
        let candidate = self.candidate_deployment_id(requested)?;
        let set = OnlineKeySet::place(self.port.as_ref(), &candidate, &names, Timestamp::now())?;
        let bytes = serde_json::to_vec_pretty(&set).map_err(|e| refused(e.to_string()))?;
        let id_path = self.dir.join(DEPLOYMENT_ID_FILE);
        let id_absent = matches!(
            std::fs::symlink_metadata(&id_path),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound
        );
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
        let mut created = vec![path];
        if id_absent {
            created.push(id_path);
        }
        Ok((self.export(&set, &roles, ceremony_id)?, created))
    }

    fn check_existing_set_metadata(
        &self,
        set: &OnlineKeySet,
        requested: Option<&str>,
        names: &[&str],
        pin_policy: PinPolicy,
    ) -> Result<Option<String>, AirgapCliError> {
        let stored = self.stored_deployment_id()?;
        if pin_policy == PinPolicy::RequirePinned || stored.is_some() {
            self.check_pinned(set, stored.as_deref())?;
        }
        if requested.is_some_and(|r| r != set.deployment_id) {
            return Err(other_deployment(&set.deployment_id));
        }
        if set.kek.backend != self.port.backend() {
            return Err(backend_mismatch(
                &self.dir,
                set.kek.backend.as_str(),
                self.port.backend().as_str(),
                false,
            ));
        }
        set.check_roles(names)?;
        Ok(stored)
    }

    fn export(
        &self,
        set: &OnlineKeySet,
        roles: &[(TufRole, String)],
        ceremony_id: &str,
    ) -> Result<PlacedKeys, AirgapCliError> {
        let names: Vec<&str> = roles.iter().map(|(_, name)| name.as_str()).collect();
        set.check_roles(&names)?;
        let custody = KeyCustody::Keys(self.port.backend());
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
    #[cfg(test)]
    pub fn open_signers(&self) -> Result<(String, OnlineSigners), AirgapCliError> {
        if !has_key_set_or_lock(&self.dir)? {
            return Err(missing_online_keys(&self.dir));
        }
        let _lock = self.lock_deployment_keys_shared()?;
        let set = self.load()?.ok_or_else(|| missing_online_keys(&self.dir))?;
        self.check_pinned(&set, self.stored_deployment_id()?.as_deref())?;
        let roles = online_roles()?;
        let names = role_names(&roles);
        let signers = set.open(self.port.as_ref(), &names)?;
        Ok((set.deployment_id, signers))
    }

    fn check_pinned(&self, set: &OnlineKeySet, pinned: Option<&str>) -> Result<(), AirgapCliError> {
        check_pinned_in(&self.dir, set, pinned)
    }

    /// The fleet key and the deployment id it signs for, opening only the `fleet` role.
    pub fn fleet_signer(&self) -> Result<(String, SigningKeypair), AirgapCliError> {
        if !has_key_set_or_lock(&self.dir)? {
            return Err(missing_online_keys(&self.dir));
        }
        let _lock = self.lock_deployment_keys_shared()?;
        let set = self.load()?.ok_or_else(|| missing_online_keys(&self.dir))?;
        self.check_pinned(&set, self.stored_deployment_id()?.as_deref())?;
        let fleet_role = tuf_role_name(TufRole::Fleet)?;
        let fleet = set.open_role(self.port.as_ref(), &fleet_role)?;
        Ok((set.deployment_id, fleet))
    }

    fn verify_loaded_set(&self, set: &OnlineKeySet, names: &[&str]) -> Result<(), AirgapCliError> {
        let pinned = self.stored_deployment_id()?;
        self.check_pinned(set, pinned.as_deref())?;
        set.open(self.port.as_ref(), names)?;
        Ok(())
    }

    fn write_rewrapped_set(&self, next: &OnlineKeySet) -> Result<(), AirgapCliError> {
        let bytes = serde_json::to_vec_pretty(next).map_err(|e| refused(e.to_string()))?;
        let path = self.keys_file();
        write_private_key_bytes(&path, &bytes, KeyFileScope::User, true)
            .map_err(|e| io_err(&path, &e.to_string()))
    }

    pub fn rotate_root(&self) -> Result<RotateRootOutcome, AirgapCliError> {
        let _lock = self.lock_deployment_keys()?;
        let roles = online_roles()?;
        let names = role_names(&roles);
        let pre_set = self.load()?;
        if let Some(ref set) = pre_set {
            self.verify_loaded_set(set, &names)?;
        }
        let root_version = self.port.rotate_root()?;
        let rewrapped = match pre_set {
            Some(set) => {
                let next = set
                    .rewrap_verified(self.port.as_ref(), &names)
                    .map_err(|e| with_rewrap_hint(e, root_version))?;
                self.write_rewrapped_set(&next)
                    .map_err(|e| with_rewrap_io_hint(e, root_version))?;
                true
            }
            None => false,
        };
        Ok(RotateRootOutcome {
            backend: self.port.backend().as_str().to_owned(),
            root_version: Some(root_version),
            deployment_keys_rewrapped: rewrapped,
        })
    }

    /// Rewraps `deployment-keys.json` under the back end's current root version without
    /// rotating the root key again.
    pub fn rewrap_current(&self) -> Result<RotateRootOutcome, AirgapCliError> {
        if !has_key_set_or_lock(&self.dir)? {
            return Err(missing_online_keys(&self.dir));
        }
        let _lock = self.lock_deployment_keys()?;
        let set = self.load()?.ok_or_else(|| missing_online_keys(&self.dir))?;
        self.check_pinned(&set, self.stored_deployment_id()?.as_deref())?;
        let roles = online_roles()?;
        let names = role_names(&roles);
        let next = set.rewrap_verified(self.port.as_ref(), &names)?;
        self.write_rewrapped_set(&next)?;
        Ok(RotateRootOutcome {
            backend: self.port.backend().as_str().to_owned(),
            root_version: None,
            deployment_keys_rewrapped: true,
        })
    }
}

pub(crate) fn with_rewrap_io_hint(err: AirgapCliError, root_version: u32) -> AirgapCliError {
    match err {
        AirgapCliError::Io {
            path,
            detail,
            denied,
        } => AirgapCliError::Io {
            path,
            detail: format!(
                "{detail}; root key is already at version {root_version}, run `grdr server keys rotate-root --rewrap-only` to finish"
            ),
            denied,
        },
        other => other,
    }
}

fn with_rewrap_hint(mut err: KeyError, root_version: u32) -> AirgapCliError {
    err.error.next_step = format!(
        "Root key rotated to version {root_version}, but rewrapping deployment-keys.json failed. {} Then run `grdr server keys rotate-root --rewrap-only` without rotating again.",
        err.error.next_step
    );
    AirgapCliError::Keys(err)
}

fn contribution(
    ceremony_id: &str,
    deployment_id: &str,
    role: TufRole,
    custody: KeyCustody,
    record: &OnlineKeyRecord,
) -> OnlineKeyContribution {
    OnlineKeyContribution {
        ceremony_id: ceremony_id.trim().to_owned(),
        deployment_id: deployment_id.to_owned(),
        role,
        custody,
        key_id: record.key_id.clone(),
        public_key_b64: record.public_key_b64.clone(),
        algorithm: SignatureAlgorithm::Ed25519,
    }
}
