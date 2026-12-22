// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Operator-plane deployment routing indexes for multi-replica verification (`D-70`).

#[path = "operator_deployments_devices.rs"]
mod devices;

use std::path::Path;

use grdr_model::{CodedError, TrustedKeyInfo};
use grdr_ports::OrgId;
use grdr_ports::operator_namespaces::{OPERATOR_DEPLOYMENT_KEYS, OPERATOR_ORG_DEPLOYMENTS};

use super::kv::{Expect, KvError};
use super::operator_state::{OperatorPlaneState, kv_error};
use super::organisation::OrganisationState;

const MAX_CAS_RETRIES: usize = 32;

impl OperatorPlaneState {
    pub(crate) fn register_deployment_keys(
        &self,
        org: &OrgId,
        keys: &[TrustedKeyInfo],
    ) -> Result<(), CodedError> {
        let mut claimed = Vec::new();
        for key in keys {
            let index_key = deployment_key_org_key(&key.key_id);
            match self.put_org_owner_checked(
                &index_key,
                org,
                "Deployment signing key belongs to another organisation.",
            ) {
                Ok(Some(version)) => claimed.push((index_key, version)),
                Ok(None) => {}
                Err(err) => {
                    self.rollback_claimed_owners(&claimed);
                    return Err(err);
                }
            }
        }
        let mut merged_written = false;
        for _ in 0..MAX_CAS_RETRIES {
            let existing = match self
                .kv
                .get::<Vec<TrustedKeyInfo>>(OPERATOR_DEPLOYMENT_KEYS, org.as_str())
                .map_err(kv_error)
            {
                Ok(existing) => existing,
                Err(err) => {
                    self.rollback_claimed_owners(&claimed);
                    return Err(err);
                }
            };
            let expect = match &existing {
                Some(entry) => Expect::Version(entry.version),
                None => Expect::Absent,
            };
            let mut merged = existing.map(|entry| entry.value).unwrap_or_default();
            for key in keys {
                if let Some(slot) = merged.iter_mut().find(|cur| cur.key_id == key.key_id) {
                    *slot = key.clone();
                } else {
                    merged.push(key.clone());
                }
            }
            match self
                .kv
                .put(OPERATOR_DEPLOYMENT_KEYS, org.as_str(), expect, &merged)
            {
                Ok(_) => {
                    merged_written = true;
                    break;
                }
                Err(KvError::Mismatch { .. }) => continue,
                Err(err) => {
                    self.rollback_claimed_owners(&claimed);
                    return Err(kv_error(err));
                }
            }
        }
        if !merged_written {
            self.rollback_claimed_owners(&claimed);
            return Err(kv_error(KvError::Mismatch { current: None }));
        }
        Ok(())
    }

    /// Claims `index_key` for `org` if absent, returning `Some(version)` when newly inserted so
    /// callers can roll it back, or `None` when `org` already owns it.
    fn put_org_owner_checked(
        &self,
        index_key: &str,
        org: &OrgId,
        conflict_msg: &str,
    ) -> Result<Option<u64>, CodedError> {
        let org_str = org.as_str().to_owned();
        match self.kv.put(
            OPERATOR_ORG_DEPLOYMENTS,
            index_key,
            Expect::Absent,
            &org_str,
        ) {
            Ok(version) => Ok(Some(version)),
            Err(KvError::Mismatch { .. }) => {
                let current = self
                    .kv
                    .get::<String>(OPERATOR_ORG_DEPLOYMENTS, index_key)
                    .map_err(kv_error)?;
                if current.as_ref().map(|entry| entry.value.as_str()) != Some(org.as_str()) {
                    return Err(CodedError::new(
                        grdr_model::error::CODE_CONFLICT,
                        conflict_msg,
                        "Use a unique deployment identity per organisation.",
                    ));
                }
                Ok(None)
            }
            Err(err) => Err(kv_error(err)),
        }
    }

    fn rollback_claimed_owners(&self, claimed: &[(String, u64)]) {
        for (index_key, version) in claimed {
            if let Err(err) =
                self.kv
                    .delete_if_version(OPERATOR_ORG_DEPLOYMENTS, index_key, *version)
            {
                tracing::warn!(
                    key = %index_key,
                    "Failed rolling back claimed deployment routing owner: {err:?}"
                );
            }
        }
    }

    fn delete_owned_key(&self, index_key: &str, org: &OrgId) -> Result<(), CodedError> {
        let Some(existing) = self
            .kv
            .get::<String>(OPERATOR_ORG_DEPLOYMENTS, index_key)
            .map_err(kv_error)?
        else {
            return Ok(());
        };
        if existing.value == org.as_str() {
            self.kv
                .delete_if_version(OPERATOR_ORG_DEPLOYMENTS, index_key, existing.version)
                .map_err(kv_error)?;
        }
        Ok(())
    }

    pub(crate) fn remove_deployment_keys(&self, org: &OrgId) -> Result<(), CodedError> {
        if let Some(stored) = self
            .kv
            .get::<Vec<TrustedKeyInfo>>(OPERATOR_DEPLOYMENT_KEYS, org.as_str())
            .map_err(kv_error)?
        {
            for key in stored.value {
                self.delete_owned_key(&deployment_key_org_key(&key.key_id), org)?;
            }
        }
        if let Some(dep) = self
            .kv
            .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &org_deployment_key(org))
            .map_err(kv_error)?
        {
            self.delete_owned_key(&deployment_org_key(&dep.value), org)?;
            self.kv
                .delete_if_version(
                    OPERATOR_ORG_DEPLOYMENTS,
                    &org_deployment_key(org),
                    dep.version,
                )
                .map_err(kv_error)?;
        }
        self.clear_org_device_routes(org)?;
        self.kv
            .delete(OPERATOR_DEPLOYMENT_KEYS, org.as_str())
            .map_err(kv_error)
    }

    pub(crate) fn ensure_organisation_deployment_id(
        &self,
        org: &OrgId,
        local_dir: Option<&Path>,
    ) -> Result<String, CodedError> {
        let org_key = org_deployment_key(org);
        if let Some(existing) = self
            .kv
            .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &org_key)
            .map_err(kv_error)?
        {
            if let Some(dir) = local_dir {
                let path = dir.join(grdr_server_config::state_layout::DEPLOYMENT_ID_FILE);
                if std::fs::read_to_string(&path)
                    .ok()
                    .map(|s| s.trim().to_owned())
                    != Some(existing.value.clone())
                {
                    crate::fleet_reply::write_deployment_id(dir, &existing.value)?;
                }
            }
            self.put_org_owner_checked(
                &deployment_org_key(&existing.value),
                org,
                "Deployment ID belongs to another organisation.",
            )?;
            return Ok(existing.value);
        }
        let proposed = crate::fleet_reply::load_or_create_deployment_id(
            local_dir,
            self.limits.server.keys.max_deployment_id_bytes,
        )?;
        let dep_key = deployment_org_key(&proposed);
        let claimed = self
            .put_org_owner_checked(
                &dep_key,
                org,
                "Deployment ID belongs to another organisation.",
            )?
            .map(|version| (dep_key, version));
        match self.kv.put(
            OPERATOR_ORG_DEPLOYMENTS,
            &org_key,
            Expect::Absent,
            &proposed,
        ) {
            Ok(_) => Ok(proposed),
            Err(KvError::Mismatch { .. }) => {
                if let Some(entry) = claimed {
                    self.rollback_claimed_owners(&[entry]);
                }
                let winner = self
                    .kv
                    .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &org_key)
                    .map_err(kv_error)?
                    .ok_or_else(|| kv_error(KvError::Mismatch { current: None }))?
                    .value;
                if let Some(dir) = local_dir
                    && winner != proposed
                {
                    crate::fleet_reply::write_deployment_id(dir, &winner)?;
                }
                self.put_org_owner_checked(
                    &deployment_org_key(&winner),
                    org,
                    "Deployment ID belongs to another organisation.",
                )?;
                Ok(winner)
            }
            Err(err) => {
                if let Some(entry) = claimed {
                    self.rollback_claimed_owners(&[entry]);
                }
                Err(kv_error(err))
            }
        }
    }

    pub(crate) fn deployment_organisation(
        &self,
        deployment_id: &str,
    ) -> Result<Option<OrgId>, CodedError> {
        let Some(stored) = self
            .kv
            .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &deployment_org_key(deployment_id))
            .map_err(kv_error)?
        else {
            return Ok(None);
        };
        Ok(OrgId::new(stored.value).ok())
    }

    pub(crate) fn deployment_key_organisation(
        &self,
        key_id: &str,
    ) -> Result<Option<(OrgId, TrustedKeyInfo)>, CodedError> {
        let Some(org_entry) = self
            .kv
            .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &deployment_key_org_key(key_id))
            .map_err(kv_error)?
        else {
            return Ok(None);
        };
        let Ok(org) = OrgId::new(org_entry.value) else {
            return Ok(None);
        };
        let Some(keys) = self
            .kv
            .get::<Vec<TrustedKeyInfo>>(OPERATOR_DEPLOYMENT_KEYS, org.as_str())
            .map_err(kv_error)?
        else {
            return Ok(None);
        };
        Ok(keys
            .value
            .into_iter()
            .find(|key| key.key_id == key_id)
            .map(|key| (org, key)))
    }

    pub(crate) fn list_deployment_keys(&self) -> Result<Vec<TrustedKeyInfo>, CodedError> {
        let mut keys = Vec::new();
        for org in self.organisation_directory.list()? {
            if org.state == OrganisationState::Deleted {
                continue;
            }
            let stored = self
                .kv
                .get::<Vec<TrustedKeyInfo>>(OPERATOR_DEPLOYMENT_KEYS, org.id.as_str())
                .map_err(kv_error)?;
            for key in stored.map(|entry| entry.value).unwrap_or_default() {
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
        }
        Ok(keys)
    }
}

fn org_deployment_key(org: &OrgId) -> String {
    format!("org/{}", org.as_str())
}

fn deployment_org_key(deployment_id: &str) -> String {
    format!("dep/{deployment_id}")
}

fn deployment_key_org_key(key_id: &str) -> String {
    format!("kid/{key_id}")
}

#[cfg(test)]
mod tests {
    use grdr_model::{KeyPurpose, SigningKeypairExt as _};

    use super::*;
    use crate::store::organisation_tests::tenant;

    #[test]
    fn conflicting_key_or_dep_registration_and_attacker_removal_preserve_victim_routes() {
        let app = tenant("Victim Co", "acc_victim");
        let plane = &app.operator_plane;
        let victim = OrgId::new("org_victim").unwrap();
        let attacker = OrgId::new("org_attacker").unwrap();
        let victim_kp = grdr_crypto::SigningKeypair::generate().unwrap();
        let attacker_kp = grdr_crypto::SigningKeypair::generate().unwrap();
        let victim_key = victim_kp.public_info_for(&KeyPurpose::fleet_delegable());
        let attacker_key = attacker_kp.public_info_for(&KeyPurpose::fleet_delegable());

        plane
            .register_deployment_keys(&victim, std::slice::from_ref(&victim_key))
            .unwrap();
        let victim_dep = plane
            .ensure_organisation_deployment_id(&victim, None)
            .unwrap();

        // Attacker batch puts a new key before colliding on victim_key; the batch fails and rolls
        // back attacker_key without writing attacker's forward record.
        let err = plane
            .register_deployment_keys(&attacker, &[attacker_key.clone(), victim_key.clone()])
            .unwrap_err();
        assert_eq!(err.code, grdr_model::error::CODE_CONFLICT);
        assert!(
            plane
                .deployment_key_organisation(&attacker_key.key_id)
                .unwrap()
                .is_none()
        );
        assert!(
            plane
                .kv
                .get::<Vec<TrustedKeyInfo>>(OPERATOR_DEPLOYMENT_KEYS, attacker.as_str())
                .unwrap()
                .is_none()
        );

        // Even with a conflicting forward entry seeded, removing attacker must leave victim's
        // reverse kid:/dep: routes intact.
        plane
            .kv
            .put(
                OPERATOR_DEPLOYMENT_KEYS,
                attacker.as_str(),
                Expect::Absent,
                &vec![victim_key.clone()],
            )
            .unwrap();
        plane
            .kv
            .put(
                OPERATOR_ORG_DEPLOYMENTS,
                &org_deployment_key(&attacker),
                Expect::Absent,
                &victim_dep,
            )
            .unwrap();
        plane.remove_deployment_keys(&attacker).unwrap();

        assert_eq!(
            plane
                .deployment_key_organisation(&victim_key.key_id)
                .unwrap()
                .map(|(org, _)| org),
            Some(victim.clone())
        );
        assert_eq!(
            plane.deployment_organisation(&victim_dep).unwrap(),
            Some(victim)
        );
    }

    #[test]
    fn conflicting_deployment_id_does_not_overwrite_victim_or_store_attacker_forward_key() {
        let dir = std::env::temp_dir().join(format!("grdr-dep-conflict-{}", uuid::Uuid::now_v7()));
        let victim_dir = dir.join("victim");
        let attacker_dir = dir.join("attacker");
        std::fs::create_dir_all(&victim_dir).unwrap();
        std::fs::create_dir_all(&attacker_dir).unwrap();
        let app = tenant("Victim Dep", "acc_victim_dep");
        let plane = &app.operator_plane;
        let victim = OrgId::new("org_victim_dep").unwrap();
        let attacker = OrgId::new("org_attacker_dep").unwrap();
        let victim_dep = plane
            .ensure_organisation_deployment_id(&victim, Some(&victim_dir))
            .unwrap();
        std::fs::write(
            attacker_dir.join(grdr_server_config::state_layout::DEPLOYMENT_ID_FILE),
            &victim_dep,
        )
        .unwrap();

        let err = plane
            .ensure_organisation_deployment_id(&attacker, Some(&attacker_dir))
            .unwrap_err();
        assert_eq!(err.code, grdr_model::error::CODE_CONFLICT);
        assert_eq!(
            plane.deployment_organisation(&victim_dep).unwrap(),
            Some(victim)
        );
        assert!(
            plane
                .kv
                .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &org_deployment_key(&attacker))
                .unwrap()
                .is_none()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
