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
        let mut merged_written = false;
        for _ in 0..MAX_CAS_RETRIES {
            let existing = self
                .kv
                .get::<Vec<TrustedKeyInfo>>(OPERATOR_DEPLOYMENT_KEYS, org.as_str())
                .map_err(kv_error)?;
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
                Err(err) => return Err(kv_error(err)),
            }
        }
        if !merged_written {
            return Err(kv_error(KvError::Mismatch { current: None }));
        }
        for key in keys {
            self.put_org_owner_checked(
                &deployment_key_org_key(&key.key_id),
                org,
                "Deployment signing key belongs to another organisation.",
            )?;
        }
        Ok(())
    }

    fn put_org_owner_checked(
        &self,
        index_key: &str,
        org: &OrgId,
        conflict_msg: &str,
    ) -> Result<(), CodedError> {
        let org_str = org.as_str().to_owned();
        match self.kv.put(
            OPERATOR_ORG_DEPLOYMENTS,
            index_key,
            Expect::Absent,
            &org_str,
        ) {
            Ok(_) => Ok(()),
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
                Ok(())
            }
            Err(err) => Err(kv_error(err)),
        }
    }

    pub(crate) fn remove_deployment_keys(&self, org: &OrgId) -> Result<(), CodedError> {
        if let Some(stored) = self
            .kv
            .get::<Vec<TrustedKeyInfo>>(OPERATOR_DEPLOYMENT_KEYS, org.as_str())
            .map_err(kv_error)?
        {
            for key in stored.value {
                self.kv
                    .delete(
                        OPERATOR_ORG_DEPLOYMENTS,
                        &deployment_key_org_key(&key.key_id),
                    )
                    .map_err(kv_error)?;
            }
        }
        if let Some(dep) = self
            .kv
            .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &org_deployment_key(org))
            .map_err(kv_error)?
        {
            self.kv
                .delete(OPERATOR_ORG_DEPLOYMENTS, &deployment_org_key(&dep.value))
                .map_err(kv_error)?;
            self.kv
                .delete(OPERATOR_ORG_DEPLOYMENTS, &org_deployment_key(org))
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
        match self.kv.put(
            OPERATOR_ORG_DEPLOYMENTS,
            &org_key,
            Expect::Absent,
            &proposed,
        ) {
            Ok(_) => {
                self.put_org_owner_checked(
                    &deployment_org_key(&proposed),
                    org,
                    "Deployment ID belongs to another organisation.",
                )?;
                Ok(proposed)
            }
            Err(KvError::Mismatch { .. }) => {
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
            Err(err) => Err(kv_error(err)),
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
