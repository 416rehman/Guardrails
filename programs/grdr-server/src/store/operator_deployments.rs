// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Operator-plane deployment routing indexes for multi-replica verification (`D-70`).

use std::path::Path;

use grdr_crypto::sha256_hex;
use grdr_model::{CodedError, TrustedKeyInfo};
use grdr_ports::OrgId;
use grdr_ports::operator_namespaces::{OPERATOR_DEPLOYMENT_KEYS, OPERATOR_ORG_DEPLOYMENTS};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::kv::{Expect, KvError};
use super::operator_state::{OperatorPlaneState, kv_error};
use super::organisation::OrganisationState;

const MAX_CAS_RETRIES: usize = 32;

#[derive(Clone, Serialize, Deserialize)]
struct DeviceCodeRoute {
    org: String,
    expires_at: i64,
}

#[derive(Clone, Serialize, Deserialize)]
struct EnrolledDeviceRoute {
    org: String,
    key: TrustedKeyInfo,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EnrolledDeviceRef {
    dep_id: String,
    device_id: String,
}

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
        let org_str = org.as_str().to_owned();
        for key in keys {
            self.kv
                .put(
                    OPERATOR_ORG_DEPLOYMENTS,
                    &deployment_key_org_key(&key.key_id),
                    Expect::Any,
                    &org_str,
                )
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
        self.clear_org_index::<String>(&org_tokens_key(org), |hash| token_org_key(hash))?;
        self.clear_org_index::<String>(&org_device_codes_key(org), |hash| {
            device_code_org_key(hash)
        })?;
        self.clear_org_index::<EnrolledDeviceRef>(&org_devices_key(org), |entry| {
            enrolled_device_key(&entry.dep_id, &entry.device_id)
        })?;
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
        let org_str = org.as_str().to_owned();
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
            self.kv
                .put(
                    OPERATOR_ORG_DEPLOYMENTS,
                    &deployment_org_key(&existing.value),
                    Expect::Any,
                    &org_str,
                )
                .map_err(kv_error)?;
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
                self.kv
                    .put(
                        OPERATOR_ORG_DEPLOYMENTS,
                        &deployment_org_key(&proposed),
                        Expect::Any,
                        &org_str,
                    )
                    .map_err(kv_error)?;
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
                self.kv
                    .put(
                        OPERATOR_ORG_DEPLOYMENTS,
                        &deployment_org_key(&winner),
                        Expect::Any,
                        &org_str,
                    )
                    .map_err(kv_error)?;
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

    pub(crate) fn register_enrolment_token(
        &self,
        org: &OrgId,
        token_hash: &str,
    ) -> Result<(), CodedError> {
        let org_str = org.as_str().to_owned();
        let tok_key = token_org_key(token_hash);
        match self
            .kv
            .put(OPERATOR_ORG_DEPLOYMENTS, &tok_key, Expect::Absent, &org_str)
        {
            Ok(_) => {}
            Err(KvError::Mismatch { .. }) => {
                let current = self
                    .kv
                    .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &tok_key)
                    .map_err(kv_error)?;
                if current.as_ref().map(|entry| entry.value.as_str()) != Some(org.as_str()) {
                    return Err(CodedError::new(
                        grdr_model::error::CODE_CONFLICT,
                        "Deployment token hash belongs to another organisation.",
                        "Generate a fresh deployment key.",
                    ));
                }
            }
            Err(err) => return Err(kv_error(err)),
        }
        self.update_org_index(&org_tokens_key(org), |items: &mut Vec<String>| {
            if !items.iter().any(|existing| existing == token_hash) {
                items.push(token_hash.to_owned());
            }
        })
    }

    pub(crate) fn unregister_enrolment_token(
        &self,
        org: &OrgId,
        token_hash: &str,
    ) -> Result<(), CodedError> {
        let tok_key = token_org_key(token_hash);
        if let Some(existing) = self
            .kv
            .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &tok_key)
            .map_err(kv_error)?
            && existing.value == org.as_str()
        {
            self.kv
                .delete(OPERATOR_ORG_DEPLOYMENTS, &tok_key)
                .map_err(kv_error)?;
        }
        self.update_org_index(&org_tokens_key(org), |items: &mut Vec<String>| {
            items.retain(|existing| existing != token_hash);
        })
    }

    pub(crate) fn enrolment_token_organisation(
        &self,
        token: &str,
    ) -> Result<Option<OrgId>, CodedError> {
        let hash = sha256_hex(token.as_bytes());
        let Some(stored) = self
            .kv
            .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &token_org_key(&hash))
            .map_err(kv_error)?
        else {
            return Ok(None);
        };
        Ok(OrgId::new(stored.value).ok())
    }

    pub(crate) fn register_device_code(
        &self,
        org: &OrgId,
        code: &str,
        expires_at: i64,
    ) -> Result<(), CodedError> {
        let hash = sha256_hex(code.as_bytes());
        let route = DeviceCodeRoute {
            org: org.as_str().to_owned(),
            expires_at,
        };
        self.kv
            .put(
                OPERATOR_ORG_DEPLOYMENTS,
                &device_code_org_key(&hash),
                Expect::Absent,
                &route,
            )
            .map_err(kv_error)?;
        self.update_org_index(&org_device_codes_key(org), |items: &mut Vec<String>| {
            if !items.iter().any(|existing| existing == &hash) {
                items.push(hash.clone());
            }
        })
    }

    pub(crate) fn unregister_device_code(&self, org: &OrgId, code: &str) -> Result<(), CodedError> {
        let hash = sha256_hex(code.as_bytes());
        self.kv
            .delete(OPERATOR_ORG_DEPLOYMENTS, &device_code_org_key(&hash))
            .map_err(kv_error)?;
        self.update_org_index(&org_device_codes_key(org), |items: &mut Vec<String>| {
            items.retain(|existing| existing != &hash);
        })
    }

    pub(crate) fn device_code_organisation(
        &self,
        code: &str,
        dep_id: &str,
        now_sec: i64,
    ) -> Result<Option<OrgId>, CodedError> {
        let hash = sha256_hex(code.as_bytes());
        let Some(stored) = self
            .kv
            .get::<DeviceCodeRoute>(OPERATOR_ORG_DEPLOYMENTS, &device_code_org_key(&hash))
            .map_err(kv_error)?
        else {
            return Ok(None);
        };
        if stored.value.expires_at <= now_sec {
            return Ok(None);
        }
        let Ok(org) = OrgId::new(stored.value.org) else {
            return Ok(None);
        };
        if self.deployment_organisation(dep_id)?.as_ref() != Some(&org) {
            return Ok(None);
        }
        Ok(Some(org))
    }

    pub(crate) fn register_enrolled_device(
        &self,
        dep_id: &str,
        org: &OrgId,
        device_id: &str,
        key: &TrustedKeyInfo,
    ) -> Result<(), CodedError> {
        let route = EnrolledDeviceRoute {
            org: org.as_str().to_owned(),
            key: key.clone(),
        };
        self.kv
            .put(
                OPERATOR_ORG_DEPLOYMENTS,
                &enrolled_device_key(dep_id, device_id),
                Expect::Any,
                &route,
            )
            .map_err(kv_error)?;
        let entry = EnrolledDeviceRef {
            dep_id: dep_id.to_owned(),
            device_id: device_id.to_owned(),
        };
        self.update_org_index(
            &org_devices_key(org),
            |items: &mut Vec<EnrolledDeviceRef>| {
                if !items.iter().any(|existing| existing == &entry) {
                    items.push(entry.clone());
                }
            },
        )
    }

    pub(crate) fn unregister_enrolled_device(
        &self,
        dep_id: &str,
        org: &OrgId,
        device_id: &str,
    ) -> Result<(), CodedError> {
        let dev_key = enrolled_device_key(dep_id, device_id);
        if let Some(existing) = self
            .kv
            .get::<EnrolledDeviceRoute>(OPERATOR_ORG_DEPLOYMENTS, &dev_key)
            .map_err(kv_error)?
            && existing.value.org == org.as_str()
        {
            self.kv
                .delete(OPERATOR_ORG_DEPLOYMENTS, &dev_key)
                .map_err(kv_error)?;
        }
        self.update_org_index(
            &org_devices_key(org),
            |items: &mut Vec<EnrolledDeviceRef>| {
                items.retain(|existing| {
                    !(existing.dep_id == dep_id && existing.device_id == device_id)
                });
            },
        )
    }

    pub(crate) fn enrolled_device_organisation(
        &self,
        dep_id: &str,
        device_id: &str,
    ) -> Result<Option<(OrgId, TrustedKeyInfo)>, CodedError> {
        let Some(stored) = self
            .kv
            .get::<EnrolledDeviceRoute>(
                OPERATOR_ORG_DEPLOYMENTS,
                &enrolled_device_key(dep_id, device_id),
            )
            .map_err(kv_error)?
        else {
            return Ok(None);
        };
        let Ok(org) = OrgId::new(stored.value.org) else {
            return Ok(None);
        };
        if self.deployment_organisation(dep_id)?.as_ref() != Some(&org) {
            return Ok(None);
        }
        Ok(Some((org, stored.value.key)))
    }

    fn update_org_index<T>(
        &self,
        index_key: &str,
        mut mutate: impl FnMut(&mut Vec<T>),
    ) -> Result<(), CodedError>
    where
        T: Serialize + DeserializeOwned,
    {
        for _ in 0..MAX_CAS_RETRIES {
            let existing = self
                .kv
                .get::<Vec<T>>(OPERATOR_ORG_DEPLOYMENTS, index_key)
                .map_err(kv_error)?;
            let expect = match &existing {
                Some(entry) => Expect::Version(entry.version),
                None => Expect::Absent,
            };
            let mut items = existing.map(|entry| entry.value).unwrap_or_default();
            mutate(&mut items);
            match self
                .kv
                .put(OPERATOR_ORG_DEPLOYMENTS, index_key, expect, &items)
            {
                Ok(_) => return Ok(()),
                Err(KvError::Mismatch { .. }) => continue,
                Err(err) => return Err(kv_error(err)),
            }
        }
        Err(kv_error(KvError::Mismatch { current: None }))
    }

    fn clear_org_index<T>(
        &self,
        index_key: &str,
        map_key: impl Fn(&T) -> String,
    ) -> Result<(), CodedError>
    where
        T: DeserializeOwned,
    {
        if let Some(entries) = self
            .kv
            .get::<Vec<T>>(OPERATOR_ORG_DEPLOYMENTS, index_key)
            .map_err(kv_error)?
        {
            for item in &entries.value {
                self.kv
                    .delete(OPERATOR_ORG_DEPLOYMENTS, &map_key(item))
                    .map_err(kv_error)?;
            }
        }
        self.kv
            .delete(OPERATOR_ORG_DEPLOYMENTS, index_key)
            .map_err(kv_error)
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

fn token_org_key(token_hash: &str) -> String {
    format!("tok/{token_hash}")
}

fn org_tokens_key(org: &OrgId) -> String {
    format!("org_toks/{}", org.as_str())
}

fn device_code_org_key(code_hash: &str) -> String {
    format!("dvc_hash/{code_hash}")
}

fn org_device_codes_key(org: &OrgId) -> String {
    format!("org_dvcs/{}", org.as_str())
}

fn enrolled_device_key(dep_id: &str, device_id: &str) -> String {
    format!("dev_pk/{dep_id}/{device_id}")
}

fn org_devices_key(org: &OrgId) -> String {
    format!("org_devs/{}", org.as_str())
}
