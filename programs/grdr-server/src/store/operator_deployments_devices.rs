// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Per-organisation enrolment token, device code, and enrolled device routing indexes (`D-70`).

use grdr_crypto::sha256_hex;
use grdr_model::{CodedError, TrustedKeyInfo};
use grdr_ports::OrgId;
use grdr_ports::operator_namespaces::OPERATOR_ORG_DEPLOYMENTS;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::MAX_CAS_RETRIES;
use crate::store::kv::{Expect, KvError};
use crate::store::operator_state::{OperatorPlaneState, kv_error};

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
struct KeyTokenRef {
    key_id: String,
    token_hash: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EnrolledDeviceRef {
    dep_id: String,
    device_id: String,
}

impl OperatorPlaneState {
    pub(super) fn clear_org_device_routes(&self, org: &OrgId) -> Result<(), CodedError> {
        let idx_key = org_tokens_key(org);
        if let Some(entries) = self
            .kv
            .get::<Vec<KeyTokenRef>>(OPERATOR_ORG_DEPLOYMENTS, &idx_key)
            .map_err(kv_error)?
        {
            for item in &entries.value {
                self.kv
                    .delete(OPERATOR_ORG_DEPLOYMENTS, &token_org_key(&item.token_hash))
                    .map_err(kv_error)?;
                self.kv
                    .delete(OPERATOR_ORG_DEPLOYMENTS, &key_token_key(org, &item.key_id))
                    .map_err(kv_error)?;
            }
        }
        self.kv
            .delete(OPERATOR_ORG_DEPLOYMENTS, &idx_key)
            .map_err(kv_error)?;
        self.clear_org_index::<String>(&org_device_codes_key(org), |hash| {
            device_code_org_key(hash)
        })?;
        self.clear_org_index::<EnrolledDeviceRef>(&org_devices_key(org), |entry| {
            enrolled_device_key(&entry.dep_id, &entry.device_id)
        })
    }

    fn store_enrolment_token_route(
        &self,
        org: &OrgId,
        token_hash: &str,
    ) -> Result<bool, CodedError> {
        let org_str = org.as_str().to_owned();
        let tok_key = token_org_key(token_hash);
        match self
            .kv
            .put(OPERATOR_ORG_DEPLOYMENTS, &tok_key, Expect::Absent, &org_str)
        {
            Ok(_) => Ok(true),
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
                Ok(false)
            }
            Err(err) => Err(kv_error(err)),
        }
    }

    fn cleanup_enrolment_token_route(
        &self,
        org: &OrgId,
        token_hash: &str,
        created_tok: bool,
        key_id: &str,
    ) -> Option<String> {
        let mut failures = Vec::new();
        if let Err(err) = self
            .kv
            .delete(OPERATOR_ORG_DEPLOYMENTS, &key_token_key(org, key_id))
        {
            failures.push(format!("key_tok cleanup failed: {}", kv_error(err).message));
        }
        if created_tok {
            let tok_key = token_org_key(token_hash);
            match self.kv.get::<String>(OPERATOR_ORG_DEPLOYMENTS, &tok_key) {
                Ok(Some(existing)) if existing.value == org.as_str() => {
                    if let Err(err) = self.kv.delete(OPERATOR_ORG_DEPLOYMENTS, &tok_key) {
                        failures.push(format!("tok cleanup failed: {}", kv_error(err).message));
                    }
                }
                Ok(_) => {}
                Err(err) => failures.push(format!("tok lookup failed: {}", kv_error(err).message)),
            }
        }
        (!failures.is_empty()).then(|| failures.join("; "))
    }

    pub(crate) fn register_enrolment_token(
        &self,
        org: &OrgId,
        key_id: &str,
        token: &str,
    ) -> Result<(), CodedError> {
        let token_hash = sha256_hex(token.as_bytes());
        let created_tok = self.store_enrolment_token_route(org, &token_hash)?;
        let entry = KeyTokenRef {
            key_id: key_id.to_owned(),
            token_hash: token_hash.clone(),
        };
        let step = self
            .kv
            .put(
                OPERATOR_ORG_DEPLOYMENTS,
                &key_token_key(org, key_id),
                Expect::Any,
                &token_hash,
            )
            .map_err(kv_error)
            .and_then(|_| {
                self.update_org_index(&org_tokens_key(org), |items: &mut Vec<KeyTokenRef>| {
                    items.retain(|existing| existing.key_id != entry.key_id);
                    items.push(entry.clone());
                })
            });
        if let Err(err) = step {
            let cleanup = self.cleanup_enrolment_token_route(org, &token_hash, created_tok, key_id);
            return Err(with_cleanup_note(err, cleanup));
        }
        Ok(())
    }

    pub(crate) fn unregister_enrolment_token(
        &self,
        org: &OrgId,
        key_id: &str,
    ) -> Result<(), CodedError> {
        let Some(stored) = self
            .kv
            .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &key_token_key(org, key_id))
            .map_err(kv_error)?
        else {
            return Ok(());
        };
        let tok_key = token_org_key(&stored.value);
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
        Ok(())
    }

    pub(crate) fn reactivate_enrolment_token(
        &self,
        org: &OrgId,
        key_id: &str,
    ) -> Result<(), CodedError> {
        let Some(stored) = self
            .kv
            .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &key_token_key(org, key_id))
            .map_err(kv_error)?
        else {
            return Ok(());
        };
        self.store_enrolment_token_route(org, &stored.value)
            .map(drop)
    }

    pub(crate) fn remove_enrolment_token(
        &self,
        org: &OrgId,
        key_id: &str,
    ) -> Result<(), CodedError> {
        self.unregister_enrolment_token(org, key_id)?;
        self.kv
            .delete(OPERATOR_ORG_DEPLOYMENTS, &key_token_key(org, key_id))
            .map_err(kv_error)?;
        self.update_org_index(&org_tokens_key(org), |items: &mut Vec<KeyTokenRef>| {
            items.retain(|existing| existing.key_id != key_id);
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
        let dev_key = enrolled_device_key(dep_id, device_id);
        let mut stored = false;
        for _ in 0..MAX_CAS_RETRIES {
            let existing = self
                .kv
                .get::<EnrolledDeviceRoute>(OPERATOR_ORG_DEPLOYMENTS, &dev_key)
                .map_err(kv_error)?;
            let expect = match existing {
                Some(entry) if entry.value.org != org.as_str() => {
                    return Err(CodedError::new(
                        grdr_model::error::CODE_CONFLICT,
                        "Enrolled device route belongs to another organisation.",
                        "Enrol the device with a key from its own organisation.",
                    ));
                }
                Some(entry) => Expect::Version(entry.version),
                None => Expect::Absent,
            };
            match self
                .kv
                .put(OPERATOR_ORG_DEPLOYMENTS, &dev_key, expect, &route)
            {
                Ok(_) => {
                    stored = true;
                    break;
                }
                Err(KvError::Mismatch { .. }) => continue,
                Err(err) => return Err(kv_error(err)),
            }
        }
        if !stored {
            return Err(kv_error(KvError::Mismatch { current: None }));
        }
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

fn with_cleanup_note(err: CodedError, cleanup: Option<String>) -> CodedError {
    match cleanup {
        Some(detail) => {
            tracing::error!(code = %err.code, detail, "enrolment token route cleanup failed");
            CodedError::new(
                err.code,
                format!("{} Cleanup also failed ({detail}).", err.message),
                err.next_step,
            )
        }
        None => err,
    }
}

fn token_org_key(token_hash: &str) -> String {
    format!("tok/{token_hash}")
}

fn key_token_key(org: &OrgId, key_id: &str) -> String {
    format!("key_tok/{}/{key_id}", org.as_str())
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
