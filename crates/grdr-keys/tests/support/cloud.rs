// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! In-process stand-ins for AWS KMS and Google Cloud KMS that answer as the services do: the
//! same exception names and `google.rpc` codes, ciphertext that carries its key version, and
//! a refusal once the key is disabled or scheduled for deletion.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use grdr_crypto::{AeadKey, open_token, seal_token};
use grdr_keys::{AwsKeyInfo, AwsKmsApi, CloudFault, GcpKeyInfo, GcpKmsApi};
use grdr_ports::SecretBytes;

pub const AWS_KEY_ARN: &str =
    "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
pub const GCP_KEY_NAME: &str = "projects/grdr-test/locations/global/keyRings/grdr/cryptoKeys/root";

pub struct AwsState {
    keys: Mutex<Vec<AeadKey>>,
    pub info: Mutex<AwsKeyInfo>,
    /// Every call answers this fault, as when credentials expire or the network drops.
    pub answer_all: Mutex<Option<CloudFault>>,
    pub ignore_context: bool,
}

/// AWS KMS with one symmetric key. Cloning shares the key, so a test can disable it under a
/// running back end.
#[derive(Clone)]
pub struct AwsKmsService(pub Arc<AwsState>);

impl AwsKmsService {
    pub fn new() -> Self {
        Self::with_context(false)
    }

    pub fn ignoring_context() -> Self {
        Self::with_context(true)
    }

    fn with_context(ignore_context: bool) -> Self {
        Self(Arc::new(AwsState {
            keys: Mutex::new(vec![AeadKey::generate().unwrap()]),
            info: Mutex::new(AwsKeyInfo {
                arn: AWS_KEY_ARN.into(),
                key_spec: "SYMMETRIC_DEFAULT".into(),
                key_usage: "ENCRYPT_DECRYPT".into(),
                key_state: "Enabled".into(),
            }),
            answer_all: Mutex::new(None),
            ignore_context,
        }))
    }

    pub fn set_state(&self, state: &str) {
        self.0.info.lock().unwrap().key_state = state.into();
    }

    pub fn answer_all(&self, fault: Option<CloudFault>) {
        *self.0.answer_all.lock().unwrap() = fault;
    }

    fn gate(&self, key_arn: &str) -> Result<(), CloudFault> {
        if let Some(fault) = self.0.answer_all.lock().unwrap().clone() {
            return Err(fault);
        }
        if key_arn != AWS_KEY_ARN {
            return Err(service("NotFoundException"));
        }
        match self.0.info.lock().unwrap().key_state.as_str() {
            "Enabled" => Ok(()),
            "Disabled" => Err(service("DisabledException")),
            _ => Err(service("KMSInvalidStateException")),
        }
    }

    fn aad(&self, context: &HashMap<String, String>) -> Vec<u8> {
        if self.0.ignore_context {
            return Vec::new();
        }
        let mut pairs: Vec<_> = context.iter().collect();
        pairs.sort();
        format!("{pairs:?}").into_bytes()
    }
}

impl AwsKmsApi for AwsKmsService {
    fn describe_key(&self, key_arn: &str) -> Result<AwsKeyInfo, CloudFault> {
        if let Some(fault) = self.0.answer_all.lock().unwrap().clone() {
            return Err(fault);
        }
        if key_arn != AWS_KEY_ARN {
            return Err(service("NotFoundException"));
        }
        Ok(self.0.info.lock().unwrap().clone())
    }

    fn encrypt(
        &self,
        key_arn: &str,
        encryption_context: &HashMap<String, String>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CloudFault> {
        self.gate(key_arn)?;
        let keys = self.0.keys.lock().unwrap();
        let token = seal_token(
            keys.last().unwrap(),
            "aws",
            &self.aad(encryption_context),
            plaintext,
        )
        .unwrap();
        Ok(format!("{}:{token}", keys.len()).into_bytes())
    }

    fn decrypt(
        &self,
        key_arn: &str,
        encryption_context: &HashMap<String, String>,
        ciphertext: &[u8],
    ) -> Result<SecretBytes, CloudFault> {
        self.gate(key_arn)?;
        let keys = self.0.keys.lock().unwrap();
        let invalid = || service("InvalidCiphertextException");
        let (version, token) = std::str::from_utf8(ciphertext)
            .ok()
            .and_then(|s| s.split_once(':'))
            .ok_or_else(invalid)?;
        let key = version
            .parse::<usize>()
            .ok()
            .and_then(|v| v.checked_sub(1))
            .and_then(|i| keys.get(i))
            .ok_or_else(invalid)?;
        open_token(key, "aws", &self.aad(encryption_context), token)
            .map(|plain| SecretBytes::new(plain.to_vec()))
            .map_err(|_| invalid())
    }

    fn rotate_key_on_demand(&self, key_arn: &str) -> Result<(), CloudFault> {
        self.gate(key_arn)?;
        self.0
            .keys
            .lock()
            .unwrap()
            .push(AeadKey::generate().unwrap());
        Ok(())
    }

    fn rotation_count(&self, key_arn: &str) -> Result<u32, CloudFault> {
        self.gate(key_arn)?;
        let versions = self.0.keys.lock().unwrap().len();
        Ok(u32::try_from(versions - 1).unwrap())
    }
}

pub struct GcpVersion {
    key: AeadKey,
    pub state: String,
}

pub struct GcpState {
    pub versions: Mutex<Vec<GcpVersion>>,
    /// Index into `versions` of the primary version.
    pub primary: Mutex<usize>,
    pub purpose: Mutex<String>,
    pub algorithm: Mutex<String>,
    pub answer_all: Mutex<Option<CloudFault>>,
    pub ignore_aad: bool,
}

/// Cloud KMS with one symmetric crypto key. Cloning shares the key.
#[derive(Clone)]
pub struct CloudKmsService(pub Arc<GcpState>);

impl CloudKmsService {
    pub fn new() -> Self {
        Self::with_aad(false)
    }

    pub fn ignoring_aad() -> Self {
        Self::with_aad(true)
    }

    fn with_aad(ignore_aad: bool) -> Self {
        Self(Arc::new(GcpState {
            versions: Mutex::new(vec![enabled_version()]),
            primary: Mutex::new(0),
            purpose: Mutex::new("ENCRYPT_DECRYPT".into()),
            algorithm: Mutex::new("GOOGLE_SYMMETRIC_ENCRYPTION".into()),
            answer_all: Mutex::new(None),
            ignore_aad,
        }))
    }

    /// Sets the state of every version, as disabling or destroying the key's versions does.
    pub fn set_state(&self, state: &str) {
        for version in self.0.versions.lock().unwrap().iter_mut() {
            version.state = state.into();
        }
    }

    pub fn answer_all(&self, fault: Option<CloudFault>) {
        *self.0.answer_all.lock().unwrap() = fault;
    }

    fn gate(&self, key_name: &str) -> Result<(), CloudFault> {
        if let Some(fault) = self.0.answer_all.lock().unwrap().clone() {
            return Err(fault);
        }
        if key_name != GCP_KEY_NAME {
            return Err(service("NOT_FOUND"));
        }
        Ok(())
    }

    fn aad<'a>(&self, aad: &'a [u8]) -> &'a [u8] {
        if self.0.ignore_aad { &[] } else { aad }
    }
}

impl GcpKmsApi for CloudKmsService {
    fn get_crypto_key(&self, key_name: &str) -> Result<GcpKeyInfo, CloudFault> {
        self.gate(key_name)?;
        let versions = self.0.versions.lock().unwrap();
        let primary = versions.get(*self.0.primary.lock().unwrap()).unwrap();
        Ok(GcpKeyInfo {
            purpose: self.0.purpose.lock().unwrap().clone(),
            primary_state: primary.state.clone(),
            primary_algorithm: self.0.algorithm.lock().unwrap().clone(),
        })
    }

    fn encrypt(&self, key_name: &str, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CloudFault> {
        self.gate(key_name)?;
        let versions = self.0.versions.lock().unwrap();
        let index = *self.0.primary.lock().unwrap();
        let version = versions.get(index).unwrap();
        if version.state != "ENABLED" {
            return Err(service("FAILED_PRECONDITION"));
        }
        let token = seal_token(&version.key, "gcp", self.aad(aad), plaintext).unwrap();
        Ok(format!("{index}:{token}").into_bytes())
    }

    fn decrypt(
        &self,
        key_name: &str,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBytes, CloudFault> {
        self.gate(key_name)?;
        let versions = self.0.versions.lock().unwrap();
        let invalid = || service("INVALID_ARGUMENT");
        let (index, token) = std::str::from_utf8(ciphertext)
            .ok()
            .and_then(|s| s.split_once(':'))
            .ok_or_else(invalid)?;
        let version = index
            .parse::<usize>()
            .ok()
            .and_then(|i| versions.get(i))
            .ok_or_else(invalid)?;
        if version.state != "ENABLED" {
            return Err(service("FAILED_PRECONDITION"));
        }
        open_token(&version.key, "gcp", self.aad(aad), token)
            .map(|plain| SecretBytes::new(plain.to_vec()))
            .map_err(|_| invalid())
    }

    fn create_version(&self, key_name: &str) -> Result<String, CloudFault> {
        self.gate(key_name)?;
        let mut versions = self.0.versions.lock().unwrap();
        versions.push(enabled_version());
        Ok(format!("{key_name}/cryptoKeyVersions/{}", versions.len()))
    }

    fn set_primary_version(&self, key_name: &str, version_id: &str) -> Result<(), CloudFault> {
        self.gate(key_name)?;
        let id = version_id
            .parse::<usize>()
            .map_err(|_| service("INVALID_ARGUMENT"))?;
        if id == 0 || id > self.0.versions.lock().unwrap().len() {
            return Err(service("NOT_FOUND"));
        }
        *self.0.primary.lock().unwrap() = id - 1;
        Ok(())
    }
}

fn enabled_version() -> GcpVersion {
    GcpVersion {
        key: AeadKey::generate().unwrap(),
        state: "ENABLED".into(),
    }
}

pub fn service(code: &str) -> CloudFault {
    CloudFault::Service(code.into())
}
