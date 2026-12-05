// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Cloud KMS calls through the Google Cloud client library. Credentials come from
//! Application Default Credentials (`GOOGLE_APPLICATION_CREDENTIALS`, workload identity
//! federation, the GKE or Compute Engine metadata server). The client never retries:
//! transient unwrap failures retry under `[retry.kms_unwrap]`.

use std::time::Duration;

use google_cloud_gax::retry_policy::NeverRetry;
use google_cloud_kms_v1::client::KeyManagementService;
use google_cloud_kms_v1::model::CryptoKeyVersion;

use grdr_ports::{KeyError, SecretBytes};
use grdr_schema::limits::ServerKeysLimits;

use crate::cloud::CloudFault;
use crate::gcp_kms::{GcpKeyInfo, GcpKmsApi};
use crate::runtime::ClientRuntime;

pub struct GcpSdkKms {
    client: KeyManagementService,
    runtime: ClientRuntime,
}

impl GcpSdkKms {
    /// Finds the Application Default Credentials. Nothing is called on Cloud KMS yet.
    pub fn new(limits: &ServerKeysLimits) -> Result<Self, KeyError> {
        let runtime = ClientRuntime::new("grdr-keys-gcp-kms", limits.kms_client_threads)?;
        let builder = KeyManagementService::builder()
            .with_retry_policy(NeverRetry)
            .with_attempt_timeout(Duration::from_millis(limits.kms_request_timeout_ms));
        let client = runtime.run(builder.build())?.map_err(|e| {
            KeyError::invalid(
                format!("Cannot set up the Cloud KMS client: {e}"),
                "Give the server Application Default Credentials: a service account through \
                 workload identity or the metadata server, or GOOGLE_APPLICATION_CREDENTIALS.",
            )
        })?;
        Ok(Self { client, runtime })
    }

    fn run<T, F>(&self, call: F) -> Result<T, CloudFault>
    where
        F: Future<Output = google_cloud_kms_v1::Result<T>> + Send + 'static,
        T: Send + 'static,
    {
        self.runtime
            .run(call)
            .map_err(|e| CloudFault::Transport(e.to_string()))?
            .map_err(gax_fault)
    }
}

impl GcpKmsApi for GcpSdkKms {
    fn get_crypto_key(&self, key_name: &str) -> Result<GcpKeyInfo, CloudFault> {
        let key = self.run(self.client.get_crypto_key().set_name(key_name).send())?;
        let primary = key.primary.unwrap_or_default();
        Ok(GcpKeyInfo {
            purpose: key.purpose.name().unwrap_or_default().to_owned(),
            primary_state: primary.state.name().unwrap_or_default().to_owned(),
            primary_algorithm: primary.algorithm.name().unwrap_or_default().to_owned(),
        })
    }

    fn encrypt(&self, key_name: &str, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CloudFault> {
        let call = self
            .client
            .encrypt()
            .set_name(key_name)
            .set_plaintext(plaintext.to_vec())
            .set_additional_authenticated_data(aad.to_vec());
        Ok(self.run(call.send())?.ciphertext.to_vec())
    }

    fn decrypt(
        &self,
        key_name: &str,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBytes, CloudFault> {
        let call = self
            .client
            .decrypt()
            .set_name(key_name)
            .set_ciphertext(ciphertext.to_vec())
            .set_additional_authenticated_data(aad.to_vec());
        Ok(SecretBytes::new(self.run(call.send())?.plaintext.to_vec()))
    }

    fn create_version(&self, key_name: &str) -> Result<String, CloudFault> {
        let call = self
            .client
            .create_crypto_key_version()
            .set_parent(key_name)
            .set_crypto_key_version(CryptoKeyVersion::new());
        Ok(self.run(call.send())?.name)
    }

    fn set_primary_version(&self, key_name: &str, version_id: &str) -> Result<(), CloudFault> {
        let call = self
            .client
            .update_crypto_key_primary_version()
            .set_name(key_name)
            .set_crypto_key_version_id(version_id);
        self.run(call.send()).map(drop)
    }
}

/// A service answer keeps only its `google.rpc.Code` name; the message is untrusted.
/// Anything else (no connection, timeout, credentials) is a transport fault.
fn gax_fault(err: google_cloud_kms_v1::Error) -> CloudFault {
    match err.status() {
        Some(status) => CloudFault::Service(status.code.name().to_owned()),
        None => CloudFault::Transport(err.to_string()),
    }
}
