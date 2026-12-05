// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! AWS KMS calls through the AWS SDK. Credentials come from the SDK's default chain
//! (environment, web identity for EKS and other OIDC federation, ECS task role, EC2 instance
//! profile, shared config and `credential_process`), and the region from the key ARN. The SDK
//! never retries: transient unwrap failures retry under `[retry.kms_unwrap]`.

use std::collections::HashMap;
use std::time::Duration;

use aws_config::BehaviorVersion;
use aws_config::retry::RetryConfig;
use aws_config::timeout::TimeoutConfig;
use aws_sdk_kms::Client;
use aws_sdk_kms::config::Region;
use aws_sdk_kms::error::{DisplayErrorContext, ProvideErrorMetadata, SdkError};
use aws_sdk_kms::primitives::Blob;

use grdr_ports::{KeyError, SecretBytes};
use grdr_schema::limits::ServerKeysLimits;

use crate::aws_kms::{AwsKeyInfo, AwsKmsApi, key_region};
use crate::cloud::CloudFault;
use crate::runtime::ClientRuntime;

pub struct AwsSdkKms {
    client: Client,
    runtime: ClientRuntime,
}

impl AwsSdkKms {
    /// Loads credentials and settings for the key's region. Nothing is called on AWS yet.
    pub fn new(key_arn: &str, limits: &ServerKeysLimits) -> Result<Self, KeyError> {
        let region = key_region(key_arn)?;
        let runtime = ClientRuntime::new("grdr-keys-aws-kms", limits.kms_client_threads)?;
        let timeouts = TimeoutConfig::builder()
            .connect_timeout(Duration::from_millis(limits.kms_connect_timeout_ms))
            .operation_attempt_timeout(Duration::from_millis(limits.kms_request_timeout_ms))
            .build();
        let loader = aws_config::defaults(BehaviorVersion::v2026_11_17())
            .region(Region::new(region))
            .timeout_config(timeouts)
            .retry_config(RetryConfig::disabled());
        let config = runtime.run(loader.load())?;
        Ok(Self {
            client: Client::new(&config),
            runtime,
        })
    }

    fn run<T, E, F>(&self, call: F) -> Result<T, CloudFault>
    where
        F: Future<Output = Result<T, SdkError<E>>> + Send + 'static,
        T: Send + 'static,
        E: ProvideErrorMetadata + std::error::Error + Send + Sync + 'static,
    {
        self.runtime
            .run(call)
            .map_err(|e| CloudFault::Transport(e.to_string()))?
            .map_err(sdk_fault)
    }
}

impl AwsKmsApi for AwsSdkKms {
    fn describe_key(&self, key_arn: &str) -> Result<AwsKeyInfo, CloudFault> {
        let out = self.run(self.client.describe_key().key_id(key_arn).send())?;
        let meta = out
            .key_metadata
            .ok_or_else(|| missing("DescribeKey returned no key metadata"))?;
        Ok(AwsKeyInfo {
            arn: meta.arn().unwrap_or_default().to_owned(),
            key_spec: meta
                .key_spec()
                .map(|s| s.as_str())
                .unwrap_or_default()
                .to_owned(),
            key_usage: meta
                .key_usage()
                .map(|u| u.as_str())
                .unwrap_or_default()
                .to_owned(),
            key_state: meta
                .key_state()
                .map(|s| s.as_str())
                .unwrap_or_default()
                .to_owned(),
        })
    }

    fn encrypt(
        &self,
        key_arn: &str,
        encryption_context: &HashMap<String, String>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CloudFault> {
        let call = self
            .client
            .encrypt()
            .key_id(key_arn)
            .set_encryption_context(Some(encryption_context.clone()))
            .plaintext(Blob::new(plaintext));
        let out = self.run(call.send())?;
        out.ciphertext_blob
            .map(Blob::into_inner)
            .ok_or_else(|| missing("Encrypt returned no ciphertext"))
    }

    fn decrypt(
        &self,
        key_arn: &str,
        encryption_context: &HashMap<String, String>,
        ciphertext: &[u8],
    ) -> Result<SecretBytes, CloudFault> {
        let call = self
            .client
            .decrypt()
            .key_id(key_arn)
            .set_encryption_context(Some(encryption_context.clone()))
            .ciphertext_blob(Blob::new(ciphertext));
        let out = self.run(call.send())?;
        out.plaintext
            .map(|blob| SecretBytes::new(blob.into_inner()))
            .ok_or_else(|| missing("Decrypt returned no plaintext"))
    }

    fn rotate_key_on_demand(&self, key_arn: &str) -> Result<(), CloudFault> {
        self.run(self.client.rotate_key_on_demand().key_id(key_arn).send())
            .map(drop)
    }

    fn rotation_count(&self, key_arn: &str) -> Result<u32, CloudFault> {
        let mut pages = self
            .client
            .list_key_rotations()
            .key_id(key_arn)
            .into_paginator()
            .items()
            .send();
        self.run(async move {
            let mut count: u32 = 0;
            while let Some(item) = pages.next().await {
                item?;
                count = count.saturating_add(1);
            }
            Ok(count)
        })
    }
}

/// A service answer keeps only its exception name; the message is untrusted. Anything else
/// (no connection, timeout, credentials) is a transport fault.
fn sdk_fault<E, R>(err: SdkError<E, R>) -> CloudFault
where
    E: ProvideErrorMetadata + std::error::Error + Send + Sync + 'static,
    R: std::fmt::Debug,
{
    match &err {
        SdkError::ServiceError(service) => match service.err().code() {
            Some(code) => CloudFault::Service(code.to_owned()),
            None => missing("an error without an error code"),
        },
        _ => CloudFault::Transport(DisplayErrorContext(&err).to_string()),
    }
}

fn missing(detail: &str) -> CloudFault {
    CloudFault::Transport(format!("AWS KMS reply was malformed: {detail}"))
}
