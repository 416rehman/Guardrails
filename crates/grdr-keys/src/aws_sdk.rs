// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! AWS KMS calls through the AWS SDK. Credentials come from the SDK's default chain
//! (environment, web identity for EKS and other OIDC federation, ECS task role, EC2 instance
//! profile, shared config and `credential_process`), and the region from the key ARN. The SDK
//! never retries: transient unwrap failures retry under `[retry.kms_unwrap]`.

use std::collections::HashMap;
use std::time::Duration;

use aws_config::identity::IdentityCache;
use aws_config::retry::RetryConfig;
use aws_config::timeout::TimeoutConfig;
use aws_config::{BehaviorVersion, ConfigLoader};
use aws_credential_types::provider::error::CredentialsError;
use aws_sdk_kms::Client;
use aws_sdk_kms::config::{Region, SharedCredentialsProvider};
use aws_sdk_kms::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_kms::primitives::Blob;
use url::Url;

use grdr_ports::{KeyError, SecretBytes};
use grdr_schema::limits::ServerKeysLimits;

use crate::aws_kms::{AwsKeyInfo, AwsKmsApi, key_region};
use crate::cloud::{CloudFault, TransportFault};
use crate::http_reply::require_https;
use crate::runtime::{ClientRuntime, RunError, call_deadline};

pub struct AwsSdkKms {
    client: Client,
    runtime: ClientRuntime,
}

impl AwsSdkKms {
    /// Loads settings for the key's region with credentials from the default chain.
    /// `endpoint` replaces the regional endpoint, for a FIPS or VPC endpoint. Nothing is
    /// called on AWS yet.
    pub fn new(
        key_arn: &str,
        endpoint: Option<&Url>,
        limits: &ServerKeysLimits,
    ) -> Result<Self, KeyError> {
        Self::build(key_arn, endpoint, limits, None)
    }

    /// As [`AwsSdkKms::new`], with credentials from `credentials` instead of the default
    /// chain, for a host process that manages its own AWS identity.
    pub fn with_credentials(
        key_arn: &str,
        endpoint: Option<&Url>,
        limits: &ServerKeysLimits,
        credentials: SharedCredentialsProvider,
    ) -> Result<Self, KeyError> {
        Self::build(key_arn, endpoint, limits, Some(credentials))
    }

    fn build(
        key_arn: &str,
        endpoint: Option<&Url>,
        limits: &ServerKeysLimits,
        credentials: Option<SharedCredentialsProvider>,
    ) -> Result<Self, KeyError> {
        let region = key_region(key_arn)?;
        if let Some(endpoint) = endpoint {
            require_https(endpoint, "AWS KMS endpoint")?;
        }
        let runtime = ClientRuntime::new(
            "grdr-keys-aws-kms",
            limits.kms_client_threads,
            call_deadline(limits.kms_connect_timeout_ms, limits.kms_request_timeout_ms),
        )?;
        let timeouts = TimeoutConfig::builder()
            .connect_timeout(Duration::from_millis(limits.kms_connect_timeout_ms))
            .operation_attempt_timeout(Duration::from_millis(limits.kms_request_timeout_ms))
            .build();
        let mut loader = sdk_defaults(region, timeouts);
        if let Some(endpoint) = endpoint {
            loader = loader.endpoint_url(endpoint.as_str());
        }
        if let Some(credentials) = credentials {
            loader = loader.credentials_provider(credentials);
        }
        let config = runtime
            .run(loader.load())
            .map_err(|e| e.into_key_error("AWS KMS"))?;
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
            .map_err(|e| {
                CloudFault::Transport(match e {
                    RunError::TimedOut => TransportFault::Timeout,
                    RunError::Stopped => TransportFault::Stopped,
                })
            })?
            .map_err(sdk_fault)
    }
}

impl AwsKmsApi for AwsSdkKms {
    fn describe_key(&self, key_arn: &str) -> Result<AwsKeyInfo, CloudFault> {
        let out = self.run(self.client.describe_key().key_id(key_arn).send())?;
        let meta = out.key_metadata.ok_or(MALFORMED)?;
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
        out.ciphertext_blob.map(Blob::into_inner).ok_or(MALFORMED)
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
            .ok_or(MALFORMED)
    }

    fn rotate_key_on_demand(&self, key_arn: &str) -> Result<(), CloudFault> {
        self.run(self.client.rotate_key_on_demand().key_id(key_arn).send())
            .map(drop)
    }

    fn rotation_in_progress(&self, key_arn: &str) -> Result<bool, CloudFault> {
        let out = self.run(self.client.get_key_rotation_status().key_id(key_arn).send())?;
        Ok(out.on_demand_rotation_start_date.is_some())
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

/// The SDK settings every client shares. The behaviour version is pinned for the SDK's other
/// defaults. The identity cache is chosen here because newer SDK releases default to a cache
/// that keeps signing with expired credentials after a failed refresh, and a failed refresh
/// must stay a credentials fault.
fn sdk_defaults(region: String, timeouts: TimeoutConfig) -> ConfigLoader {
    aws_config::defaults(BehaviorVersion::v2026_12_14())
        .region(Region::new(region))
        .timeout_config(timeouts)
        .retry_config(RetryConfig::disabled())
        .identity_cache(IdentityCache::lazy().build())
}

const MALFORMED: CloudFault = CloudFault::Transport(TransportFault::MalformedReply);

/// A service answer keeps only its exception name; the message is untrusted. Anything else
/// keeps only its category: the SDK's error chain can carry credential-provider detail.
fn sdk_fault<E, R>(err: SdkError<E, R>) -> CloudFault
where
    E: ProvideErrorMetadata + std::error::Error + Send + Sync + 'static,
    R: std::fmt::Debug + 'static,
{
    let transport = match &err {
        SdkError::ServiceError(service) => {
            return service.err().code().map_or(MALFORMED, CloudFault::service);
        }
        SdkError::TimeoutError(_) => TransportFault::Timeout,
        SdkError::DispatchFailure(failure) if failure.is_timeout() => TransportFault::Timeout,
        // Credentials that do not load fail before the request is sent, as a dispatch error
        // whose source is the provider's error.
        SdkError::DispatchFailure(_) if caused_by_credentials(&err) => TransportFault::Credentials,
        SdkError::DispatchFailure(_) => TransportFault::Connect,
        SdkError::ResponseError(_) => TransportFault::MalformedReply,
        _ => TransportFault::Request,
    };
    CloudFault::Transport(transport)
}

fn caused_by_credentials(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut next = Some(err);
    while let Some(err) = next {
        if err.is::<CredentialsError>() {
            return true;
        }
        next = err.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use aws_credential_types::Credentials;

    use super::*;

    #[test]
    fn clients_pin_the_behaviour_version_and_keep_the_configured_timeouts_with_retries_off() {
        let timeouts = TimeoutConfig::builder()
            .connect_timeout(Duration::from_millis(1500))
            .operation_attempt_timeout(Duration::from_millis(2500))
            .build();
        let credentials =
            SharedCredentialsProvider::new(Credentials::new("id", "secret", None, None, "test"));
        let loader =
            sdk_defaults("eu-west-1".to_owned(), timeouts).credentials_provider(credentials);
        let runtime = ClientRuntime::new("grdr-keys-aws-test", 1, Duration::from_secs(30))
            .expect("test runtime");
        let config = runtime.run(loader.load()).expect("config loads");

        assert!(config.behavior_version() == Some(BehaviorVersion::v2026_12_14()));
        assert_eq!(config.region().map(Region::as_ref), Some("eu-west-1"));
        let timeouts = config.timeout_config().expect("timeouts set");
        assert_eq!(
            timeouts.connect_timeout(),
            Some(Duration::from_millis(1500))
        );
        assert_eq!(
            timeouts.operation_attempt_timeout(),
            Some(Duration::from_millis(2500))
        );
        assert_eq!(
            config.retry_config().map(RetryConfig::max_attempts),
            Some(1)
        );
        assert!(config.identity_cache().is_some());
    }
}
