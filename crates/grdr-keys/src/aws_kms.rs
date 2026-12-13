// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `kms`/AWS KMS root key back end. Encrypt, decrypt and rotate run against one symmetric
//! AWS KMS key named by its key ARN; the key never leaves AWS KMS. The binding travels as the
//! encryption context, `grdr:org` and `grdr:kek_version`, which AWS KMS binds to the
//! ciphertext and records in CloudTrail, so a key policy can pin the organisation.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use grdr_ports::{
    KeyBackendKind, KeyError, KeyFailure, KeyPort, RootBinding, SecretBytes, WrappedRootSecret,
};

use crate::aws_fault::{classify, key_state_failure, plain_state};
use crate::cloud::{CloudFault, KmsCall, RotationWait, TransportFault, prove_binding};
use crate::foreign_key_error;

const ORG_CONTEXT: &str = "grdr:org";
const VERSION_CONTEXT: &str = "grdr:kek_version";
const SYMMETRIC_SPEC: &str = "SYMMETRIC_DEFAULT";
const ENCRYPT_DECRYPT: &str = "ENCRYPT_DECRYPT";
const ENABLED: &str = "Enabled";
const INVALID_STATE: &str = "KMSInvalidStateException";
const ACCESS_DENIED: &str = "AccessDeniedException";
const ROTATION_CAP: &str = "LimitExceededException";

/// The parts of `DescribeKey` the back end reads, as AWS KMS spells them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsKeyInfo {
    pub arn: String,
    pub key_spec: String,
    pub key_usage: String,
    pub key_state: String,
}

/// The AWS KMS calls the back end makes. `encryption_context` is sent as given.
pub trait AwsKmsApi: Send + Sync {
    fn describe_key(&self, key_arn: &str) -> Result<AwsKeyInfo, CloudFault>;
    fn encrypt(
        &self,
        key_arn: &str,
        encryption_context: &HashMap<String, String>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CloudFault>;
    fn decrypt(
        &self,
        key_arn: &str,
        encryption_context: &HashMap<String, String>,
        ciphertext: &[u8],
    ) -> Result<SecretBytes, CloudFault>;
    /// Starts an on-demand rotation (`RotateKeyOnDemand`); AWS KMS finishes it later.
    fn rotate_key_on_demand(&self, key_arn: &str) -> Result<(), CloudFault>;
    /// Whether an on-demand rotation has started and not finished: `GetKeyRotationStatus`
    /// reports `OnDemandRotationStartDate`.
    fn rotation_in_progress(&self, key_arn: &str) -> Result<bool, CloudFault>;
    /// Completed rotations of the key, automatic and on demand (`ListKeyRotations`).
    fn rotation_count(&self, key_arn: &str) -> Result<u32, CloudFault>;
}

pub struct AwsKms<A: AwsKmsApi> {
    api: A,
    key_arn: String,
    key_ref: String,
    rotation: RotationWait,
}

impl<A: AwsKmsApi> AwsKms<A> {
    pub fn new(api: A, key_arn: &str, rotation: RotationWait) -> Result<Self, KeyError> {
        key_region(key_arn)?;
        Ok(Self {
            api,
            key_arn: key_arn.into(),
            key_ref: format!("aws-kms:{key_arn}"),
            rotation,
        })
    }

    /// Checks the key before first use: the same ARN, symmetric, for encrypt and decrypt,
    /// enabled; then proves with a probe that the encryption context is enforced.
    pub fn verify(&self) -> Result<(), KeyError> {
        let info = self
            .api
            .describe_key(&self.key_arn)
            .map_err(|f| self.fault(KmsCall::Describe, f))?;
        if info.arn != self.key_arn {
            return Err(unsafe_key("is not named by its key ARN"));
        }
        if info.key_spec != SYMMETRIC_SPEC || info.key_usage != ENCRYPT_DECRYPT {
            return Err(unsafe_key("is not a symmetric encrypt and decrypt key"));
        }
        if info.key_state != ENABLED {
            return Err(state_error(&info.key_state));
        }
        prove_binding(self, unsafe_key)
    }

    /// Turns a failed call into the organisation-facing error. `KMSInvalidStateException`
    /// covers a key the owner disabled or scheduled for deletion, but also a key that is
    /// briefly creating or updating, and any fault in a CloudHSM or external key store; only
    /// the key's own state, read back with `DescribeKey`, tells them apart.
    fn fault(&self, call: KmsCall, fault: CloudFault) -> KeyError {
        match fault {
            CloudFault::Service(code) if code == INVALID_STATE => self.invalid_state(),
            CloudFault::Service(code) => service_error(call, &code),
            CloudFault::Transport(fault) => transport_error(fault),
        }
    }

    fn invalid_state(&self) -> KeyError {
        match self.api.describe_key(&self.key_arn) {
            Ok(info) if info.key_state == ENABLED => KeyError::unavailable(
                "AWS KMS answered KMSInvalidStateException for an enabled key: its custom key \
                 store (CloudHSM or external) failed the operation.",
                "Check the key's custom key store and its connection; the server retries.",
            ),
            Ok(info) => state_error(&info.key_state),
            Err(_) => KeyError::unavailable(
                "AWS KMS answered KMSInvalidStateException and the key's state could not be \
                 read.",
                "Check the key's state in AWS KMS; the server retries.",
            ),
        }
    }
}

impl<A: AwsKmsApi> KeyPort for AwsKms<A> {
    fn backend(&self) -> KeyBackendKind {
        KeyBackendKind::AwsKms
    }

    fn key_ref(&self) -> &str {
        &self.key_ref
    }

    fn root_wrap(
        &self,
        binding: &RootBinding<'_>,
        secret: &[u8],
    ) -> Result<WrappedRootSecret, KeyError> {
        let blob = self
            .api
            .encrypt(&self.key_arn, &context(binding), secret)
            .map_err(|f| self.fault(KmsCall::Encrypt, f))?;
        Ok(WrappedRootSecret {
            backend: KeyBackendKind::AwsKms,
            key_ref: self.key_ref.clone(),
            ciphertext: B64.encode(blob),
        })
    }

    fn root_unwrap(
        &self,
        binding: &RootBinding<'_>,
        wrapped: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError> {
        if wrapped.backend != KeyBackendKind::AwsKms || wrapped.key_ref != self.key_ref {
            return Err(foreign_key_error());
        }
        let blob = B64
            .decode(wrapped.ciphertext.as_bytes())
            .map_err(|_| altered())?;
        self.api
            .decrypt(&self.key_arn, &context(binding), &blob)
            .map_err(|f| self.fault(KmsCall::Decrypt, f))
    }

    /// AWS KMS does not number key material, so the version is one more than the number of
    /// completed rotations. `RotateKeyOnDemand` only starts a rotation: this waits, within
    /// `kms_rotation_timeout_s`, until the status no longer reports one in progress and the
    /// completed count has grown, so the version returned is the one new wraps use.
    fn rotate_root(&self) -> Result<u32, KeyError> {
        let rotate = |f| self.fault(KmsCall::Rotate, f);
        let before = self.api.rotation_count(&self.key_arn).map_err(rotate)?;
        self.api
            .rotate_key_on_demand(&self.key_arn)
            .map_err(rotate)?;
        let mut after = before;
        let finished = self
            .rotation
            .until(|| {
                if self.api.rotation_in_progress(&self.key_arn)? {
                    return Ok(false);
                }
                after = self.api.rotation_count(&self.key_arn)?;
                Ok(after > before)
            })
            .map_err(rotate)?;
        if !finished {
            return Err(KeyError::unavailable(
                "AWS KMS started rotating the key but did not finish within \
                 server.keys.kms_rotation_timeout_s.",
                "The rotation finishes on its own in AWS KMS; once it finishes, run \
                 `grdr server keys rotate-root --rewrap-only` instead of starting another rotation.",
            ));
        }
        Ok(after.saturating_add(1))
    }
}

/// Checks a key ARN, `arn:<partition>:kms:<region>:<account>:key/<key id>`, and returns its
/// region. Aliases are refused: an alias can be pointed at another key, and every wrapped
/// record names one key.
pub(crate) fn key_region(arn: &str) -> Result<String, KeyError> {
    let bad = || {
        KeyError::invalid(
            format!("`{arn}` is not an AWS KMS key ARN."),
            "Use the key ARN, arn:aws:kms:<region>:<account>:key/<key id>; aliases are not \
             accepted.",
        )
    };
    let mut parts = arn.splitn(6, ':');
    let (Some("arn"), Some(partition), Some("kms"), Some(region), Some(account), Some(rest)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(bad());
    };
    let key_id = rest.strip_prefix("key/").ok_or_else(bad)?;
    let label = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let valid = label(partition)
        && label(region)
        && account.len() == 12
        && account.bytes().all(|b| b.is_ascii_digit())
        && !key_id.is_empty()
        && key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !valid {
        return Err(bad());
    }
    Ok(region.into())
}

fn context(binding: &RootBinding<'_>) -> HashMap<String, String> {
    HashMap::from([
        (ORG_CONTEXT.to_owned(), binding.organisation.to_owned()),
        (VERSION_CONTEXT.to_owned(), binding.kek_version.to_string()),
    ])
}

fn service_error(call: KmsCall, code: &str) -> KeyError {
    let message = format!("AWS KMS answered {code}.");
    match classify(call, code) {
        KeyFailure::Unavailable if code == ACCESS_DENIED => KeyError::unavailable(
            message,
            "Check that the key policy and IAM still allow the server's role to use the key; \
             the server retries. Withdrawn access keeps the organisation key-unavailable: to \
             revoke for good, the key owner disables the key or schedules its deletion.",
        ),
        KeyFailure::Unavailable => KeyError::unavailable(
            message,
            "Check that AWS KMS is reachable and that the server's AWS credentials are valid \
             and allowed to use the key; the server retries.",
        ),
        KeyFailure::Denied => KeyError::denied(
            message,
            "The AWS KMS key was disabled, deleted or scheduled for deletion; restore it.",
        ),
        KeyFailure::Integrity => altered(),
        KeyFailure::Invalid if code == ROTATION_CAP && call == KmsCall::Rotate => {
            KeyError::invalid(
                message,
                "The key has used all of its on-demand rotations, which AWS KMS caps per key; \
                 rely on the key's automatic rotation (EnableKeyRotation) instead.",
            )
        }
        KeyFailure::Invalid => KeyError::invalid(
            message,
            "Check the AWS KMS key ARN and that the key is a symmetric encrypt and decrypt key.",
        ),
    }
}

fn transport_error(fault: TransportFault) -> KeyError {
    KeyError::unavailable(
        format!("AWS KMS {}.", fault.describe()),
        "Check that AWS KMS is reachable and that the server's AWS credentials load; the \
         server retries.",
    )
}

/// A key state that is not `Enabled`: `Denied` when the owner turned the key off, otherwise
/// a passing state or a disconnected key store.
fn state_error(state: &str) -> KeyError {
    let message = format!("The AWS KMS key is {}.", plain_state(state));
    match key_state_failure(state) {
        KeyFailure::Denied => KeyError::denied(
            message,
            "Enable the key, cancel its scheduled deletion, or import its key material in AWS \
             KMS.",
        ),
        _ => KeyError::unavailable(
            message,
            "The key is changing state or its custom key store is disconnected; reconnect the \
             key store if so. The server retries.",
        ),
    }
}

fn altered() -> KeyError {
    KeyError::integrity(
        "Wrapped key did not authenticate under the AWS KMS key.",
        "Check that the record belongs to this organisation and was not altered.",
    )
}

fn unsafe_key(detail: &str) -> KeyError {
    KeyError::invalid(
        format!("The AWS KMS key {detail}."),
        "Use the key ARN of an enabled SYMMETRIC_DEFAULT key with key usage ENCRYPT_DECRYPT.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sends_the_binding_as_readable_context() {
        let ctx = context(&RootBinding {
            organisation: "org-acme",
            kek_version: 7,
        });
        assert_eq!(ctx.get("grdr:org").map(String::as_str), Some("org-acme"));
        assert_eq!(ctx.get("grdr:kek_version").map(String::as_str), Some("7"));
        assert_eq!(ctx.len(), 2);
    }

    #[test]
    fn accepts_key_arns_only() {
        let region = key_region(
            "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/mrk-1234abcd12ab34cd56ef1234567890ab",
        )
        .unwrap();
        assert_eq!(region, "us-gov-west-1");
        for bad in [
            "arn:aws:kms:us-east-1:111122223333:alias/grdr-root",
            "arn:aws:kms:us-east-1:1111:key/abc",
            "arn:aws:s3:us-east-1:111122223333:key/abc",
            "arn:aws:kms::111122223333:key/abc",
            "arn:aws:kms:us-east-1:111122223333:key/",
            "arn:aws:kms:us-east-1:111122223333:key/a/b",
            "1234abcd-12ab-34cd-56ef-1234567890ab",
        ] {
            assert!(key_region(bad).is_err(), "{bad}");
        }
    }
}
