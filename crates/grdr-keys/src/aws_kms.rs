// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `kms`/AWS KMS root key back end. Encrypt, decrypt and rotate run against one symmetric
//! AWS KMS key named by its key ARN; the key never leaves AWS KMS. The AAD travels as the
//! encryption context, which AWS KMS binds to the ciphertext.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use grdr_ports::{KeyBackendKind, KeyError, KeyFailure, KeyPort, SecretBytes, WrappedRootSecret};

use crate::cloud::{CloudFault, KmsCall, prove_aad_binding};
use crate::foreign_key;

const CONTEXT_KEY: &str = "grdr:aad";
const PROBE_DOMAIN: &[u8] = b"grdr.keys.aws_kms.probe.v1";
const SYMMETRIC_SPEC: &str = "SYMMETRIC_DEFAULT";
const ENCRYPT_DECRYPT: &str = "ENCRYPT_DECRYPT";
const ENABLED: &str = "Enabled";

/// The parts of `DescribeKey` the start-up check reads, as AWS KMS spells them.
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
    fn rotate_key_on_demand(&self, key_arn: &str) -> Result<(), CloudFault>;
    /// Completed rotations of the key, automatic and on demand (`ListKeyRotations`).
    fn rotation_count(&self, key_arn: &str) -> Result<u32, CloudFault>;
}

pub struct AwsKms<A: AwsKmsApi> {
    api: A,
    key_arn: String,
    key_ref: String,
}

impl<A: AwsKmsApi> AwsKms<A> {
    pub fn new(api: A, key_arn: &str) -> Result<Self, KeyError> {
        key_region(key_arn)?;
        Ok(Self {
            api,
            key_arn: key_arn.into(),
            key_ref: format!("aws-kms:{key_arn}"),
        })
    }

    /// Checks the key before first use: the same ARN, symmetric, for encrypt and decrypt,
    /// enabled; then proves with a probe that the encryption context is enforced.
    pub fn verify(&self) -> Result<(), KeyError> {
        let info = self
            .api
            .describe_key(&self.key_arn)
            .map_err(|f| fault(KmsCall::Describe, f))?;
        if info.arn != self.key_arn {
            return Err(unsafe_key("is not named by its key ARN"));
        }
        if info.key_spec != SYMMETRIC_SPEC || info.key_usage != ENCRYPT_DECRYPT {
            return Err(unsafe_key("is not a symmetric encrypt and decrypt key"));
        }
        if info.key_state != ENABLED {
            return Err(KeyError::denied(
                format!("The AWS KMS key is {}.", info.key_state),
                "Enable the key, or cancel its scheduled deletion, in AWS KMS.",
            ));
        }
        prove_aad_binding(self, PROBE_DOMAIN, unsafe_key)
    }
}

impl<A: AwsKmsApi> KeyPort for AwsKms<A> {
    fn backend(&self) -> KeyBackendKind {
        KeyBackendKind::AwsKms
    }

    fn key_ref(&self) -> &str {
        &self.key_ref
    }

    fn root_wrap(&self, aad: &[u8], secret: &[u8]) -> Result<WrappedRootSecret, KeyError> {
        let blob = self
            .api
            .encrypt(&self.key_arn, &context(aad), secret)
            .map_err(|f| fault(KmsCall::Encrypt, f))?;
        Ok(WrappedRootSecret {
            backend: KeyBackendKind::AwsKms,
            key_ref: self.key_ref.clone(),
            ciphertext: B64.encode(blob),
        })
    }

    fn root_unwrap(
        &self,
        aad: &[u8],
        wrapped: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError> {
        if wrapped.backend != KeyBackendKind::AwsKms || wrapped.key_ref != self.key_ref {
            return Err(foreign_key());
        }
        let blob = B64
            .decode(wrapped.ciphertext.as_bytes())
            .map_err(|_| altered())?;
        self.api
            .decrypt(&self.key_arn, &context(aad), &blob)
            .map_err(|f| fault(KmsCall::Decrypt, f))
    }

    /// AWS KMS does not number key material, so the version is one more than the number of
    /// completed rotations.
    fn rotate_root(&self) -> Result<u32, KeyError> {
        self.api
            .rotate_key_on_demand(&self.key_arn)
            .map_err(|f| fault(KmsCall::Rotate, f))?;
        let rotations = self
            .api
            .rotation_count(&self.key_arn)
            .map_err(|f| fault(KmsCall::Rotate, f))?;
        Ok(rotations.saturating_add(1))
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

fn context(aad: &[u8]) -> HashMap<String, String> {
    HashMap::from([(CONTEXT_KEY.to_owned(), B64.encode(aad))])
}

fn fault(call: KmsCall, fault: CloudFault) -> KeyError {
    let (failure, message) = match &fault {
        CloudFault::Service(code) => (classify(call, code), format!("AWS KMS answered {code}.")),
        CloudFault::Transport(detail) => (
            KeyFailure::Unavailable,
            format!("AWS KMS is unreachable: {detail}."),
        ),
    };
    match failure {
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
        KeyFailure::Invalid => KeyError::invalid(
            message,
            "Check the AWS KMS key ARN and that the key is a symmetric encrypt and decrypt key.",
        ),
    }
}

/// `Denied` is kept for answers about the key itself (disabled, pending deletion or another
/// unusable key state, or gone after a successful start), the only failures that can come
/// from a key owner revoking it. Credentials, permissions (`AccessDeniedException`),
/// throttling, custom key store and service faults are transient and never count toward
/// deletion. `NotFoundException` at start is a wrong ARN.
fn classify(call: KmsCall, code: &str) -> KeyFailure {
    match code {
        "DisabledException" | "KMSInvalidStateException" => KeyFailure::Denied,
        "NotFoundException" if call == KmsCall::Describe => KeyFailure::Invalid,
        "NotFoundException" => KeyFailure::Denied,
        "InvalidCiphertextException" | "IncorrectKeyException" if call == KmsCall::Decrypt => {
            KeyFailure::Integrity
        }
        "InvalidArnException"
        | "InvalidKeyUsageException"
        | "ValidationException"
        | "UnsupportedOperationException"
        | "InvalidCiphertextException"
        | "IncorrectKeyException" => KeyFailure::Invalid,
        _ => KeyFailure::Unavailable,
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
    fn classifies_aws_kms_answers() {
        use KmsCall::{Decrypt, Describe, Encrypt};
        assert_eq!(classify(Decrypt, "DisabledException"), KeyFailure::Denied);
        assert_eq!(
            classify(Encrypt, "KMSInvalidStateException"),
            KeyFailure::Denied
        );
        assert_eq!(classify(Decrypt, "NotFoundException"), KeyFailure::Denied);
        assert_eq!(classify(Describe, "NotFoundException"), KeyFailure::Invalid);
        assert_eq!(
            classify(Decrypt, "InvalidCiphertextException"),
            KeyFailure::Integrity
        );
        assert_eq!(
            classify(Decrypt, "IncorrectKeyException"),
            KeyFailure::Integrity
        );
        for transient in [
            "AccessDeniedException",
            "ExpiredTokenException",
            "UnrecognizedClientException",
            "ThrottlingException",
            "LimitExceededException",
            "KeyUnavailableException",
            "DependencyTimeoutException",
            "KMSInternalException",
            "CustomKeyStoreInvalidStateException",
        ] {
            assert_eq!(
                classify(Decrypt, transient),
                KeyFailure::Unavailable,
                "{transient}"
            );
        }
        assert_eq!(
            classify(Encrypt, "InvalidKeyUsageException"),
            KeyFailure::Invalid
        );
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
