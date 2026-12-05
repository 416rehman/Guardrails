// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `kms`/Google Cloud KMS root key back end. Encrypt, decrypt and rotate run against one
//! symmetric Cloud KMS key named by its resource name; the key never leaves Cloud KMS. The
//! AAD travels as `additionalAuthenticatedData`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use grdr_ports::{KeyBackendKind, KeyError, KeyFailure, KeyPort, SecretBytes, WrappedRootSecret};

use crate::cloud::{CloudFault, KmsCall, prove_aad_binding};
use crate::foreign_key;

const PROBE_DOMAIN: &[u8] = b"grdr.keys.gcp_kms.probe.v1";
const ENCRYPT_DECRYPT: &str = "ENCRYPT_DECRYPT";
const SYMMETRIC_ALGORITHM: &str = "GOOGLE_SYMMETRIC_ENCRYPTION";
const ENABLED: &str = "ENABLED";
const NAME_LABELS: [&str; 4] = ["projects", "locations", "keyRings", "cryptoKeys"];
const VERSION_SEGMENT: &str = "/cryptoKeyVersions/";

/// The parts of `GetCryptoKey` the start-up check reads, as Cloud KMS spells them. A key
/// without a primary version has empty `primary_*` fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcpKeyInfo {
    pub purpose: String,
    pub primary_state: String,
    pub primary_algorithm: String,
}

/// The Cloud KMS calls the back end makes, each on the crypto key resource name.
pub trait GcpKmsApi: Send + Sync {
    fn get_crypto_key(&self, key_name: &str) -> Result<GcpKeyInfo, CloudFault>;
    fn encrypt(&self, key_name: &str, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CloudFault>;
    fn decrypt(
        &self,
        key_name: &str,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBytes, CloudFault>;
    /// Creates a key version and returns its resource name.
    fn create_version(&self, key_name: &str) -> Result<String, CloudFault>;
    fn set_primary_version(&self, key_name: &str, version_id: &str) -> Result<(), CloudFault>;
}

pub struct GcpKms<A: GcpKmsApi> {
    api: A,
    key_name: String,
    key_ref: String,
}

impl<A: GcpKmsApi> GcpKms<A> {
    pub fn new(api: A, key_name: &str) -> Result<Self, KeyError> {
        check_key_name(key_name)?;
        Ok(Self {
            api,
            key_name: key_name.into(),
            key_ref: format!("gcp-kms:{key_name}"),
        })
    }

    /// Checks the key before first use: symmetric, for encrypt and decrypt, with an enabled
    /// primary version; then proves with a probe that the AAD is enforced.
    pub fn verify(&self) -> Result<(), KeyError> {
        let info = self
            .api
            .get_crypto_key(&self.key_name)
            .map_err(|f| fault(KmsCall::Describe, f))?;
        if info.purpose != ENCRYPT_DECRYPT || info.primary_algorithm != SYMMETRIC_ALGORITHM {
            return Err(unsafe_key("is not a symmetric encrypt and decrypt key"));
        }
        if info.primary_state != ENABLED {
            return Err(KeyError::denied(
                format!(
                    "The Cloud KMS key's primary version is {}.",
                    info.primary_state
                ),
                "Enable or restore the primary key version in Cloud KMS.",
            ));
        }
        prove_aad_binding(self, PROBE_DOMAIN, unsafe_key)
    }
}

impl<A: GcpKmsApi> KeyPort for GcpKms<A> {
    fn backend(&self) -> KeyBackendKind {
        KeyBackendKind::GcpKms
    }

    fn key_ref(&self) -> &str {
        &self.key_ref
    }

    fn root_wrap(&self, aad: &[u8], secret: &[u8]) -> Result<WrappedRootSecret, KeyError> {
        let ciphertext = self
            .api
            .encrypt(&self.key_name, aad, secret)
            .map_err(|f| fault(KmsCall::Encrypt, f))?;
        Ok(WrappedRootSecret {
            backend: KeyBackendKind::GcpKms,
            key_ref: self.key_ref.clone(),
            ciphertext: B64.encode(ciphertext),
        })
    }

    fn root_unwrap(
        &self,
        aad: &[u8],
        wrapped: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError> {
        if wrapped.backend != KeyBackendKind::GcpKms || wrapped.key_ref != self.key_ref {
            return Err(foreign_key());
        }
        let ciphertext = B64
            .decode(wrapped.ciphertext.as_bytes())
            .map_err(|_| altered())?;
        self.api
            .decrypt(&self.key_name, aad, &ciphertext)
            .map_err(|f| fault(KmsCall::Decrypt, f))
    }

    /// Creates a key version and makes it primary; earlier versions keep decrypting.
    fn rotate_root(&self) -> Result<u32, KeyError> {
        let created = self
            .api
            .create_version(&self.key_name)
            .map_err(|f| fault(KmsCall::Rotate, f))?;
        let version_id = created
            .strip_prefix(self.key_name.as_str())
            .and_then(|rest| rest.strip_prefix(VERSION_SEGMENT))
            .ok_or_else(|| malformed("a version of another key"))?;
        let version = version_id
            .parse::<u32>()
            .map_err(|_| malformed("a version id that is not a number"))?;
        self.api
            .set_primary_version(&self.key_name, version_id)
            .map_err(|f| fault(KmsCall::Rotate, f))?;
        Ok(version)
    }
}

/// `projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>`.
pub(crate) fn check_key_name(name: &str) -> Result<(), KeyError> {
    let segments: Vec<&str> = name.split('/').collect();
    let well_formed = segments.len() == NAME_LABELS.len().saturating_mul(2)
        && segments.chunks(2).zip(NAME_LABELS).all(
            |(pair, label)| matches!(pair, [l, value] if *l == label && is_resource_id(value)),
        );
    if well_formed {
        return Ok(());
    }
    Err(KeyError::invalid(
        format!("`{name}` is not a Cloud KMS crypto key name."),
        "Use projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>, \
         without a cryptoKeyVersions suffix.",
    ))
}

fn is_resource_id(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn fault(call: KmsCall, fault: CloudFault) -> KeyError {
    let (failure, message) = match &fault {
        CloudFault::Service(code) => (classify(call, code), format!("Cloud KMS answered {code}.")),
        CloudFault::Transport(detail) => (
            KeyFailure::Unavailable,
            format!("Cloud KMS is unreachable: {detail}."),
        ),
    };
    match failure {
        KeyFailure::Unavailable => KeyError::unavailable(
            message,
            "Check that Cloud KMS is reachable and that the server's Google Cloud credentials \
             are valid and allowed to use the key; the server retries.",
        ),
        KeyFailure::Denied => KeyError::denied(
            message,
            "The Cloud KMS key version was disabled, destroyed or scheduled for destruction; \
             restore it.",
        ),
        KeyFailure::Integrity => altered(),
        KeyFailure::Invalid => KeyError::invalid(
            message,
            "Check the Cloud KMS key name and that the key is a symmetric encrypt and decrypt \
             key.",
        ),
    }
}

/// `Denied` is kept for answers about the key itself (`FAILED_PRECONDITION`: the version is
/// disabled, destroyed or scheduled for destruction; or the key is gone after a successful
/// start), the only failures that can come from a key owner revoking it. Credentials,
/// permissions, quota and service faults are transient and never count toward deletion.
/// `NOT_FOUND` at start is a wrong name; `INVALID_ARGUMENT` on decrypt is a ciphertext or AAD
/// that does not authenticate.
fn classify(call: KmsCall, code: &str) -> KeyFailure {
    match code {
        "FAILED_PRECONDITION" => KeyFailure::Denied,
        "NOT_FOUND" if call == KmsCall::Describe => KeyFailure::Invalid,
        "NOT_FOUND" => KeyFailure::Denied,
        "INVALID_ARGUMENT" if call == KmsCall::Decrypt => KeyFailure::Integrity,
        "INVALID_ARGUMENT" | "OUT_OF_RANGE" | "UNIMPLEMENTED" | "ALREADY_EXISTS" => {
            KeyFailure::Invalid
        }
        _ => KeyFailure::Unavailable,
    }
}

fn altered() -> KeyError {
    KeyError::integrity(
        "Wrapped key did not authenticate under the Cloud KMS key.",
        "Check that the record belongs to this organisation and was not altered.",
    )
}

fn malformed(detail: &str) -> KeyError {
    KeyError::unavailable(
        format!("Cloud KMS reply was malformed: it named {detail}."),
        "Retry; check that the server talks to Cloud KMS.",
    )
}

fn unsafe_key(detail: &str) -> KeyError {
    KeyError::invalid(
        format!("The Cloud KMS key {detail}."),
        "Use a key with purpose ENCRYPT_DECRYPT and algorithm GOOGLE_SYMMETRIC_ENCRYPTION.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_cloud_kms_answers() {
        use KmsCall::{Decrypt, Describe, Encrypt, Rotate};
        assert_eq!(classify(Decrypt, "FAILED_PRECONDITION"), KeyFailure::Denied);
        assert_eq!(classify(Encrypt, "NOT_FOUND"), KeyFailure::Denied);
        assert_eq!(classify(Describe, "NOT_FOUND"), KeyFailure::Invalid);
        assert_eq!(classify(Decrypt, "INVALID_ARGUMENT"), KeyFailure::Integrity);
        assert_eq!(classify(Encrypt, "INVALID_ARGUMENT"), KeyFailure::Invalid);
        for transient in [
            "PERMISSION_DENIED",
            "UNAUTHENTICATED",
            "RESOURCE_EXHAUSTED",
            "UNAVAILABLE",
            "DEADLINE_EXCEEDED",
            "INTERNAL",
            "ABORTED",
            "UNKNOWN",
        ] {
            assert_eq!(
                classify(Rotate, transient),
                KeyFailure::Unavailable,
                "{transient}"
            );
        }
    }

    #[test]
    fn accepts_crypto_key_names_only() {
        assert!(
            check_key_name("projects/p-1/locations/global/keyRings/grdr/cryptoKeys/root").is_ok()
        );
        for bad in [
            "projects/p/locations/global/keyRings/grdr/cryptoKeys/root/cryptoKeyVersions/1",
            "projects/p/locations/global/keyRings/grdr",
            "projects/p/locations/global/keyRings//cryptoKeys/root",
            "projects/p/locations/global/keyRings/../cryptoKeys/root",
            "folders/p/locations/global/keyRings/grdr/cryptoKeys/root",
            "",
        ] {
            assert!(check_key_name(bad).is_err(), "{bad}");
        }
    }
}
