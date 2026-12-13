// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `kms`/Google Cloud KMS root key back end. Encrypt, decrypt and rotate run against one
//! symmetric Cloud KMS key named by its resource name; the key never leaves Cloud KMS. The
//! binding travels as `additionalAuthenticatedData`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use grdr_ports::{
    KeyBackendKind, KeyError, KeyFailure, KeyPort, RootBinding, SecretBytes, WrappedRootSecret,
};

use crate::cloud::{CloudFault, KmsCall, RotationWait, TransportFault, prove_binding};
use crate::foreign_key_error;
use crate::gcp_fault::{FAILED_PRECONDITION, PERMISSION_DENIED, classify, version_state_failure};

const ENCRYPT_DECRYPT: &str = "ENCRYPT_DECRYPT";
const SYMMETRIC_ALGORITHM: &str = "GOOGLE_SYMMETRIC_ENCRYPTION";
const ENABLED: &str = "ENABLED";
const GENERATING: [&str; 2] = ["PENDING_GENERATION", "PENDING_IMPORT"];
const NAME_LABELS: [&str; 4] = ["projects", "locations", "keyRings", "cryptoKeys"];
pub(crate) const VERSION_SEGMENT: &str = "/cryptoKeyVersions/";

/// The parts of `GetCryptoKey` the back end reads, as Cloud KMS spells them. A key without
/// a primary version has empty `primary_*` fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcpKeyInfo {
    pub purpose: String,
    pub primary_state: String,
    pub primary_algorithm: String,
}

/// The Cloud KMS calls the back end makes. `encrypt` and `decrypt` check Cloud KMS's CRC32C
/// integrity fields both ways and that the version that encrypted belongs to `key_name`.
pub trait GcpKmsApi: Send + Sync {
    fn get_crypto_key(&self, key_name: &str) -> Result<GcpKeyInfo, CloudFault>;
    fn encrypt(&self, key_name: &str, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CloudFault>;
    fn decrypt(
        &self,
        key_name: &str,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBytes, CloudFault>;
    /// Creates a key version and returns its resource name. Software keys are usually
    /// `ENABLED` at once; HSM and external versions start `PENDING_GENERATION`.
    fn create_version(&self, key_name: &str) -> Result<String, CloudFault>;
    /// The state of a key version, named by its resource name.
    fn version_state(&self, version_name: &str) -> Result<String, CloudFault>;
    fn set_primary_version(&self, key_name: &str, version_id: &str) -> Result<(), CloudFault>;
}

pub struct GcpKms<A: GcpKmsApi> {
    api: A,
    key_name: String,
    key_ref: String,
    rotation: RotationWait,
}

impl<A: GcpKmsApi> GcpKms<A> {
    pub fn new(api: A, key_name: &str, rotation: RotationWait) -> Result<Self, KeyError> {
        check_key_name(key_name)?;
        Ok(Self {
            api,
            key_name: key_name.into(),
            key_ref: format!("gcp-kms:{key_name}"),
            rotation,
        })
    }

    /// Checks the key before first use: symmetric, for encrypt and decrypt, with an enabled
    /// primary version; then proves with a probe that the AAD is enforced. Keys in Cloud EKM
    /// (`EXTERNAL`, `EXTERNAL_VPC`) are accepted: a fault in the external key manager is
    /// `Unavailable`, never a revocation.
    pub fn verify(&self) -> Result<(), KeyError> {
        let info = self
            .api
            .get_crypto_key(&self.key_name)
            .map_err(|f| self.fault(KmsCall::Describe, f))?;
        if info.purpose != ENCRYPT_DECRYPT || info.primary_algorithm != SYMMETRIC_ALGORITHM {
            return Err(unsafe_key("is not a symmetric encrypt and decrypt key"));
        }
        if info.primary_state != ENABLED {
            return Err(state_error(&info.primary_state));
        }
        prove_binding(self, unsafe_key)
    }

    /// Turns a failed call into the organisation-facing error. `FAILED_PRECONDITION` covers
    /// a version the owner disabled or destroyed, but also a version still being generated,
    /// an external key manager fault and a Key Access Justifications refusal; only the
    /// primary version's own state tells them apart.
    fn fault(&self, call: KmsCall, fault: CloudFault) -> KeyError {
        match fault {
            CloudFault::Service(code) if code == FAILED_PRECONDITION => self.failed_precondition(),
            CloudFault::Service(code) => service_error(call, &code),
            CloudFault::Transport(fault) => transport_error(fault),
        }
    }

    fn failed_precondition(&self) -> KeyError {
        match self.api.get_crypto_key(&self.key_name) {
            Ok(info) if version_state_failure(&info.primary_state) == KeyFailure::Denied => {
                state_error(&info.primary_state)
            }
            Ok(_) => KeyError::unavailable(
                "Cloud KMS answered FAILED_PRECONDITION while the key's primary version is \
                 usable: a version still being generated, an external key manager fault or a \
                 Key Access Justifications refusal.",
                "Check the key's external key manager and justification policy; the server \
                 retries. A record wrapped under an older version stays unavailable while \
                 that version is disabled.",
            ),
            Err(_) => KeyError::unavailable(
                "Cloud KMS answered FAILED_PRECONDITION and the key's state could not be read.",
                "Check the key's versions in Cloud KMS; the server retries.",
            ),
        }
    }
}

impl<A: GcpKmsApi> KeyPort for GcpKms<A> {
    fn backend(&self) -> KeyBackendKind {
        KeyBackendKind::GcpKms
    }

    fn key_ref(&self) -> &str {
        &self.key_ref
    }

    fn root_wrap(
        &self,
        binding: &RootBinding<'_>,
        secret: &[u8],
    ) -> Result<WrappedRootSecret, KeyError> {
        let ciphertext = self
            .api
            .encrypt(&self.key_name, &binding.aad(), secret)
            .map_err(|f| self.fault(KmsCall::Encrypt, f))?;
        Ok(WrappedRootSecret {
            backend: KeyBackendKind::GcpKms,
            key_ref: self.key_ref.clone(),
            ciphertext: B64.encode(ciphertext),
        })
    }

    fn root_unwrap(
        &self,
        binding: &RootBinding<'_>,
        wrapped: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError> {
        if wrapped.backend != KeyBackendKind::GcpKms || wrapped.key_ref != self.key_ref {
            return Err(foreign_key_error());
        }
        let ciphertext = B64
            .decode(wrapped.ciphertext.as_bytes())
            .map_err(|_| altered())?;
        self.api
            .decrypt(&self.key_name, &binding.aad(), &ciphertext)
            .map_err(|f| self.fault(KmsCall::Decrypt, f))
    }

    /// Creates a key version, waits within `kms_rotation_timeout_s` until it is `ENABLED`,
    /// and makes it primary; earlier versions keep decrypting.
    fn rotate_root(&self) -> Result<u32, KeyError> {
        let rotate = |f| self.fault(KmsCall::Rotate, f);
        let created = self.api.create_version(&self.key_name).map_err(rotate)?;
        let version_id = version_id(&self.key_name, &created)
            .ok_or_else(|| transport_error(TransportFault::MalformedReply))?;
        let version = version_id
            .parse::<u32>()
            .map_err(|_| transport_error(TransportFault::MalformedReply))?;
        let mut state = String::new();
        let settled = self
            .rotation
            .until(|| {
                state = self.api.version_state(&created)?;
                Ok(!GENERATING.contains(&state.as_str()))
            })
            .map_err(rotate)?;
        if !settled {
            return Err(KeyError::unavailable(
                "The new Cloud KMS key version was not ready within \
                 server.keys.kms_rotation_timeout_s.",
                "Cloud KMS finishes the version on its own; rotate again once it is enabled.",
            ));
        }
        if state != ENABLED {
            return Err(KeyError::unavailable(
                format!(
                    "The new Cloud KMS key version is {}, not ENABLED.",
                    plain(&state)
                ),
                "Check the key's protection level and external key manager, then rotate again.",
            ));
        }
        self.api
            .set_primary_version(&self.key_name, version_id)
            .map_err(rotate)?;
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

/// The version id of `version_name` when it names a version of `key_name`.
pub(crate) fn version_id<'a>(key_name: &str, version_name: &'a str) -> Option<&'a str> {
    version_name
        .strip_prefix(key_name)
        .and_then(|rest| rest.strip_prefix(VERSION_SEGMENT))
        .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

fn is_resource_id(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn service_error(call: KmsCall, code: &str) -> KeyError {
    let message = format!("Cloud KMS answered {code}.");
    match classify(call, code) {
        KeyFailure::Unavailable if code == PERMISSION_DENIED => KeyError::unavailable(
            message,
            "Check that IAM still grants the server's service account the key roles; the \
             server retries. Withdrawn access keeps the organisation key-unavailable: to \
             revoke for good, the key owner disables or destroys the key's versions.",
        ),
        KeyFailure::Unavailable => KeyError::unavailable(
            message,
            "Check that Cloud KMS is reachable and that the server's Google Cloud credentials \
             are valid and allowed to use the key; the server retries.",
        ),
        KeyFailure::Denied => {
            KeyError::denied(message, "The Cloud KMS key is gone; restore access to it.")
        }
        KeyFailure::Integrity => altered(),
        KeyFailure::Invalid => KeyError::invalid(
            message,
            "Check the Cloud KMS key name and that the key is a symmetric encrypt and decrypt \
             key.",
        ),
    }
}

fn transport_error(fault: TransportFault) -> KeyError {
    KeyError::unavailable(
        format!("Cloud KMS {}.", fault.describe()),
        "Check that Cloud KMS is reachable and that the server's Application Default \
         Credentials load; the server retries.",
    )
}

/// A primary version that is not `ENABLED`: `Denied` when the owner disabled or destroyed
/// it, otherwise a version that is still being generated, imported or externally destroyed.
fn state_error(state: &str) -> KeyError {
    let message = format!("The Cloud KMS key's primary version is {}.", plain(state));
    match version_state_failure(state) {
        KeyFailure::Denied => KeyError::denied(
            message,
            "Enable or restore the primary key version in Cloud KMS.",
        ),
        _ => KeyError::unavailable(
            message,
            "Wait for the version to finish, or check its external key manager; the server \
             retries.",
        ),
    }
}

/// The state as written by Cloud KMS when it is a plain enum name.
fn plain(state: &str) -> &str {
    let plain = !state.is_empty()
        && state.len() <= 48
        && state
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if plain { state } else { "in an unknown state" }
}

fn altered() -> KeyError {
    KeyError::integrity(
        "Wrapped key did not authenticate under the Cloud KMS key.",
        "Check that the record belongs to this organisation and was not altered.",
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

    const KEY: &str = "projects/p-1/locations/global/keyRings/grdr/cryptoKeys/root";

    #[test]
    fn accepts_crypto_key_names_only() {
        assert!(check_key_name(KEY).is_ok());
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

    #[test]
    fn reads_version_ids_of_this_key_only() {
        assert_eq!(
            version_id(KEY, &format!("{KEY}/cryptoKeyVersions/12")),
            Some("12")
        );
        for other in [
            format!("{KEY}x/cryptoKeyVersions/1"),
            format!("{KEY}/cryptoKeyVersions/"),
            format!("{KEY}/cryptoKeyVersions/1/x"),
            "projects/q/locations/global/keyRings/grdr/cryptoKeys/root/cryptoKeyVersions/1".into(),
        ] {
            assert_eq!(version_id(KEY, &other), None, "{other}");
        }
    }
}
