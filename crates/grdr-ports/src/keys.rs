// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Keys port: the root level that wraps organisation KEK versions. Data keys never reach a
//! `KeyPort`; `grdr-keys` wraps them in process under an unwrapped KEK.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use grdr_model::CodedError;

pub const CODE_KEYS_UNAVAILABLE: &str = "GRDR-KEYS-0001";
pub const CODE_KEYS_DENIED: &str = "GRDR-KEYS-0002";
pub const CODE_KEYS_INTEGRITY: &str = "GRDR-KEYS-0003";
pub const CODE_KEYS_CONFIG: &str = "GRDR-KEYS-0004";

const ROOT_BINDING_DOMAIN: &[u8] = b"grdr.keys.kek.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyBackendKind {
    Local,
    OpenbaoTransit,
    Pkcs11,
    AwsKms,
    GcpKms,
}

/// Why a root operation failed; drives the organisation's key state, not only the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFailure {
    /// The back end could not be reached or answered with a transient error.
    Unavailable,
    /// The back end refused: the key was revoked, disabled or access was withdrawn.
    Denied,
    /// The wrapped material or its binding did not authenticate.
    Integrity,
    /// Configuration or input is unusable; retrying cannot help.
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyError {
    pub failure: KeyFailure,
    pub error: CodedError,
}

/// Root-wrapped secret as stored at rest. `key_ref` names the root key that wrapped it and
/// `ciphertext` is the back end's own versioned envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedRootSecret {
    pub backend: KeyBackendKind,
    pub key_ref: String,
    pub ciphertext: String,
}

/// What a root-wrapped secret is bound to: the organisation and the KEK version it protects.
/// A back end binds the secret to [`RootBinding::aad`]; one whose key owner reads an audit
/// log of the context (AWS KMS encryption context in CloudTrail) also sends the fields as
/// readable values, so a key policy can pin the organisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootBinding<'a> {
    pub organisation: &'a str,
    pub kek_version: u32,
}

/// Plaintext key material that is wiped on drop and never printed. Deliberately not
/// `PartialEq`: compare secrets with a constant-time comparison where one is needed.
pub struct SecretBytes(Vec<u8>);

pub trait KeyPort: Send + Sync {
    fn backend(&self) -> KeyBackendKind;

    /// Stable identity of the root key, recorded beside each wrapped secret.
    fn key_ref(&self) -> &str;

    /// Wraps `secret` under the current root key version, bound to `binding`.
    fn root_wrap(
        &self,
        binding: &RootBinding<'_>,
        secret: &[u8],
    ) -> Result<WrappedRootSecret, KeyError>;

    /// Unwraps a secret wrapped by any retained root key version, checking `binding`.
    fn root_unwrap(
        &self,
        binding: &RootBinding<'_>,
        wrapped: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError>;

    /// Makes a new root key version current and returns it once wraps use it. Earlier
    /// versions keep unwrapping.
    fn rotate_root(&self) -> Result<u32, KeyError>;
}

impl RootBinding<'_> {
    /// Length-prefixed domain, organisation and big-endian version, so no two bindings
    /// encode to the same bytes.
    pub fn aad(&self) -> Vec<u8> {
        let version = self.kek_version.to_be_bytes();
        let parts: [&[u8]; 3] = [ROOT_BINDING_DOMAIN, self.organisation.as_bytes(), &version];
        let mut out = Vec::new();
        for part in parts {
            let len = u32::try_from(part.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(part);
        }
        out
    }
}

impl KeyBackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::OpenbaoTransit => "openbao_transit",
            Self::Pkcs11 => "pkcs11",
            Self::AwsKms => "aws_kms",
            Self::GcpKms => "gcp_kms",
        }
    }
}

impl KeyError {
    pub fn new(failure: KeyFailure, error: CodedError) -> Self {
        Self { failure, error }
    }

    pub fn unavailable(message: impl Into<String>, next_step: impl Into<String>) -> Self {
        Self::new(
            KeyFailure::Unavailable,
            CodedError::new(CODE_KEYS_UNAVAILABLE, message, next_step),
        )
    }

    pub fn denied(message: impl Into<String>, next_step: impl Into<String>) -> Self {
        Self::new(
            KeyFailure::Denied,
            CodedError::new(CODE_KEYS_DENIED, message, next_step),
        )
    }

    pub fn integrity(message: impl Into<String>, next_step: impl Into<String>) -> Self {
        Self::new(
            KeyFailure::Integrity,
            CodedError::new(CODE_KEYS_INTEGRITY, message, next_step),
        )
    }

    pub fn invalid(message: impl Into<String>, next_step: impl Into<String>) -> Self {
        Self::new(
            KeyFailure::Invalid,
            CodedError::new(CODE_KEYS_CONFIG, message, next_step),
        )
    }
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}

impl std::error::Error for KeyError {}

impl From<KeyError> for CodedError {
    fn from(value: KeyError) -> Self {
        value.error
    }
}

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}
