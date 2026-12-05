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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyBackendKind {
    Local,
    OpenbaoTransit,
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

/// Plaintext key material that is wiped on drop and never printed. Deliberately not
/// `PartialEq`: compare secrets with a constant-time comparison where one is needed.
pub struct SecretBytes(Vec<u8>);

pub trait KeyPort: Send + Sync {
    fn backend(&self) -> KeyBackendKind;

    /// Stable identity of the root key, recorded beside each wrapped secret.
    fn key_ref(&self) -> &str;

    /// Wraps `secret` under the current root key version, bound to `aad`.
    fn root_wrap(&self, aad: &[u8], secret: &[u8]) -> Result<WrappedRootSecret, KeyError>;

    /// Unwraps a secret wrapped by any retained root key version, checking `aad`.
    fn root_unwrap(&self, aad: &[u8], wrapped: &WrappedRootSecret)
    -> Result<SecretBytes, KeyError>;

    /// Starts a new root key version; returns it. Earlier versions keep unwrapping.
    fn rotate_root(&self) -> Result<u32, KeyError>;
}

impl KeyBackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::OpenbaoTransit => "openbao_transit",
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
