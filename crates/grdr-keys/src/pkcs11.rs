// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `pkcs11` root key back end: the root key stays in a hardware security module, reached
//! through the `grdr-keys-pkcs11` helper over a local Unix socket so no vendor PKCS#11 module
//! is ever loaded into the server. Each call opens its own connection, so a restarted helper
//! is picked up on the next call and a stopped one reads as `Unavailable`. The helper loads
//! vendor code, so only the class of its failures is taken from it; the wording is the
//! server's own.

use std::path::PathBuf;

use grdr_ports::{KeyBackendKind, KeyError, KeyPort, RootBinding, SecretBytes, WrappedRootSecret};

use crate::foreign_key_error;
use crate::pkcs11_wire::{
    HelperReply, HelperRequest, PROTOCOL_VERSION, WireBytes, WireFailure, is_valid_key_ref,
};

/// Where the helper listens and how long one call may take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkcs11Endpoint {
    pub socket: PathBuf,
    pub request_timeout_ms: u64,
    pub max_frame_bytes: usize,
}

pub struct Pkcs11Helper {
    endpoint: Pkcs11Endpoint,
    key_ref: String,
}

impl Pkcs11Helper {
    /// Asks the helper which root key it holds. Fails `Unavailable` while the helper is down.
    pub fn connect(endpoint: Pkcs11Endpoint) -> Result<Self, KeyError> {
        let mut helper = Self {
            endpoint,
            key_ref: String::new(),
        };
        match helper.call(&HelperRequest::Describe)? {
            HelperReply::Described { protocol, .. } if protocol != PROTOCOL_VERSION => {
                Err(KeyError::invalid(
                    format!(
                        "The PKCS#11 helper speaks protocol {protocol}; the server speaks \
                         {PROTOCOL_VERSION}."
                    ),
                    "Run the grdr-keys-pkcs11 helper from the same release as the server.",
                ))
            }
            HelperReply::Described { key_ref, .. } if is_valid_key_ref(&key_ref) => {
                helper.key_ref = key_ref;
                Ok(helper)
            }
            HelperReply::Described { .. } => Err(KeyError::invalid(
                "The PKCS#11 helper named its root key with an identity that is not a \
                 PKCS#11 URI.",
                "Run the grdr-keys-pkcs11 helper from the same release as the server.",
            )),
            _ => Err(unexpected_reply()),
        }
    }

    fn call(&self, request: &HelperRequest) -> Result<HelperReply, KeyError> {
        match exchange(&self.endpoint, request)? {
            HelperReply::Failed(err) => Err(helper_failure(err.failure)),
            other => Ok(other),
        }
    }
}

impl KeyPort for Pkcs11Helper {
    fn backend(&self) -> KeyBackendKind {
        KeyBackendKind::Pkcs11
    }

    fn key_ref(&self) -> &str {
        &self.key_ref
    }

    fn root_wrap(
        &self,
        binding: &RootBinding<'_>,
        secret: &[u8],
    ) -> Result<WrappedRootSecret, KeyError> {
        let request = HelperRequest::Wrap {
            key_ref: self.key_ref.clone(),
            aad: WireBytes::copy_of(&binding.aad()),
            secret: WireBytes::copy_of(secret),
        };
        match self.call(&request)? {
            HelperReply::Wrapped { ciphertext } => Ok(WrappedRootSecret {
                backend: KeyBackendKind::Pkcs11,
                key_ref: self.key_ref.clone(),
                ciphertext,
            }),
            _ => Err(unexpected_reply()),
        }
    }

    fn root_unwrap(
        &self,
        binding: &RootBinding<'_>,
        wrapped: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError> {
        if wrapped.backend != KeyBackendKind::Pkcs11 || wrapped.key_ref != self.key_ref {
            return Err(foreign_key_error());
        }
        let request = HelperRequest::Unwrap {
            key_ref: self.key_ref.clone(),
            aad: WireBytes::copy_of(&binding.aad()),
            ciphertext: wrapped.ciphertext.clone(),
        };
        match self.call(&request)? {
            HelperReply::Unwrapped { secret } => Ok(SecretBytes::new(secret.into_inner())),
            _ => Err(unexpected_reply()),
        }
    }

    fn rotate_root(&self) -> Result<u32, KeyError> {
        let request = HelperRequest::Rotate {
            key_ref: self.key_ref.clone(),
        };
        match self.call(&request)? {
            HelperReply::Rotated { version } => Ok(version),
            _ => Err(unexpected_reply()),
        }
    }
}

/// One request and its reply, all within `request_timeout_ms` from the connect.
#[cfg(unix)]
fn exchange(endpoint: &Pkcs11Endpoint, request: &HelperRequest) -> Result<HelperReply, KeyError> {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    use crate::pkcs11_wire::{DeadlineStream, FrameError, encode_frame, read_frame};

    let frame =
        encode_frame(request, endpoint.max_frame_bytes).map_err(|e| request_frame_failure(&e))?;
    let timeout = Duration::from_millis(endpoint.request_timeout_ms.max(1));
    let stream = UnixStream::connect(&endpoint.socket).map_err(|e| {
        KeyError::unavailable(
            format!(
                "Cannot reach the PKCS#11 helper at {}: {e}.",
                endpoint.socket.display()
            ),
            "Start the grdr-keys-pkcs11 helper; the server retries.",
        )
    })?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| frame_failure(&FrameError::Io(std::io::ErrorKind::InvalidInput.into())))?;
    let mut io = DeadlineStream::new(&stream, deadline);
    io.write_all(&frame)
        .and_then(|()| io.flush())
        .map_err(|e| frame_failure(&FrameError::Io(e)))?;
    read_frame(&mut io, endpoint.max_frame_bytes).map_err(|e| frame_failure(&e))
}

#[cfg(not(unix))]
fn exchange(_endpoint: &Pkcs11Endpoint, _request: &HelperRequest) -> Result<HelperReply, KeyError> {
    Err(KeyError::invalid(
        "The pkcs11 Keys back end needs a Unix socket to its helper.",
        "Run the server and the grdr-keys-pkcs11 helper on Linux.",
    ))
}

/// Local request encoding failures (oversized secret/aad or unserializable input) are
/// permanent input errors rather than a missing helper.
#[cfg(unix)]
fn request_frame_failure(err: &crate::pkcs11_wire::FrameError) -> KeyError {
    match err {
        crate::pkcs11_wire::FrameError::TooLarge { .. }
        | crate::pkcs11_wire::FrameError::Malformed => KeyError::invalid(
            format!("The request for the PKCS#11 helper could not be framed: {err}."),
            "Reduce the secret or binding size, or raise server.keys.kms_max_response_bytes.",
        ),
        crate::pkcs11_wire::FrameError::Io(_) => frame_failure(err),
    }
}

/// A broken, slow or garbled exchange is transient: the helper may be restarting.
#[cfg(unix)]
fn frame_failure(err: &crate::pkcs11_wire::FrameError) -> KeyError {
    KeyError::unavailable(
        format!("The PKCS#11 helper call failed: {err}."),
        "Check that the grdr-keys-pkcs11 helper is running and healthy; the server retries.",
    )
}

/// The server's own wording for a failure the helper reported; the detail is in its log.
fn helper_failure(failure: WireFailure) -> KeyError {
    match failure {
        WireFailure::Unavailable => KeyError::unavailable(
            "The PKCS#11 helper cannot use the HSM right now.",
            "Check the grdr-keys-pkcs11 helper's log and that the HSM is reachable; the \
             server retries.",
        ),
        WireFailure::Denied => KeyError::denied(
            "The HSM refused to use the root key.",
            "Check the root key in the HSM and the grdr-keys-pkcs11 helper's log.",
        ),
        WireFailure::Integrity => KeyError::integrity(
            "A wrapped key did not authenticate under the HSM root key.",
            "Check that the record belongs to this organisation and was not altered.",
        ),
        WireFailure::Invalid => KeyError::invalid(
            "The PKCS#11 helper refused the request.",
            "Fix the problem the grdr-keys-pkcs11 helper's log names.",
        ),
    }
}

fn unexpected_reply() -> KeyError {
    KeyError::unavailable(
        "The PKCS#11 helper answered with the wrong kind of reply.",
        "Run the grdr-keys-pkcs11 helper from the same release as the server.",
    )
}

#[cfg(all(test, unix))]
#[path = "pkcs11_tests.rs"]
mod tests;
