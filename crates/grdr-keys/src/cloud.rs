// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the cloud KMS back ends share: the reduced shape of a failed call and the start-up
//! probe that proves a key enforces the organisation and version binding.

use grdr_ports::{KeyError, KeyFailure, KeyPort};

use crate::cipher::{AesKey, bound_aad};

/// A cloud KMS call that did not succeed, reduced to what classification needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloudFault {
    /// The service answered with an error code: an AWS KMS exception name such as
    /// `DisabledException`, or a `google.rpc.Code` name such as `FAILED_PRECONDITION`. The
    /// service's message is untrusted and is not kept.
    Service(String),
    /// No usable answer: connection, TLS, timeout, credentials or an unreadable reply.
    Transport(String),
}

/// The call that failed. One error code can mean a wrong setting at start and a key the
/// owner removed later, so classification looks at both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KmsCall {
    Describe,
    Encrypt,
    Decrypt,
    Rotate,
}

/// Wraps a fresh probe under one AAD and checks that it opens under that AAD only.
/// `flaw` turns what went wrong into the back end's own configuration error.
pub(crate) fn prove_aad_binding(
    port: &dyn KeyPort,
    domain: &[u8],
    flaw: impl Fn(&str) -> KeyError,
) -> Result<(), KeyError> {
    let probe = AesKey::generate()
        .map_err(|_| KeyError::unavailable("No entropy for a probe.", "Retry."))?;
    let aad = bound_aad(&[domain, b"a"]);
    let other_aad = bound_aad(&[domain, b"b"]);
    let wrapped = port.root_wrap(&aad, probe.expose())?;
    if port.root_unwrap(&aad, &wrapped)?.expose() != probe.expose() {
        return Err(flaw("did not return the probe it encrypted"));
    }
    match port.root_unwrap(&other_aad, &wrapped) {
        Err(e) if e.failure == KeyFailure::Integrity => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(flaw("ignores the bound context")),
    }
}
