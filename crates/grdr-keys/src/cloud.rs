// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the cloud KMS back ends share: the reduced shape of a failed call, the bounded wait
//! for a new key version, and the start-up probe that proves a key enforces the organisation
//! and version binding.

use std::time::{Duration, Instant};

use grdr_ports::{KeyError, KeyFailure, KeyPort, RootBinding};
use grdr_schema::limits::ServerKeysLimits;

use crate::cipher::AesKey;

/// Probe bindings use an organisation no `OrgId` can spell (`:` is refused), so a probe is
/// never mistaken for an organisation's KEK. A key policy that pins `grdr:org` allows it too.
pub const PROBE_ORGANISATION: &str = "grdr:probe";

/// Longest error code kept from a reply; real codes are well under it.
const MAX_CODE_LEN: usize = 64;

/// A cloud KMS call that did not succeed, reduced to what classification needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloudFault {
    /// The service answered with an error code: an AWS KMS exception name such as
    /// `DisabledException`, or a `google.rpc.Code` name such as `FAILED_PRECONDITION`. The
    /// service's message is untrusted and is not kept; build it with [`CloudFault::service`].
    Service(String),
    /// No usable answer. Only the category is kept: SDK and credential-provider errors can
    /// carry profile paths, process output or token-endpoint bodies.
    Transport(TransportFault),
}

/// Why a call got no usable answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportFault {
    /// No answer within `kms_connect_timeout_ms` plus `kms_request_timeout_ms`.
    Timeout,
    /// No connection: DNS, TCP, TLS or a dropped connection.
    Connect,
    /// The server's cloud credentials could not be loaded or refreshed.
    Credentials,
    /// The request could not be built or sent.
    Request,
    /// The reply was not a well-formed answer, failed its checksum, or named another key.
    MalformedReply,
    /// The reply was larger than `kms_max_response_bytes`.
    TooLarge,
    /// The back end's client runtime shut down.
    Stopped,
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

/// How long `rotate_root` waits for a cloud KMS to finish a new key version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationWait {
    pub timeout: Duration,
    pub poll: Duration,
}

impl CloudFault {
    /// Keeps a reply's error code only when it looks like one (letters, digits, `_`, `.`,
    /// `#`, `:`, at most 64 bytes), so a hostile or broken endpoint cannot put text in logs.
    pub fn service(code: &str) -> Self {
        let plain = !code.is_empty()
            && code.len() <= MAX_CODE_LEN
            && code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'#' | b':'));
        if plain {
            Self::Service(code.to_owned())
        } else {
            Self::Transport(TransportFault::MalformedReply)
        }
    }
}

impl TransportFault {
    pub fn describe(self) -> &'static str {
        match self {
            Self::Timeout => "did not answer in time",
            Self::Connect => "could not be reached",
            Self::Credentials => "could not be called: the server's credentials did not load",
            Self::Request => "could not be called: the request could not be sent",
            Self::MalformedReply => {
                "sent a reply that is malformed, failed its checksum or \
                                     names another key"
            }
            Self::TooLarge => "sent a reply larger than server.keys.kms_max_response_bytes",
            Self::Stopped => "client stopped",
        }
    }
}

impl RotationWait {
    pub fn from_limits(limits: &ServerKeysLimits) -> Self {
        Self {
            timeout: Duration::from_secs(limits.kms_rotation_timeout_s),
            poll: Duration::from_millis(limits.kms_rotation_poll_ms),
        }
    }

    /// Polls `done` until it answers true (`Ok(true)`), fails, or the timeout passes
    /// (`Ok(false)`).
    pub(crate) fn until<E>(&self, mut done: impl FnMut() -> Result<bool, E>) -> Result<bool, E> {
        let started = Instant::now();
        loop {
            if done()? {
                return Ok(true);
            }
            if started.elapsed().saturating_add(self.poll) > self.timeout {
                return Ok(false);
            }
            std::thread::sleep(self.poll);
        }
    }
}

/// Wraps a fresh probe under one binding and checks that it opens under that binding only:
/// the same organisation with another version must fail as `Integrity`. The organisation
/// travels in the same bound context, and the port kit checks both. `flaw` turns what went
/// wrong into the back end's own configuration error.
pub(crate) fn prove_binding(
    port: &dyn KeyPort,
    flaw: impl Fn(&str) -> KeyError,
) -> Result<(), KeyError> {
    let probe = AesKey::generate()
        .map_err(|_| KeyError::unavailable("No entropy for a probe.", "Retry."))?;
    let binding = RootBinding {
        organisation: PROBE_ORGANISATION,
        kek_version: 0,
    };
    let wrapped = port.root_wrap(&binding, probe.expose())?;
    if port.root_unwrap(&binding, &wrapped)?.expose() != probe.expose() {
        return Err(flaw("did not return the probe it encrypted"));
    }
    let other = RootBinding {
        kek_version: 1,
        ..binding
    };
    match port.root_unwrap(&other, &wrapped) {
        Err(e) if e.failure == KeyFailure::Integrity => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(flaw("ignores the bound context")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_plain_error_codes() {
        assert_eq!(
            CloudFault::service("DisabledException"),
            CloudFault::Service("DisabledException".into())
        );
        for hostile in [
            "",
            "Disabled Exception",
            "x
Injected: yes",
            &"A".repeat(65),
        ] {
            assert_eq!(
                CloudFault::service(hostile),
                CloudFault::Transport(TransportFault::MalformedReply),
                "{hostile}"
            );
        }
    }

    #[test]
    fn waiting_stops_at_the_timeout() {
        let wait = RotationWait {
            timeout: Duration::from_millis(30),
            poll: Duration::from_millis(5),
        };
        let mut polls = 0_u32;
        let done = wait.until(|| -> Result<bool, ()> {
            polls = polls.saturating_add(1);
            Ok(false)
        });
        assert_eq!(done, Ok(false));
        assert!(polls >= 2);
        let mut left = 2_u32;
        let done = wait.until(|| -> Result<bool, ()> {
            left = left.saturating_sub(1);
            Ok(left == 0)
        });
        assert_eq!(done, Ok(true));
    }
}
