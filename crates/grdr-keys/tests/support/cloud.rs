// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the AWS KMS and Cloud KMS stand-ins share.

use std::time::Duration;

use grdr_keys::RotationWait;
use grdr_schema::limits::{ServerKeysLimits, load_embedded_limits};

/// How a stand-in answers instead of serving the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// A service error code: an AWS exception name or a `google.rpc` status.
    Error(&'static str),
    /// The connection closes without an answer.
    Drop,
    /// No answer within the client's timeouts.
    Hang,
}

/// Shipped limits with timeouts short enough that a hung service fails a test quickly.
pub fn wire_limits() -> ServerKeysLimits {
    let mut limits = load_embedded_limits().unwrap().server.keys;
    limits.kms_connect_timeout_ms = 500;
    limits.kms_request_timeout_ms = 1_500;
    limits
}

/// Polls a cloud rotation every 10 ms for up to two seconds.
pub fn fast_rotation() -> RotationWait {
    RotationWait {
        timeout: Duration::from_secs(2),
        poll: Duration::from_millis(10),
    }
}
