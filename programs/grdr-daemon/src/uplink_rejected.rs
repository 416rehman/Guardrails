// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Coded refusal type returned when the daemon rejects a check-in reply.

use grdr_model::KeyPurpose;
use grdr_wire::WireError;

pub(super) const CODE_DAEMON_CHECKIN: &str = "GRDR-DAEM-0002";
const CODE_DAEMON_CHECKIN_KEY_PURPOSE: &str = "GRDR-DAEM-0009";

/// A check-in reply the daemon refused, with the registered code that says why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckinRejected {
    pub code: &'static str,
    pub reason: String,
    /// A retry cannot fix it: the reply failed the pinned fleet trust.
    pub refusal_final: bool,
}

impl CheckinRejected {
    pub(super) fn local(detail: impl std::fmt::Display) -> Self {
        Self {
            code: CODE_DAEMON_CHECKIN,
            reason: format!("{CODE_DAEMON_CHECKIN}: {detail}"),
            refusal_final: false,
        }
    }

    pub(super) fn push_error(reason: String) -> Self {
        if reason.starts_with(crate::engine_bundle::ENGINE_UPDATE_PENDING) {
            Self {
                code: crate::engine_bundle::ENGINE_UPDATE_PENDING,
                reason,
                refusal_final: false,
            }
        } else {
            Self::local(reason)
        }
    }

    pub(super) fn key_purpose(
        signer: &str,
        purpose: KeyPurpose,
        what: &str,
        key_id_max_chars: usize,
    ) -> Self {
        let signer: String = signer.chars().take(key_id_max_chars).collect();
        Self {
            code: CODE_DAEMON_CHECKIN_KEY_PURPOSE,
            reason: format!(
                "{CODE_DAEMON_CHECKIN_KEY_PURPOSE}: check-in {what} is signed by `{signer}`, which is not trusted for {name}; add {name} to the purposes of its --pinned-key",
                name = purpose.name()
            ),
            refusal_final: true,
        }
    }

    pub(super) fn enrolment_record(reason: String) -> Self {
        Self {
            code: crate::enrolment_record::CODE_ENROLMENT,
            reason,
            refusal_final: true,
        }
    }

    pub(super) fn fleet_root(detail: impl std::fmt::Display) -> Self {
        Self {
            code: crate::fleet_root::CODE_DAEMON_FLEET_ROOT,
            reason: format!("{}: {detail}", crate::fleet_root::CODE_DAEMON_FLEET_ROOT),
            refusal_final: true,
        }
    }

    pub(super) fn wire(err: &WireError) -> Self {
        Self {
            code: err.code(),
            reason: err.to_string(),
            refusal_final: true,
        }
    }
}
