// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! How Cloud KMS answers map to `KeyFailure`. `Denied` starts the clock toward deleting a
//! customer-managed organisation, so it is kept for answers that can only mean the key owner
//! turned the key off; anything that could be passing is `Unavailable`.

use grdr_ports::KeyFailure;

use crate::cloud::KmsCall;

pub(crate) const FAILED_PRECONDITION: &str = "FAILED_PRECONDITION";
pub(crate) const PERMISSION_DENIED: &str = "PERMISSION_DENIED";

/// Version states that only the key owner can cause and that stop the version from working.
const OWNER_STATES: [&str; 3] = ["DISABLED", "DESTROYED", "DESTROY_SCHEDULED"];

/// `FAILED_PRECONDITION` is not classified here: the back end reads the primary version's
/// state. Credentials, permissions, quota and service faults are transient and never count
/// toward deletion. `NOT_FOUND` at start is a wrong name; later the key is gone.
/// `INVALID_ARGUMENT` on decrypt is a ciphertext or AAD that does not authenticate.
pub(crate) fn classify(call: KmsCall, code: &str) -> KeyFailure {
    match code {
        "NOT_FOUND" if call == KmsCall::Describe => KeyFailure::Invalid,
        "NOT_FOUND" => KeyFailure::Denied,
        "INVALID_ARGUMENT" if call == KmsCall::Decrypt => KeyFailure::Integrity,
        "INVALID_ARGUMENT" | "OUT_OF_RANGE" | "UNIMPLEMENTED" | "ALREADY_EXISTS" => {
            KeyFailure::Invalid
        }
        _ => KeyFailure::Unavailable,
    }
}

/// `DISABLED`, `DESTROYED` and `DESTROY_SCHEDULED` are the owner's doing: `Denied`.
/// `ENABLED`, `PENDING_GENERATION`, `PENDING_IMPORT`, the external destruction states, a
/// missing primary and any state Cloud KMS adds later: `Unavailable`.
pub(crate) fn version_state_failure(state: &str) -> KeyFailure {
    if OWNER_STATES.contains(&state) {
        KeyFailure::Denied
    } else {
        KeyFailure::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use KmsCall::{Decrypt, Describe, Encrypt, Rotate};

    #[test]
    fn classifies_cloud_kms_answers() {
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
    fn only_owner_version_states_are_denied() {
        for state in OWNER_STATES {
            assert_eq!(version_state_failure(state), KeyFailure::Denied, "{state}");
        }
        for state in [
            "ENABLED",
            "PENDING_GENERATION",
            "PENDING_EXTERNAL_DESTRUCTION",
            "EXTERNAL_DESTRUCTION_FAILED",
            "",
        ] {
            assert_eq!(
                version_state_failure(state),
                KeyFailure::Unavailable,
                "{state}"
            );
        }
    }
}
