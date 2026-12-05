// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! How AWS KMS answers map to `KeyFailure`. `Denied` starts the clock toward deleting a
//! customer-managed organisation, so it is kept for answers that can only mean the key owner
//! turned the key off; anything that could be passing is `Unavailable`.

use grdr_ports::KeyFailure;

use crate::cloud::KmsCall;

/// Key states that only the key owner can cause and that stop the key from working.
const OWNER_STATES: [&str; 4] = [
    "Disabled",
    "PendingDeletion",
    "PendingReplicaDeletion",
    "PendingImport",
];

/// `KMSInvalidStateException` is not classified here: the back end reads the key's state.
/// Credentials, permissions (`AccessDeniedException`), throttling, conflicts, custom key
/// store and service faults are transient and never count toward deletion.
/// `NotFoundException` at start is a wrong ARN; later it is a deleted key.
/// `LimitExceededException` on a rotation is the per-key cap on on-demand rotations, which
/// no retry lifts.
pub(crate) fn classify(call: KmsCall, code: &str) -> KeyFailure {
    match code {
        "DisabledException" => KeyFailure::Denied,
        "NotFoundException" if call == KmsCall::Describe => KeyFailure::Invalid,
        "NotFoundException" => KeyFailure::Denied,
        "InvalidCiphertextException" | "IncorrectKeyException" if call == KmsCall::Decrypt => {
            KeyFailure::Integrity
        }
        "LimitExceededException" if call == KmsCall::Rotate => KeyFailure::Invalid,
        "InvalidArnException"
        | "InvalidKeyUsageException"
        | "ValidationException"
        | "UnsupportedOperationException"
        | "InvalidCiphertextException"
        | "IncorrectKeyException" => KeyFailure::Invalid,
        _ => KeyFailure::Unavailable,
    }
}

/// `Disabled`, `PendingDeletion`, `PendingReplicaDeletion` and `PendingImport` are the
/// owner's doing: `Denied`. `Creating`, `Updating`, `Unavailable` (a disconnected custom key
/// store) and any state AWS adds later pass on their own: `Unavailable`.
pub(crate) fn key_state_failure(state: &str) -> KeyFailure {
    if OWNER_STATES.contains(&state) {
        KeyFailure::Denied
    } else {
        KeyFailure::Unavailable
    }
}

/// The state as written by AWS KMS when it is a plain word, so a reply cannot put text in
/// logs.
pub(crate) fn plain_state(state: &str) -> &str {
    let plain =
        !state.is_empty() && state.len() <= 32 && state.bytes().all(|b| b.is_ascii_alphanumeric());
    if plain { state } else { "in an unknown state" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use KmsCall::{Decrypt, Describe, Encrypt, Rotate};

    #[test]
    fn classifies_aws_kms_answers() {
        assert_eq!(classify(Decrypt, "DisabledException"), KeyFailure::Denied);
        assert_eq!(classify(Decrypt, "NotFoundException"), KeyFailure::Denied);
        assert_eq!(classify(Describe, "NotFoundException"), KeyFailure::Invalid);
        assert_eq!(
            classify(Decrypt, "InvalidCiphertextException"),
            KeyFailure::Integrity
        );
        assert_eq!(
            classify(Decrypt, "IncorrectKeyException"),
            KeyFailure::Integrity
        );
        assert_eq!(
            classify(Encrypt, "InvalidKeyUsageException"),
            KeyFailure::Invalid
        );
        assert_eq!(
            classify(Rotate, "LimitExceededException"),
            KeyFailure::Invalid
        );
        for transient in [
            "AccessDeniedException",
            "ExpiredTokenException",
            "UnrecognizedClientException",
            "ThrottlingException",
            "LimitExceededException",
            "ConflictException",
            "KeyUnavailableException",
            "DependencyTimeoutException",
            "KMSInternalException",
            "CustomKeyStoreInvalidStateException",
        ] {
            assert_eq!(
                classify(Decrypt, transient),
                KeyFailure::Unavailable,
                "{transient}"
            );
        }
    }

    #[test]
    fn only_owner_states_are_denied() {
        for state in OWNER_STATES {
            assert_eq!(key_state_failure(state), KeyFailure::Denied, "{state}");
        }
        for state in ["Enabled", "Creating", "Updating", "Unavailable", "NewState"] {
            assert_eq!(key_state_failure(state), KeyFailure::Unavailable, "{state}");
        }
    }

    #[test]
    fn prints_plain_states_only() {
        assert_eq!(plain_state("PendingDeletion"), "PendingDeletion");
        assert_eq!(plain_state("x\nInjected"), "in an unknown state");
        assert_eq!(plain_state(""), "in an unknown state");
    }
}
