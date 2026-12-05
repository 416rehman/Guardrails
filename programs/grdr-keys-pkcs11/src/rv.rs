// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Maps PKCS#11 return values to the Keys port's failure classes. The class decides the
//! organisation's key state, so a transient HSM fault must never read as a revoked key.

use cryptoki::error::{Error, RvError};

use grdr_ports::{KeyError, KeyFailure};

/// Return values that mean the device, the session or the login is gone for now; the helper
/// reopens its session on the next call.
const UNAVAILABLE: &[RvError] = &[
    RvError::CryptokiNotInitialized,
    RvError::DeviceError,
    RvError::DeviceMemory,
    RvError::DeviceRemoved,
    RvError::FunctionCanceled,
    RvError::FunctionFailed,
    RvError::GeneralError,
    RvError::HostMemory,
    RvError::PinExpired,
    RvError::PinIncorrect,
    RvError::PinLocked,
    RvError::SessionClosed,
    RvError::SessionCount,
    RvError::SessionHandleInvalid,
    RvError::TokenNotPresent,
    RvError::TokenNotRecognized,
    RvError::UserNotLoggedIn,
];
/// The ciphertext or its associated data did not authenticate.
const INTEGRITY: &[RvError] = &[
    RvError::EncryptedDataInvalid,
    RvError::EncryptedDataLenRange,
];
/// The key was deleted or may no longer decrypt.
const DENIED: &[RvError] = &[
    RvError::KeyFunctionNotPermitted,
    RvError::KeyHandleInvalid,
    RvError::ObjectHandleInvalid,
];

/// Return values some tokens give for a failed tag check as well as for a failing device.
const AMBIGUOUS: &[RvError] = &[RvError::GeneralError, RvError::FunctionFailed];

pub(crate) fn classify(rv: RvError) -> KeyFailure {
    if UNAVAILABLE.contains(&rv) {
        KeyFailure::Unavailable
    } else if INTEGRITY.contains(&rv) {
        KeyFailure::Integrity
    } else if DENIED.contains(&rv) {
        KeyFailure::Denied
    } else {
        KeyFailure::Invalid
    }
}

/// True for a decrypt failure that may be either a bad tag or a failing device.
pub(crate) fn is_ambiguous(err: &Error) -> bool {
    matches!(err, Error::Pkcs11(rv, _) if AMBIGUOUS.contains(rv))
}

/// A failed HSM call as a `KeyError`. Only the return value's name enters the message.
pub(crate) fn hsm_error(action: &str, err: Error) -> KeyError {
    let Error::Pkcs11(rv, _) = err else {
        return KeyError::invalid(
            format!("The PKCS#11 module could not {action}: {err}."),
            "Check the module path and that it is the HSM vendor's PKCS#11 library.",
        );
    };
    let message = format!("The HSM could not {action}: {rv:?}.");
    match classify(rv) {
        KeyFailure::Unavailable => KeyError::unavailable(
            message,
            "Check that the HSM is reachable, the token is present and the PIN is valid; \
             the server retries.",
        ),
        KeyFailure::Integrity => KeyError::integrity(
            message,
            "Check that the record belongs to this organisation and was not altered.",
        ),
        KeyFailure::Denied => KeyError::denied(
            message,
            "The root key was deleted or may no longer decrypt; restore it in the HSM.",
        ),
        KeyFailure::Invalid => KeyError::invalid(
            message,
            "Check that the token supports AES-256 keys and AES-GCM (CKM_AES_GCM).",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptoki::context::Function;

    #[test]
    fn transient_faults_never_read_as_revocation() {
        assert_eq!(classify(RvError::DeviceRemoved), KeyFailure::Unavailable);
        assert_eq!(
            classify(RvError::SessionHandleInvalid),
            KeyFailure::Unavailable
        );
        assert_eq!(classify(RvError::PinExpired), KeyFailure::Unavailable);
        assert_eq!(
            classify(RvError::EncryptedDataInvalid),
            KeyFailure::Integrity
        );
        assert_eq!(classify(RvError::KeyHandleInvalid), KeyFailure::Denied);
        assert_eq!(classify(RvError::MechanismInvalid), KeyFailure::Invalid);
    }

    #[test]
    fn messages_name_the_return_value_only() {
        let err = hsm_error(
            "decrypt",
            Error::Pkcs11(RvError::EncryptedDataInvalid, Function::Decrypt),
        );
        assert_eq!(err.failure, KeyFailure::Integrity);
        assert!(err.error.message.contains("EncryptedDataInvalid"));
    }

    #[test]
    fn only_general_failures_need_a_probe_to_classify() {
        assert!(is_ambiguous(&Error::Pkcs11(
            RvError::GeneralError,
            Function::Decrypt
        )));
        assert!(!is_ambiguous(&Error::Pkcs11(
            RvError::DeviceRemoved,
            Function::Decrypt
        )));
        assert!(!is_ambiguous(&Error::NotSupported));
    }
}
