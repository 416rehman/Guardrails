// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The versioned root envelope `v<version>.<token>` shared by the root back ends that version
//! their own keys (`local` and `pkcs11`).

use grdr_ports::KeyError;

pub fn root_envelope(version: u32, token: &str) -> String {
    format!("v{version}.{token}")
}

pub fn malformed_envelope_error() -> KeyError {
    KeyError::integrity(
        "Wrapped key envelope is malformed.",
        "Check that the record was not altered.",
    )
}

pub fn split_root_envelope(ciphertext: &str) -> Result<(u32, &str), KeyError> {
    let malformed = malformed_envelope_error;
    let rest = ciphertext.strip_prefix('v').ok_or_else(malformed)?;
    let (version, token) = rest.split_once('.').ok_or_else(malformed)?;
    let version: u32 = version.parse().map_err(|_| malformed())?;
    Ok((version, token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_ports::KeyFailure;

    #[test]
    fn envelopes_round_trip_and_reject_garbage() {
        let env = root_envelope(7, "abc");
        assert_eq!(split_root_envelope(&env).unwrap(), (7, "abc"));
        for bad in ["7.abc", "vx.abc", "v7abc", ""] {
            assert_eq!(
                split_root_envelope(bad).unwrap_err().failure,
                KeyFailure::Integrity,
                "{bad}"
            );
        }
    }
}
