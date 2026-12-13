// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Deterministic Windows per-service SID derivation (`S-1-5-80-...`).

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};

use crate::codes::CryptoError;

const MAX_WINDOWS_SERVICE_NAME_UTF16: usize = 256;
const SHA1_DIGEST_LEN: usize = 20;

/// Derives the Windows NT SERVICE SID (`S-1-5-80-<r0>-<r1>-<r2>-<r3>-<r4>`) for
/// `service_name` using Windows' SHA-1(UTF-16LE(UPPERCASE(name))) rule.
pub fn derive_windows_service_sid(service_name: &str) -> Result<String, CryptoError> {
    let trimmed = service_name.trim();
    if trimmed.is_empty()
        || trimmed != service_name
        || trimmed.contains('\\')
        || trimmed.contains('/')
        || trimmed.contains('\0')
    {
        return Err(CryptoError::Serialization(format!(
            "invalid Windows service name `{service_name}`"
        )));
    }

    let upper = trimmed.to_uppercase();
    let utf16: Vec<u16> = upper.encode_utf16().collect();
    if utf16.is_empty() || utf16.len() > MAX_WINDOWS_SERVICE_NAME_UTF16 {
        return Err(CryptoError::Serialization(format!(
            "Windows service name `{service_name}` exceeds maximum UTF-16 length"
        )));
    }

    let mut bytes = Vec::with_capacity(utf16.len().saturating_mul(2));
    for unit in utf16 {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }

    let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, &bytes);
    let raw = hash.as_ref();
    if raw.len() != SHA1_DIGEST_LEN {
        return Err(CryptoError::Serialization(
            "unexpected SHA-1 digest length for Windows service SID".to_owned(),
        ));
    }

    let (chunks, remainder) = raw.as_chunks::<4>();
    if !remainder.is_empty() || chunks.len() != 5 {
        return Err(CryptoError::Serialization(
            "unexpected SHA-1 digest layout for Windows service SID".to_owned(),
        ));
    }
    let mut words = [0_u32; 5];
    for (slot, chunk) in words.iter_mut().zip(chunks) {
        *slot = u32::from_le_bytes(*chunk);
    }

    let [w0, w1, w2, w3, w4] = words;
    Ok(format!("S-1-5-80-{w0}-{w1}-{w2}-{w3}-{w4}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_service_sids_match_windows_sc_showsid_reference_vectors() {
        let cases = [
            (
                "Spooler",
                "S-1-5-80-3951239711-1671533544-1416304335-3763227691-3930497994",
            ),
            (
                "spooler",
                "S-1-5-80-3951239711-1671533544-1416304335-3763227691-3930497994",
            ),
            (
                "grdr-daemon",
                "S-1-5-80-1751213514-2280101633-2305769311-3210639084-774841110",
            ),
            (
                "grdr-engine",
                "S-1-5-80-1753871443-823087439-1051108339-1435494906-3983135125",
            ),
            (
                "grdr-uplink",
                "S-1-5-80-345919864-3076861216-63455815-3184655224-3579328057",
            ),
            (
                "grdr-proxy",
                "S-1-5-80-2776176034-213987419-1168039080-462162903-2092057425",
            ),
        ];
        for (name, expected) in cases {
            assert_eq!(
                derive_windows_service_sid(name).unwrap(),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn rejects_empty_whitespace_or_qualified_service_names() {
        for invalid in [
            "",
            " grdr-daemon",
            r"NT SERVICE\grdr-daemon",
            "grdr/daemon",
            "bad\0name",
        ] {
            assert!(derive_windows_service_sid(invalid).is_err(), "{invalid:?}");
        }
    }
}
