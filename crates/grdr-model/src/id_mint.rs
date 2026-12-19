// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Deterministic UUIDv7 identifier constructors from injected clock and entropy (`ARCH-020`).

use jiff::Timestamp;
use uuid::Uuid;

const UUID_V7_HIGH_VERSION_MASK: u8 = 0x70;
const UUID_LOW_NIBBLE_MASK: u8 = 0x0f;
const UUID_VARIANT_RFC9562_MASK: u8 = 0x80;
const UUID_VARIANT_PAYLOAD_MASK: u8 = 0x3f;

/// Mints a UUIDv7 value strictly from an injected wall-clock `Timestamp` and 10 entropy bytes.
#[must_use]
pub fn mint_uuid_v7_from_entropy(now: Timestamp, entropy: &[u8; 10]) -> Uuid {
    let millis_i128 = now.as_millisecond().max(0);
    let millis_u64 = u64::try_from(millis_i128).unwrap_or(0);
    let ts_bytes = millis_u64.to_be_bytes();
    let mut raw = [0u8; 16];
    raw[0] = ts_bytes[2];
    raw[1] = ts_bytes[3];
    raw[2] = ts_bytes[4];
    raw[3] = ts_bytes[5];
    raw[4] = ts_bytes[6];
    raw[5] = ts_bytes[7];
    raw[6] = UUID_V7_HIGH_VERSION_MASK | (entropy[0] & UUID_LOW_NIBBLE_MASK);
    raw[7] = entropy[1];
    raw[8] = UUID_VARIANT_RFC9562_MASK | (entropy[2] & UUID_VARIANT_PAYLOAD_MASK);
    raw[9] = entropy[3];
    raw[10] = entropy[4];
    raw[11] = entropy[5];
    raw[12] = entropy[6];
    raw[13] = entropy[7];
    raw[14] = entropy[8];
    raw[15] = entropy[9];
    Uuid::from_bytes(raw)
}

/// Mints an opaque identifier `<prefix><separator><uuid_v7_hex>` from injected clock and entropy.
#[must_use]
pub fn mint_prefixed_id(prefix: &str, now: Timestamp, entropy: &[u8; 10]) -> String {
    let uuid = mint_uuid_v7_from_entropy(now, entropy);
    format!("{prefix}{}", uuid.simple())
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use uuid::Version;

    use super::{mint_prefixed_id, mint_uuid_v7_from_entropy};

    #[test]
    fn minted_ids_are_version_7_and_deterministic_under_fixed_inputs() {
        let now = "2026-12-07T00:00:00Z".parse::<Timestamp>().unwrap();
        let entropy = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let u1 = mint_uuid_v7_from_entropy(now, &entropy);
        let u2 = mint_uuid_v7_from_entropy(now, &entropy);
        assert_eq!(u1, u2);
        assert_eq!(u1.get_version(), Some(Version::SortRand));
        let id = mint_prefixed_id("cred-", now, &entropy);
        assert!(id.starts_with("cred-"));
        assert_eq!(id.len(), "cred-".len() + 32);
    }
}
