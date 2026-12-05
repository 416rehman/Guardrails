// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The in-process levels of the key hierarchy (the `local` root key wrapping KEKs, and a KEK
//! wrapping organisation secrets) use AES-256-GCM from `grdr-crypto`, as design 21 section 11
//! specifies. A KEK seals at most a few million secrets over its yearly lifetime, far below
//! the 2^32 random-nonce bound.

pub(crate) use grdr_crypto::{AES_256_KEY_LEN as KEY_LEN, Aes256GcmKey as AesKey};

/// Length-prefixed concatenation, so no two part lists encode to the same bytes.
pub(crate) fn bound_aad(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        let len = u32::try_from(part.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aad_parts_cannot_be_shifted() {
        assert_ne!(bound_aad(&[b"ab", b"c"]), bound_aad(&[b"a", b"bc"]));
    }
}
