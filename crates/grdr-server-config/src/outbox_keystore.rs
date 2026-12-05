// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where a server's OS keystore keeps export secrets. `grdr-server` resolves `keystore`
//! secret references here and `grdr server migrate` refuses them, since a cluster cannot
//! open a host's keystore, so both read these names.

use grdr_crypto::sha256_hex;
use grdr_ports::OrgId;

/// The `SecretRef` store whose values live in the server's OS keystore.
pub const KEYSTORE_REF_STORE: &str = "keystore";
pub const KEYSTORE_NAMESPACE: &str = "grdr-outbox";
pub const KEYSTORE_ENTROPY: &[u8] = b"grdr-outbox-secrets";
const ORG_DIGEST_HEX_CHARS: usize = 32;

/// A digest of the organisation, so one organisation's names never collide with another's.
#[must_use]
pub fn org_digest(org: &OrgId) -> String {
    sha256_hex(org.as_str().as_bytes())
        .chars()
        .take(ORG_DIGEST_HEX_CHARS)
        .collect()
}

/// The keystore entry holding an organisation's secret `key`.
#[must_use]
pub fn keystore_key(org: &OrgId, key: &str) -> String {
    format!("{}.{key}", org_digest(org))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keystore_keys_cannot_collide_across_organisations() {
        let a = OrgId::new("acme.prod").unwrap();
        let b = OrgId::new("acme").unwrap();
        assert_ne!(keystore_key(&a, "token"), keystore_key(&b, "prod.token"));
        assert!(keystore_key(&a, "token").len() <= 128);
    }
}
