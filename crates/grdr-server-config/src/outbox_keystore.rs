// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where a server's OS keystore keeps export secrets. `grdr-server` resolves `keystore`
//! secret references here and `grdr server migrate` refuses them, since a cluster cannot
//! open a host's keystore, so both read these names.

use grdr_crypto::sha256_hex;
use grdr_ports::OrgId;

/// The `SecretRef` store whose values live in the server's OS keystore.
pub const KEYSTORE_REF_STORE: &str = "keystore";
/// The `SecretRef` store resolved from process environment variables.
pub const ENV_REF_STORE: &str = "env";
/// The `SecretRef` store resolved from OpenBao.
pub const OPENBAO_REF_STORE: &str = "openbao";
pub const KEYSTORE_NAMESPACE: &str = "grdr-outbox";
pub const KEYSTORE_ENTROPY: &[u8] = b"grdr-outbox-secrets";
pub const ENV_SECRET_PREFIX: &str = "GRDR_OUTBOX_SECRET";
pub const OPENBAO_URL_ENV: &str = "GRDR_OPENBAO_URL";
pub const OPENBAO_TOKEN_ENV: &str = "GRDR_OPENBAO_TOKEN";
pub const OPENBAO_KV_MOUNT_ENV: &str = "GRDR_OPENBAO_KV_MOUNT";
pub const DEFAULT_OPENBAO_KV_MOUNT: &str = "secret";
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

/// The environment variable holding an organisation's `env` secret `key`.
#[must_use]
pub fn env_secret_name(org: &OrgId, key: &str) -> String {
    format!(
        "{ENV_SECRET_PREFIX}_{}_{key}",
        org_digest(org).to_ascii_uppercase()
    )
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

    #[test]
    fn environment_keys_are_scoped_to_the_organisation() {
        let a = OrgId::new("acme.prod").unwrap();
        let b = OrgId::new("acme").unwrap();
        let a_env = env_secret_name(&a, "TOKEN");
        let b_env = env_secret_name(&b, "TOKEN");
        assert_ne!(a_env.to_ascii_uppercase(), b_env.to_ascii_uppercase());
        assert_ne!(env_secret_name(&b, &a_env), a_env);
        assert_ne!(env_secret_name(&a, "PATH"), "PATH");
    }
}
