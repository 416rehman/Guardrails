// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Per-profile back-end transport rule declared in `contracts/support.toml`.

use grdr_compat::{CompatError, SupportContract, load_embedded_support_contract};
use grdr_model::CodedError;
use serde::{Deserialize, Serialize};

use crate::ProfileKind;

pub const CODE_BACKEND_TLS: &str = "GRDR-STORE-0008";

/// Whether a profile may reach PostgreSQL, NATS and S3 without verified TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendTransportPolicy {
    /// The adapter's own connection settings decide (development and `embedded`).
    AdapterDefault,
    /// Only TLS that verifies the peer certificate against configured anchors is accepted.
    #[default]
    RequireVerifiedTls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendConnection {
    Postgres,
    Nats,
    S3,
}

/// What a back-end connection setting does to authenticate its peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerVerification {
    VerifiedTls,
    Unverified,
}

impl BackendTransportPolicy {
    /// Reads `profiles.<profile>.require_verified_tls` from the embedded support contract.
    pub fn for_profile(profile: ProfileKind) -> Result<Self, CodedError> {
        Self::from_contract(|contract| contract.requires_verified_tls(profile.as_str()))
    }

    /// Reads `platform.databases.schema_migration_require_verified_tls`, the rule for
    /// `grdr server migrate --schema`, which connects with owner credentials.
    pub fn for_schema_migration() -> Result<Self, CodedError> {
        Self::from_contract(|contract| Ok(contract.platform.schema_migration_require_verified_tls))
    }

    fn from_contract(
        required: impl FnOnce(&SupportContract) -> Result<bool, CompatError>,
    ) -> Result<Self, CodedError> {
        let required = load_embedded_support_contract()
            .and_then(|contract| {
                validate_contract_profiles(&contract)?;
                required(&contract)
            })
            .map_err(|err| {
                CodedError::new(
                    CODE_BACKEND_TLS,
                    err.to_string(),
                    "Install a server build with a valid contracts/support.toml.",
                )
            })?;
        Ok(if required {
            Self::RequireVerifiedTls
        } else {
            Self::AdapterDefault
        })
    }

    /// Refuses a connection whose settings do not verify its peer when the policy requires it.
    pub fn check(
        self,
        backend: BackendConnection,
        verification: PeerVerification,
    ) -> Result<(), CodedError> {
        if self == Self::AdapterDefault || verification == PeerVerification::VerifiedTls {
            return Ok(());
        }
        let (name, setting) = match backend {
            BackendConnection::Postgres => (
                "PostgreSQL",
                "Set sslmode=verify-full, or sslmode=verify-ca with an sslrootcert file holding one private root CA, in GRDR_POSTGRES_DSN or --postgres-dsn.",
            ),
            BackendConnection::Nats => (
                "NATS",
                "Set storage.bus.url (GRDR_NATS_URL or --nats-url) to tls://host:port.",
            ),
            BackendConnection::S3 => (
                "S3",
                "Set storage.object_store.endpoint (GRDR_OBJECT_STORE_ENDPOINT) to an https:// URL.",
            ),
        };
        Err(CodedError::new(
            CODE_BACKEND_TLS,
            format!("This profile requires verified TLS for {name}."),
            setting,
        ))
    }
}

/// Verifies that the support contract's `[profiles.*]` keys match `ProfileKind` exactly.
pub fn validate_contract_profiles(contract: &SupportContract) -> Result<(), CompatError> {
    if let Some(unknown) = contract
        .profile_tls
        .keys()
        .find(|name| !ProfileKind::ALL.iter().any(|p| p.as_str() == name.as_str()))
    {
        let known: Vec<&str> = ProfileKind::ALL.iter().map(|p| p.as_str()).collect();
        return Err(CompatError::InvalidSupportContract(format!(
            "unknown profile `[profiles.{unknown}]`; profiles are {}",
            known.join(", ")
        )));
    }
    for profile in ProfileKind::ALL {
        let _ = contract.requires_verified_tls(profile.as_str())?;
    }
    Ok(())
}

/// Classifies an S3 endpoint URL: only `https://` verifies the peer.
pub fn s3_endpoint_verification(endpoint: &str) -> PeerVerification {
    let scheme = endpoint.trim().split_once("://").map(|(scheme, _)| scheme);
    if scheme.is_some_and(|s| s.eq_ignore_ascii_case("https")) {
        PeerVerification::VerifiedTls
    } else {
        PeerVerification::Unverified
    }
}

#[cfg(test)]
mod tests {
    use grdr_compat::{CODE_COMPAT_INVALID_CONTRACT, EMBEDDED_SUPPORT_TOML, parse_support_toml};

    use super::*;

    #[test]
    fn policy_follows_support_contract() {
        assert_eq!(
            BackendTransportPolicy::for_profile(ProfileKind::Embedded).unwrap(),
            BackendTransportPolicy::AdapterDefault
        );
        for profile in [ProfileKind::Ha, ProfileKind::Distributed] {
            assert_eq!(
                BackendTransportPolicy::for_profile(profile).unwrap(),
                BackendTransportPolicy::RequireVerifiedTls
            );
        }
    }

    #[test]
    fn support_contract_declares_exactly_the_profile_kinds() {
        // A new variant fails to compile here until it joins `ProfileKind::ALL`.
        for profile in ProfileKind::ALL {
            match profile {
                ProfileKind::Embedded | ProfileKind::Ha | ProfileKind::Distributed => {}
            }
            assert_eq!(ProfileKind::parse(profile.as_str()).unwrap(), profile);
        }
        let contract = load_embedded_support_contract().unwrap();
        validate_contract_profiles(&contract).unwrap();
        let declared: Vec<&str> = contract.profile_tls.keys().map(String::as_str).collect();
        let mut kinds: Vec<&str> = ProfileKind::ALL
            .iter()
            .map(|profile| profile.as_str())
            .collect();
        kinds.sort_unstable();
        assert_eq!(declared, kinds);
    }

    #[test]
    fn contract_profile_validation_rejects_unknown_and_missing_profiles() {
        for extra in [
            "[profiles.hah]\nrequire_verified_tls = true\n",
            "[profiles.HA]\nrequire_verified_tls = true\n",
        ] {
            let raw = format!("{EMBEDDED_SUPPORT_TOML}\n{extra}");
            let contract = parse_support_toml(&raw).unwrap();
            assert_eq!(
                validate_contract_profiles(&contract)
                    .expect_err("unknown profile must fail")
                    .code(),
                CODE_COMPAT_INVALID_CONTRACT
            );
        }

        let omitted_dist = EMBEDDED_SUPPORT_TOML
            .replace("[profiles.distributed]\nrequire_verified_tls = true", "")
            .replace("[profiles.distributed]\r\nrequire_verified_tls = true", "");
        assert_ne!(omitted_dist, EMBEDDED_SUPPORT_TOML);
        let contract = parse_support_toml(&omitted_dist).unwrap();
        assert_eq!(
            validate_contract_profiles(&contract)
                .expect_err("missing profile must fail")
                .code(),
            CODE_COMPAT_INVALID_CONTRACT
        );
    }

    #[test]
    fn schema_migration_policy_follows_support_contract() {
        assert_eq!(
            BackendTransportPolicy::for_schema_migration().unwrap(),
            BackendTransportPolicy::RequireVerifiedTls
        );
    }

    #[test]
    fn check_refuses_only_unverified_under_required_policy() {
        for backend in [
            BackendConnection::Postgres,
            BackendConnection::Nats,
            BackendConnection::S3,
        ] {
            for verification in [PeerVerification::VerifiedTls, PeerVerification::Unverified] {
                assert!(
                    BackendTransportPolicy::AdapterDefault
                        .check(backend, verification)
                        .is_ok()
                );
            }
            assert!(
                BackendTransportPolicy::RequireVerifiedTls
                    .check(backend, PeerVerification::VerifiedTls)
                    .is_ok()
            );
            let err = BackendTransportPolicy::RequireVerifiedTls
                .check(backend, PeerVerification::Unverified)
                .unwrap_err();
            assert_eq!(err.code, CODE_BACKEND_TLS);
        }
    }

    #[test]
    fn s3_only_https_counts_as_verified() {
        assert_eq!(
            s3_endpoint_verification("https://s3.example.com"),
            PeerVerification::VerifiedTls
        );
        assert_eq!(
            s3_endpoint_verification(" HTTPS://s3.example.com "),
            PeerVerification::VerifiedTls
        );
        for endpoint in ["http://127.0.0.1:9000", "s3.example.com", "ftp://x", ""] {
            assert_eq!(
                s3_endpoint_verification(endpoint),
                PeerVerification::Unverified
            );
        }
    }
}
