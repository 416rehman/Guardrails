// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::transport::{BackendConnection, BackendTransportPolicy, PeerVerification};

use crate::config::{PostgresCaSource, PostgresConfig, PostgresSslMode, PostgresTransport};

impl PostgresConfig {
    /// `verify-full` always verifies the server; `verify-ca` only with roots pinned for this
    /// connection, since it skips the hostname check (libpq `sslrootcert` semantics).
    pub fn peer_verification(&self) -> PeerVerification {
        let verified = match &self.transport {
            PostgresTransport::OfflineEmbedded => true,
            PostgresTransport::TcpWire { .. } => match self.ssl_mode {
                PostgresSslMode::VerifyFull => true,
                PostgresSslMode::VerifyCa => self.ca_source == PostgresCaSource::SslRootCert,
                PostgresSslMode::Disable | PostgresSslMode::Prefer | PostgresSslMode::Require => {
                    false
                }
            },
        };
        if verified {
            PeerVerification::VerifiedTls
        } else {
            PeerVerification::Unverified
        }
    }

    /// Applies the profile transport rule, then the adapter's own configuration checks.
    pub fn validate_for_policy(&self, policy: BackendTransportPolicy) -> Result<(), CodedError> {
        policy.check(BackendConnection::Postgres, self.peer_verification())?;
        self.validate()
    }

    /// Parses a DSN, applies the deployment CA when the DSN pins none, and validates it.
    pub fn parse_dsn_for_policy(
        dsn: &str,
        policy: BackendTransportPolicy,
        deployment_ca_pem: Option<&str>,
    ) -> Result<Self, CodedError> {
        let config = Self::parse_dsn(dsn)?.with_default_ca_cert_pem(deployment_ca_pem);
        config.validate_for_policy(policy)?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use grdr_ports::transport::CODE_BACKEND_TLS;

    use super::*;

    const DEPLOYMENT_CA: &str = "-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n";

    fn dsn(mode: &str) -> String {
        format!("postgres://grdr@db.internal:5432/guardrails?sslmode={mode}")
    }

    #[test]
    fn required_policy_refuses_unverified_modes() {
        for mode in ["disable", "prefer", "require"] {
            let err = PostgresConfig::parse_dsn_for_policy(
                &dsn(mode),
                BackendTransportPolicy::RequireVerifiedTls,
                None,
            )
            .unwrap_err();
            assert_eq!(err.code, CODE_BACKEND_TLS, "sslmode={mode}");
        }
    }

    #[test]
    fn required_policy_accepts_verify_full() {
        let cfg = PostgresConfig::parse_dsn(&dsn("verify-full")).unwrap();
        assert_eq!(cfg.peer_verification(), PeerVerification::VerifiedTls);
        assert!(
            cfg.validate_for_policy(BackendTransportPolicy::RequireVerifiedTls)
                .is_ok()
        );
    }

    #[test]
    fn verify_ca_needs_roots_pinned_for_the_connection() {
        let deployment_only = PostgresConfig::parse_dsn(&dsn("verify-ca"))
            .unwrap()
            .with_default_ca_cert_pem(Some(DEPLOYMENT_CA));
        assert_eq!(deployment_only.ca_source, PostgresCaSource::Deployment);
        assert_eq!(
            deployment_only
                .validate_for_policy(BackendTransportPolicy::RequireVerifiedTls)
                .unwrap_err()
                .code,
            CODE_BACKEND_TLS
        );

        let pinned = PostgresConfig::parse_dsn(&dsn("verify-ca"))
            .unwrap()
            .with_ca_cert_pem(DEPLOYMENT_CA)
            .with_default_ca_cert_pem(Some("ignored"));
        assert_eq!(pinned.ca_source, PostgresCaSource::SslRootCert);
        assert_eq!(pinned.peer_verification(), PeerVerification::VerifiedTls);
    }

    #[test]
    fn adapter_default_policy_keeps_dsn_behaviour() {
        for mode in ["disable", "prefer", "require", "verify-ca", "verify-full"] {
            assert!(
                PostgresConfig::parse_dsn_for_policy(
                    &dsn(mode),
                    BackendTransportPolicy::AdapterDefault,
                    None
                )
                .is_ok(),
                "sslmode={mode}"
            );
        }
    }

    #[test]
    fn policy_check_runs_adapter_validation() {
        let mut cfg = PostgresConfig::parse_dsn(&dsn("verify-full")).unwrap();
        cfg.max_pool_size = 0;
        assert_ne!(
            cfg.validate_for_policy(BackendTransportPolicy::RequireVerifiedTls)
                .unwrap_err()
                .code,
            CODE_BACKEND_TLS
        );
    }
}
