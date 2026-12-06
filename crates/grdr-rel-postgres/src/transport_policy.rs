// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::transport::{BackendConnection, BackendTransportPolicy, PeerVerification};

use crate::config::{PostgresCaSource, PostgresConfig, PostgresSslMode, PostgresTransport};
use crate::tls::validate_ca_pem;

impl PostgresConfig {
    /// `verify-full` always verifies the server. `verify-ca` skips the hostname check (libpq
    /// `sslrootcert` semantics), so it counts only when the connection pins a single private CA:
    /// any wider bundle accepts certificates issued to other hosts.
    pub fn peer_verification(&self) -> PeerVerification {
        let verified = match &self.transport {
            PostgresTransport::OfflineEmbedded => true,
            PostgresTransport::TcpWire { .. } => match self.ssl_mode {
                PostgresSslMode::VerifyFull => true,
                PostgresSslMode::VerifyCa => {
                    self.ca_source == PostgresCaSource::SslRootCert && self.pins_one_private_ca()
                }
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

    pub fn with_transport_policy(mut self, policy: BackendTransportPolicy) -> Self {
        self.transport_policy = policy;
        self
    }

    pub(crate) fn check_transport_policy(&self) -> Result<(), CodedError> {
        self.transport_policy
            .check(BackendConnection::Postgres, self.peer_verification())
    }

    /// Parses a DSN under the profile transport rule, applies the deployment CA when the DSN
    /// pins none, and validates it.
    pub fn parse_dsn_for_policy(
        dsn: &str,
        policy: BackendTransportPolicy,
        deployment_ca_pem: Option<&str>,
    ) -> Result<Self, CodedError> {
        let mut config = Self::parse_dsn(dsn)?
            .with_default_ca_cert_pem(deployment_ca_pem)
            .with_transport_policy(policy);
        if config.ca_source == PostgresCaSource::SslRootCert
            && let (Some(pinned), Some(deployment)) =
                (config.ca_cert_pem.as_deref(), deployment_ca_pem)
            && shares_a_certificate(pinned, deployment)
        {
            config.ca_source = PostgresCaSource::Deployment;
        }
        config.validate()?;
        Ok(config)
    }

    fn pins_one_private_ca(&self) -> bool {
        let Some(pem) = self.ca_cert_pem.as_deref() else {
            return false;
        };
        match validate_ca_pem(pem).as_deref() {
            Ok([ca]) => !webpki_root_certs::TLS_SERVER_ROOT_CERTS.contains(ca),
            _ => false,
        }
    }
}

fn shares_a_certificate(a_pem: &str, b_pem: &str) -> bool {
    match (validate_ca_pem(a_pem), validate_ca_pem(b_pem)) {
        (Ok(a), Ok(b)) => a.iter().any(|cert| b.contains(cert)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use grdr_ports::transport::CODE_BACKEND_TLS;

    use super::*;
    use crate::{PostgresLogBus, PostgresRelationalStore};

    const PRIVATE_CA: &str = "-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n";
    const OTHER_PRIVATE_CA: &str = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";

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
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn parse_dsn_defaults_to_the_required_policy() {
        let cfg = PostgresConfig::parse_dsn(&dsn("disable")).unwrap();
        assert_eq!(
            cfg.transport_policy,
            BackendTransportPolicy::RequireVerifiedTls
        );
        assert_eq!(cfg.validate().unwrap_err().code, CODE_BACKEND_TLS);
        let relaxed = cfg.with_transport_policy(BackendTransportPolicy::AdapterDefault);
        assert!(relaxed.validate().is_ok());
    }

    #[test]
    fn connect_refuses_unverified_transport_before_dialing() {
        let cfg = PostgresConfig::parse_dsn(&dsn("require")).unwrap();
        assert_eq!(
            PostgresRelationalStore::connect(cfg.clone())
                .err()
                .map(|err| err.code),
            Some(CODE_BACKEND_TLS.to_owned())
        );
        assert_eq!(
            PostgresLogBus::connect(cfg).err().map(|err| err.code),
            Some(CODE_BACKEND_TLS.to_owned())
        );
    }

    #[test]
    fn verify_ca_needs_roots_pinned_for_the_connection() {
        let deployment_only = PostgresConfig::parse_dsn(&dsn("verify-ca"))
            .unwrap()
            .with_default_ca_cert_pem(Some(PRIVATE_CA));
        assert_eq!(deployment_only.ca_source, PostgresCaSource::Deployment);
        assert_eq!(
            deployment_only.validate().unwrap_err().code,
            CODE_BACKEND_TLS
        );

        let pinned = PostgresConfig::parse_dsn(&dsn("verify-ca"))
            .unwrap()
            .with_ca_cert_pem(PRIVATE_CA)
            .with_default_ca_cert_pem(Some(OTHER_PRIVATE_CA));
        assert_eq!(pinned.ca_source, PostgresCaSource::SslRootCert);
        assert_eq!(pinned.peer_verification(), PeerVerification::VerifiedTls);
    }

    #[test]
    fn verify_ca_refuses_a_bundle_wider_than_one_private_ca() {
        let public_root = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .first()
            .map(|cert| pem(cert.as_ref()))
            .unwrap();
        for bundle in [
            format!("{PRIVATE_CA}{OTHER_PRIVATE_CA}"),
            public_root.clone(),
            format!("{PRIVATE_CA}{public_root}"),
        ] {
            let cfg = PostgresConfig::parse_dsn(&dsn("verify-ca"))
                .unwrap()
                .with_ca_cert_pem(bundle);
            assert_eq!(cfg.peer_verification(), PeerVerification::Unverified);
            assert_eq!(cfg.validate().unwrap_err().code, CODE_BACKEND_TLS);
        }
    }

    #[test]
    fn verify_ca_refuses_roots_shared_with_the_deployment_ca() {
        let dir = std::env::temp_dir().join(format!(
            "grdr-pg-pinned-ca-{}-{}",
            std::process::id(),
            jiff::Timestamp::now().as_nanosecond()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let pinned = dir.join("pinned.pem");
        std::fs::write(&pinned, PRIVATE_CA).unwrap();
        let dsn = format!("{}&sslrootcert={}", dsn("verify-ca"), pinned.display());
        let required = BackendTransportPolicy::RequireVerifiedTls;

        let shared = format!("{OTHER_PRIVATE_CA}{PRIVATE_CA}");
        let err = PostgresConfig::parse_dsn_for_policy(&dsn, required, Some(&shared)).unwrap_err();
        assert_eq!(err.code, CODE_BACKEND_TLS);

        let separate = PostgresConfig::parse_dsn_for_policy(&dsn, required, Some(OTHER_PRIVATE_CA))
            .map(|cfg| cfg.ca_source);
        assert_eq!(separate, Ok(PostgresCaSource::SslRootCert));
        let _ = std::fs::remove_dir_all(&dir);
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
        assert_ne!(cfg.validate().unwrap_err().code, CODE_BACKEND_TLS);
    }

    fn pem(der: &[u8]) -> String {
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        format!(
            "-----BEGIN CERTIFICATE-----
{body}
-----END CERTIFICATE-----
"
        )
    }
}
