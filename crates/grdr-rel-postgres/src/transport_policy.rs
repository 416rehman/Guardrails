// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::transport::{BackendConnection, BackendTransportPolicy, PeerVerification};
use grdr_wire::x509_ca::{X509BasicRole, parse_x509_der_meta, parse_x509_sig_parts};
use rustls::RootCertStore;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, TrustAnchor};
use serde::Deserialize;

use crate::config::{PostgresConfig, PostgresSslMode, PostgresTransport};
use crate::tls::{load_root_store, validate_ca_pem};

/// Where the pinned CA roots in `ca_cert_pem` came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostgresCaSource {
    /// No pinned roots: platform trust anchors verify the server.
    #[default]
    Platform,
    /// Roots pinned for this connection (`sslrootcert` or an explicit PEM).
    SslRootCert,
    /// The deployment-wide `tls.ca_file` bundle, or `sslrootcert` roots that also appear in it.
    Deployment,
}

impl PostgresCaSource {
    pub(crate) fn of_dsn_roots(sslrootcert_pem: Option<&str>) -> Self {
        if sslrootcert_pem.is_some() {
            Self::SslRootCert
        } else {
            Self::Platform
        }
    }
}

impl PostgresConfig {
    /// `verify-full` always verifies the server. `verify-ca` skips the hostname check (libpq
    /// `sslrootcert` semantics), so it counts only when the connection pins a single private
    /// root CA: a wider bundle, a public root or an intermediate accepts certificates issued to
    /// other hosts.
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
        let Some(anchor) = self.single_pinned_root_anchor() else {
            return false;
        };
        let Ok(platform_roots) = load_root_store(None) else {
            return false;
        };
        !store_shares_anchor(&platform_roots, &anchor)
    }

    fn single_pinned_root_anchor(&self) -> Option<TrustAnchor<'static>> {
        let pem = self.ca_cert_pem.as_deref()?;
        let certs = validate_ca_pem(pem).ok()?;
        let [ca] = certs.as_slice() else {
            return None;
        };
        if !is_root_ca(ca) {
            return None;
        }
        anchor_for_cert(ca)
    }
}

/// A root CA is a `cA=true` certificate that names itself as issuer and verifies under its own key.
fn is_root_ca(cert: &CertificateDer<'_>) -> bool {
    let is_ca = parse_x509_der_meta(cert.as_ref())
        .is_ok_and(|meta| matches!(meta.role, X509BasicRole::Ca { .. }));
    let Ok(parts) = parse_x509_sig_parts(cert.as_ref()) else {
        return false;
    };
    is_ca
        && parts.issuer_full == parts.subject_full
        && default_provider()
            .signature_verification_algorithms
            .all
            .iter()
            .filter(|alg| {
                alg.public_key_alg_id().as_ref() == parts.spki_alg_val
                    && alg.signature_alg_id().as_ref() == parts.sig_alg_val
            })
            .any(|alg| {
                alg.verify_signature(parts.spki_key_bytes, parts.tbs_full, parts.sig_bytes)
                    .is_ok()
            })
}

fn shares_a_certificate(a_pem: &str, b_pem: &str) -> bool {
    let (Ok(a), Ok(b)) = (validate_ca_pem(a_pem), validate_ca_pem(b_pem)) else {
        return false;
    };
    if a.iter().any(|cert| b.contains(cert)) {
        return true;
    }
    let a_roots = parsable_anchors(&a);
    let b_roots = parsable_anchors(&b);
    a_roots
        .roots
        .iter()
        .any(|anchor| store_shares_anchor(&b_roots, anchor))
}

fn anchor_for_cert(cert: &CertificateDer<'_>) -> Option<TrustAnchor<'static>> {
    let mut store = RootCertStore::empty();
    store.add(cert.clone()).ok()?;
    store.roots.into_iter().next()
}

fn parsable_anchors(certs: &[CertificateDer<'static>]) -> RootCertStore {
    let mut store = RootCertStore::empty();
    let _ = store.add_parsable_certificates(certs.iter().cloned());
    store
}

fn store_shares_anchor(store: &RootCertStore, candidate: &TrustAnchor<'_>) -> bool {
    store.roots.iter().any(|anchor| {
        anchor.subject == candidate.subject
            && anchor.subject_public_key_info == candidate.subject_public_key_info
    })
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use base64::Engine;
    use grdr_ports::transport::CODE_BACKEND_TLS;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    };

    use super::*;
    use crate::{PostgresLogBus, PostgresRelationalStore};

    static PRIVATE_CA: LazyLock<TestCa> = LazyLock::new(|| TestCa::root("grdr test private CA"));
    static OTHER_PRIVATE_CA: LazyLock<TestCa> =
        LazyLock::new(|| TestCa::root("grdr test other private CA"));

    struct TestCa {
        params: CertificateParams,
        key: KeyPair,
        pem: String,
        der: Vec<u8>,
    }

    impl TestCa {
        fn root(name: &str) -> Self {
            let params = cert_params(name, true);
            let key = KeyPair::generate().unwrap();
            let cert = params.self_signed(&key).unwrap();
            Self {
                pem: cert.pem(),
                der: cert.der().to_vec(),
                params,
                key,
            }
        }

        fn issue(&self, name: &str, is_ca: bool) -> String {
            let key = KeyPair::generate().unwrap();
            let issuer = Issuer::from_params(&self.params, &self.key);
            cert_params(name, is_ca)
                .signed_by(&key, &issuer)
                .unwrap()
                .pem()
        }

        fn reissue_self(&self, serial: u64) -> (Vec<u8>, String) {
            let mut params = self.params.clone();
            params.serial_number = Some(rcgen::SerialNumber::from(serial));
            let cert = params.self_signed(&self.key).unwrap();
            (cert.der().to_vec(), cert.pem())
        }
    }

    fn cert_params(name: &str, is_ca: bool) -> CertificateParams {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        if is_ca {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        }
        params
    }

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
            .with_default_ca_cert_pem(Some(&PRIVATE_CA.pem));
        assert_eq!(deployment_only.ca_source, PostgresCaSource::Deployment);
        assert_eq!(
            deployment_only.validate().unwrap_err().code,
            CODE_BACKEND_TLS
        );

        let pinned = PostgresConfig::parse_dsn(&dsn("verify-ca"))
            .unwrap()
            .with_ca_cert_pem(PRIVATE_CA.pem.as_str())
            .with_default_ca_cert_pem(Some(&OTHER_PRIVATE_CA.pem));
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
            format!("{}{}", PRIVATE_CA.pem, OTHER_PRIVATE_CA.pem),
            public_root.clone(),
            format!("{}{public_root}", PRIVATE_CA.pem),
        ] {
            let cfg = PostgresConfig::parse_dsn(&dsn("verify-ca"))
                .unwrap()
                .with_ca_cert_pem(bundle);
            assert_eq!(cfg.peer_verification(), PeerVerification::Unverified);
            assert_eq!(cfg.validate().unwrap_err().code, CODE_BACKEND_TLS);
        }
    }

    #[test]
    fn verify_ca_refuses_a_pinned_certificate_that_is_not_a_root_ca() {
        let mut forged_root = PRIVATE_CA.der.clone();
        if let Some(last) = forged_root.last_mut() {
            *last ^= 0x01;
        }
        let self_signed_leaf = cert_params("db.internal", false)
            .self_signed(&KeyPair::generate().unwrap())
            .unwrap()
            .pem();
        for pinned in [
            PRIVATE_CA.issue("grdr test intermediate CA", true),
            PRIVATE_CA.issue("db.internal", false),
            self_signed_leaf,
            pem(&forged_root),
        ] {
            let cfg = PostgresConfig::parse_dsn(&dsn("verify-ca"))
                .unwrap()
                .with_ca_cert_pem(pinned);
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
        std::fs::write(&pinned, &PRIVATE_CA.pem).unwrap();
        let dsn = format!("{}&sslrootcert={}", dsn("verify-ca"), pinned.display());
        let required = BackendTransportPolicy::RequireVerifiedTls;

        let shared = format!("{}{}", OTHER_PRIVATE_CA.pem, PRIVATE_CA.pem);
        let err = PostgresConfig::parse_dsn_for_policy(&dsn, required, Some(&shared)).unwrap_err();
        assert_eq!(err.code, CODE_BACKEND_TLS);

        let separate =
            PostgresConfig::parse_dsn_for_policy(&dsn, required, Some(&OTHER_PRIVATE_CA.pem))
                .map(|cfg| cfg.ca_source);
        assert_eq!(separate, Ok(PostgresCaSource::SslRootCert));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_ca_refuses_reissued_same_key_deployment_ca() {
        let dir = std::env::temp_dir().join(format!(
            "grdr-pg-reissued-deploy-ca-{}-{}",
            std::process::id(),
            jiff::Timestamp::now().as_nanosecond()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (reissued_der, reissued_pem) = PRIVATE_CA.reissue_self(9001);
        assert_ne!(reissued_der, PRIVATE_CA.der);

        let pinned = dir.join("pinned.pem");
        std::fs::write(&pinned, &PRIVATE_CA.pem).unwrap();
        let pinned_dsn = format!("{}&sslrootcert={}", dsn("verify-ca"), pinned.display());
        let required = BackendTransportPolicy::RequireVerifiedTls;
        let err = PostgresConfig::parse_dsn_for_policy(&pinned_dsn, required, Some(&reissued_pem))
            .unwrap_err();
        assert_eq!(err.code, CODE_BACKEND_TLS);

        let pinned_reissued = dir.join("pinned-reissued.pem");
        std::fs::write(&pinned_reissued, &reissued_pem).unwrap();
        let reissued_dsn = format!(
            "{}&sslrootcert={}",
            dsn("verify-ca"),
            pinned_reissued.display()
        );
        let err =
            PostgresConfig::parse_dsn_for_policy(&reissued_dsn, required, Some(&PRIVATE_CA.pem))
                .unwrap_err();
        assert_eq!(err.code, CODE_BACKEND_TLS);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_ca_refuses_reissued_public_or_platform_root_ca() {
        let (reissued_der, reissued_pem) = PRIVATE_CA.reissue_self(9002);
        assert_ne!(reissued_der, PRIVATE_CA.der);

        let mut platform_store = RootCertStore::empty();
        platform_store
            .add(CertificateDer::from(PRIVATE_CA.der.clone()))
            .unwrap();
        let cfg = PostgresConfig::parse_dsn(&dsn("verify-ca"))
            .unwrap()
            .with_ca_cert_pem(reissued_pem);
        let anchor = cfg.single_pinned_root_anchor().unwrap();
        assert!(!store_shares_anchor(&RootCertStore::empty(), &anchor));
        assert!(store_shares_anchor(&platform_store, &anchor));

        // A real WebPKI root's private key is unavailable here, so a genuine self-signed
        // re-issue cannot pass `is_root_ca`. Verify `(subject, spki)` matching directly
        // against the real `load_root_store(None)` anchor set with a distinct DER wrapper.
        let bundled = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .first()
            .expect("bundled WebPKI roots are non-empty");
        let bundled_anchor = anchor_for_cert(bundled).unwrap();
        let reissued_bundled_der = cert_with_subject_and_spki(
            bundled_anchor.subject.as_ref(),
            bundled_anchor.subject_public_key_info.as_ref(),
        );
        assert_ne!(reissued_bundled_der.as_slice(), bundled.as_ref());
        let reissued_anchor = anchor_for_cert(&CertificateDer::from(reissued_bundled_der)).unwrap();
        let live_platform = load_root_store(None).unwrap();
        assert!(store_shares_anchor(&live_platform, &reissued_anchor));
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

    fn der_tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len().saturating_add(4));
        out.push(tag);
        if payload.len() < 128 {
            out.push(u8::try_from(payload.len()).unwrap_or(0));
        } else {
            let len_bytes = payload.len().to_be_bytes();
            let first_nz = len_bytes
                .iter()
                .position(|&b| b != 0)
                .unwrap_or(len_bytes.len());
            let slice = len_bytes.get(first_nz..).unwrap_or(&[]);
            out.push(0x80 | u8::try_from(slice.len()).unwrap_or(0));
            out.extend_from_slice(slice);
        }
        out.extend_from_slice(payload);
        out
    }

    fn cert_with_subject_and_spki(subject_inner: &[u8], spki_inner: &[u8]) -> Vec<u8> {
        let version = der_tlv(0xa0, &[0x02, 0x01, 0x02]);
        let serial = der_tlv(0x02, &[0x7f, 0x01, 0x02]);
        let sig_alg = der_tlv(
            0x30,
            &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
        );
        let name = der_tlv(0x30, subject_inner);
        let validity = der_tlv(
            0x30,
            &[
                0x17, 0x0d, b'2', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0',
                b'Z', 0x17, 0x0d, b'3', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
                b'0', b'Z',
            ],
        );
        let spki = der_tlv(0x30, spki_inner);
        let mut tbs_inner = Vec::new();
        for part in [&version, &serial, &sig_alg, &name, &validity, &name, &spki] {
            tbs_inner.extend_from_slice(part);
        }
        let tbs = der_tlv(0x30, &tbs_inner);
        let sig = der_tlv(0x03, &[0x00, 0x01, 0x02]);
        let mut cert_inner = Vec::new();
        cert_inner.extend_from_slice(&tbs);
        cert_inner.extend_from_slice(&sig_alg);
        cert_inner.extend_from_slice(&sig);
        der_tlv(0x30, &cert_inner)
    }
}
