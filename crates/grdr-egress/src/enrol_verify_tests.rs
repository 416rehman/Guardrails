// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::*;

struct Server {
    config: Arc<ServerConfig>,
    ca_pem: String,
    fingerprint: String,
}

/// A server for `name` whose certificate a fresh private CA signed.
fn issue_server(name: &str) -> Server {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca =
        CertifiedIssuer::self_signed(ca_params, KeyPair::generate().expect("ca key")).expect("ca");
    let key = KeyPair::generate().expect("key");
    let mut params = CertificateParams::new(vec![name.to_owned()]).expect("params");
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.signed_by(&key, &ca).expect("certificate");
    let fingerprint = x509_spki_sha256_hex(cert.der()).expect("fingerprint");
    let provider = crate::fips_rustls_provider().expect("provider");
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .expect("server config");
    Server {
        config: Arc::new(config),
        ca_pem: ca.pem(),
        fingerprint,
    }
}

/// Runs one TLS 1.3 handshake between `server` and a client with `trust`, for `name`.
async fn handshake(server: &Server, trust: EnrolmentTlsTrust<'_>, name: &str) -> bool {
    let client = match enrolment_tls_config(trust) {
        Ok(config) => TlsConnector::from(Arc::new(config)),
        Err(_) => return false,
    };
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let acceptor = TlsAcceptor::from(Arc::clone(&server.config));
    let served = tokio::spawn(async move {
        let mut stream = acceptor.accept(server_io).await.ok()?;
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await.ok()?;
        Some(())
    });
    let server_name = ServerName::try_from(name.to_owned()).expect("server name");
    let Ok(mut stream) = client.connect(server_name, client_io).await else {
        served.abort();
        return false;
    };
    let sent = stream.write_all(b"x").await.is_ok() && stream.flush().await.is_ok();
    let accepted = served.await.ok().flatten().is_some();
    drop(stream);
    let connected = sent;
    connected && accepted
}

#[tokio::test]
async fn a_fingerprint_alone_identifies_the_server_and_any_other_key_is_refused() {
    let server = issue_server("grdr.test");
    let other = issue_server("grdr.test");
    let pins = [server.fingerprint.to_uppercase()];
    assert!(
        handshake(
            &server,
            EnrolmentTlsTrust {
                anchors: None,
                spki_pins: &pins
            },
            "grdr.test"
        )
        .await,
        "the pinned certificate key completes the handshake"
    );
    let wrong = [other.fingerprint.clone()];
    assert!(
        !handshake(
            &server,
            EnrolmentTlsTrust {
                anchors: None,
                spki_pins: &wrong
            },
            "grdr.test"
        )
        .await,
        "a certificate whose key does not match the fingerprint is refused"
    );
    assert!(
        !handshake(&server, EnrolmentTlsTrust::default(), "grdr.test").await,
        "without a fingerprint or its roots a private server fails the public roots"
    );
}

#[tokio::test]
async fn with_handed_over_roots_the_fingerprint_must_match_as_well() {
    let server = issue_server("grdr.test");
    let roots = server.ca_pem.clone();
    let pins = [server.fingerprint.clone()];
    let other = issue_server("grdr.test");
    let wrong = [other.fingerprint.clone()];
    let trust = |spki_pins| EnrolmentTlsTrust {
        anchors: Some(&roots),
        spki_pins,
    };
    assert!(
        handshake(&server, trust(&[]), "grdr.test").await,
        "roots alone"
    );
    assert!(
        handshake(&server, trust(&pins), "grdr.test").await,
        "roots and the pin"
    );
    assert!(
        !handshake(&server, trust(&wrong), "grdr.test").await,
        "a chain that verifies does not excuse a key that misses the pin"
    );
    assert!(
        !handshake(&server, trust(&pins), "elsewhere.test").await,
        "with roots, the chain check still binds the server name"
    );
    let other_roots = other.ca_pem.clone();
    assert!(
        !handshake(
            &server,
            EnrolmentTlsTrust {
                anchors: Some(&other_roots),
                spki_pins: &pins
            },
            "grdr.test"
        )
        .await,
        "a pin does not excuse a chain to roots nobody handed over"
    );
}

#[test]
fn the_fingerprint_hashes_the_certificate_public_key() {
    let a = KeyPair::generate().expect("key");
    let first = CertificateParams::new(vec!["a.test".to_owned()])
        .expect("params")
        .self_signed(&a)
        .expect("cert");
    let second = CertificateParams::new(vec!["b.test".to_owned()])
        .expect("params")
        .self_signed(&a)
        .expect("cert");
    assert_eq!(
        x509_spki_sha256_hex(first.der()).expect("fp"),
        x509_spki_sha256_hex(second.der()).expect("fp"),
        "a reissued certificate with the same key keeps its fingerprint"
    );
    assert!(x509_spki_sha256_hex(b"not a certificate").is_err());

    let mut trailing = first.der().as_ref().to_vec();
    trailing.push(0x00);
    assert!(
        x509_spki_sha256_hex(&trailing).is_err(),
        "trailing bytes after the certificate must be refused"
    );

    let first_fp = x509_spki_sha256_hex(first.der()).expect("first fp");
    let provider = crate::fips_rustls_provider().expect("provider");
    let verifier = enrolment_cert_verifier(
        EnrolmentTlsTrust {
            anchors: None,
            spki_pins: &[first_fp],
        },
        &provider,
    )
    .expect("pin verifier");
    let server_name = ServerName::try_from("a.test").expect("name");
    assert!(
        verifier
            .verify_server_cert(first.der(), &[], &server_name, &[], UnixTime::now())
            .is_ok(),
        "pin-only verifier must accept the exact certificate"
    );
    let padded_cert = rustls::pki_types::CertificateDer::from(trailing);
    assert!(
        verifier
            .verify_server_cert(&padded_cert, &[], &server_name, &[], UnixTime::now())
            .is_err(),
        "pin-only verifier must reject trailing bytes on the certificate"
    );
}

#[test]
fn enrolment_anchors_reuse_tls_ca_validation_and_size_bounds() {
    let max_pem_bytes = usize::try_from(
        crate::policy::embedded_limits_config()
            .expect("limits")
            .server
            .tls
            .max_pem_bytes,
    )
    .expect("max_pem_bytes");
    let oversized = "A".repeat(max_pem_bytes.saturating_add(1));

    for bad_pem in ["", "not a pem block", &oversized] {
        let err = enrolment_tls_config(EnrolmentTlsTrust {
            anchors: Some(bad_pem),
            spki_pins: &[],
        })
        .expect_err("invalid or oversized CA bundle must be rejected");
        assert!(matches!(err, EgressError::Settings(_)), "{err:?}");
    }
}
