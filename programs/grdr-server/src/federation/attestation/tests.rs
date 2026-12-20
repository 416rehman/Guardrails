// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use serde_json::json;

use super::fixtures::{Ak, AkKey, Ca, now, quote, sign_quote};
use super::{
    AttestationError, HardwareTrustRoot, VerifiedHardware, VerifyInput, attestation_binding, vendor,
};

const DEVICE_KEY: &str = "device-public-key-b64";
const TRUST_DOMAIN: &str = "org-default";
const MAX_CHAIN: usize = 5;

fn binding(vendor_id: &str) -> [u8; 32] {
    attestation_binding(b"server-challenge", TRUST_DOMAIN, vendor_id, DEVICE_KEY)
}

fn tpm_evidence(kind: &AkKey, ak: &Ak, quote_bytes: &[u8]) -> String {
    json!({
        "ak_chain_b64": ak.chain_der.iter().map(|der| B64.encode(der)).collect::<Vec<_>>(),
        "quote_b64": B64.encode(quote_bytes),
        "signature_b64": B64.encode(sign_quote(kind, &ak.key, quote_bytes)),
    })
    .to_string()
}

fn apple_evidence(chain: &[Vec<u8>]) -> String {
    json!({ "chain_b64": chain.iter().map(|der| B64.encode(der)).collect::<Vec<_>>() }).to_string()
}

fn check(
    vendor_id: &str,
    evidence: &str,
    roots: &[HardwareTrustRoot],
) -> Result<VerifiedHardware, AttestationError> {
    vendor(vendor_id).expect("vendor").verify(&VerifyInput {
        evidence,
        binding: binding(vendor_id),
        roots,
        now_secs: now(),
        max_chain: MAX_CHAIN,
    })
}

#[test]
fn a_tpm_quote_over_the_challenge_and_device_key_verifies_for_both_key_types() {
    for kind in [AkKey::Ecdsa, AkKey::Rsa] {
        let ca = Ca::new("TPM vendor root");
        let ak = ca.tpm_ak(kind, Some("SLB9670"));
        let evidence = tpm_evidence(&kind, &ak, &quote(&binding("tpm2")));
        let verified = check("tpm2", &evidence, &[ca.pinned()]).expect("valid quote");
        assert_eq!(verified.root_id, ca.pinned().id);
        assert_eq!(verified.model.as_deref(), Some("SLB9670"));
    }
}

#[test]
fn a_tpm_quote_for_another_challenge_vendor_domain_or_key_is_refused() {
    let ca = Ca::new("TPM vendor root");
    let ak = ca.tpm_ak(AkKey::Ecdsa, None);
    for other in [
        attestation_binding(b"another-challenge", TRUST_DOMAIN, "tpm2", DEVICE_KEY),
        attestation_binding(b"server-challenge", "org-acme", "tpm2", DEVICE_KEY),
        attestation_binding(b"server-challenge", TRUST_DOMAIN, "apple_mda", DEVICE_KEY),
        attestation_binding(
            b"server-challenge",
            TRUST_DOMAIN,
            "tpm2",
            "another-device-key",
        ),
    ] {
        let evidence = tpm_evidence(&AkKey::Ecdsa, &ak, &quote(&other));
        assert!(matches!(
            check("tpm2", &evidence, &[ca.pinned()]),
            Err(AttestationError::Untrusted(_))
        ));
    }
}

#[test]
fn a_tpm_quote_signed_by_another_key_is_refused() {
    let ca = Ca::new("TPM vendor root");
    let ak = ca.tpm_ak(AkKey::Ecdsa, None);
    let intruder = rcgen::KeyPair::generate().expect("intruder");
    let quote_bytes = quote(&binding("tpm2"));
    let forged = json!({
        "ak_chain_b64": ak.chain_der.iter().map(|der| B64.encode(der)).collect::<Vec<_>>(),
        "quote_b64": B64.encode(&quote_bytes),
        "signature_b64": B64.encode(sign_quote(&AkKey::Ecdsa, &intruder, &quote_bytes)),
    })
    .to_string();
    assert_eq!(
        check("tpm2", &forged, &[ca.pinned()]),
        Err(AttestationError::Untrusted(
            "the quote is not signed by the attestation key"
        ))
    );
}

#[test]
fn evidence_whose_chain_ends_at_an_unpinned_root_is_refused() {
    let ca = Ca::new("TPM vendor root");
    let other = Ca::new("Another root");
    let ak = ca.tpm_ak(AkKey::Ecdsa, None);
    let evidence = tpm_evidence(&AkKey::Ecdsa, &ak, &quote(&binding("tpm2")));
    assert!(matches!(
        check("tpm2", &evidence, &[other.pinned()]),
        Err(AttestationError::Untrusted(_))
    ));
    assert!(check("tpm2", &evidence, &[]).is_err());
}

#[test]
fn a_chain_outside_its_validity_is_refused() {
    let ca = Ca::new("TPM vendor root");
    let ak = ca.tpm_ak(AkKey::Ecdsa, None);
    let evidence = tpm_evidence(&AkKey::Ecdsa, &ak, &quote(&binding("tpm2")));
    let far_future = now().saturating_add(3_000 * 365 * 24 * 3600);
    let refused = vendor("tpm2").expect("vendor").verify(&VerifyInput {
        evidence: &evidence,
        binding: binding("tpm2"),
        roots: &[ca.pinned()],
        now_secs: far_future,
        max_chain: MAX_CHAIN,
    });
    assert!(refused.is_err());
}

#[test]
fn arbitrary_custom_json_and_truncated_quotes_are_refused() {
    let ca = Ca::new("TPM vendor root");
    let custom = json!({
        "device_id": "d", "boot_id": "b", "hardware_vendor": "tpm2",
        "device_pubkey_b64": DEVICE_KEY, "nonce": "n", "iat": 1, "exp": 2
    })
    .to_string();
    assert!(matches!(
        check("tpm2", &custom, &[ca.pinned()]),
        Err(AttestationError::Malformed(_))
    ));
    let ak = ca.tpm_ak(AkKey::Ecdsa, None);
    let mut short = quote(&binding("tpm2"));
    short.truncate(20);
    let evidence = tpm_evidence(&AkKey::Ecdsa, &ak, &short);
    assert!(matches!(
        check("tpm2", &evidence, &[ca.pinned()]),
        Err(AttestationError::Malformed(_))
    ));
}

#[test]
fn an_apple_chain_with_the_freshness_code_of_this_enrolment_verifies() {
    let ca = Ca::new("Apple Enterprise Attestation Root");
    let freshness = grdr_crypto::sha256_digest(&binding("apple_mda"));
    let chain = ca.apple_leaf_chain(Some(&freshness));
    let verified = check("apple_mda", &apple_evidence(&chain), &[ca.pinned()]).expect("valid");
    assert_eq!(verified.root_id, ca.pinned().id);
    assert_eq!(verified.model, None);
}

#[test]
fn an_apple_chain_with_another_missing_or_unpinned_freshness_is_refused() {
    let ca = Ca::new("Apple Enterprise Attestation Root");
    let stale = grdr_crypto::sha256_digest(b"someone else's nonce");
    let wrong = ca.apple_leaf_chain(Some(&stale));
    assert!(check("apple_mda", &apple_evidence(&wrong), &[ca.pinned()]).is_err());
    let missing = ca.apple_leaf_chain(None);
    assert!(check("apple_mda", &apple_evidence(&missing), &[ca.pinned()]).is_err());
    let freshness = grdr_crypto::sha256_digest(&binding("apple_mda"));
    let good = ca.apple_leaf_chain(Some(&freshness));
    let other = Ca::new("Other root");
    assert!(check("apple_mda", &apple_evidence(&good), &[other.pinned()]).is_err());
}

#[test]
fn only_a_single_ca_certificate_can_be_pinned_as_a_root() {
    let ca = Ca::new("Root");
    let ak = ca.tpm_ak(AkKey::Ecdsa, None);
    let leaf_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        B64.encode(&ak.chain_der[0])
    );
    assert!(HardwareTrustRoot::from_pem(&leaf_pem, now()).is_err());
    assert!(HardwareTrustRoot::from_pem("not a certificate", now()).is_err());
    let trailing = format!("{}trailing-data\n", ca.issuer.pem());
    assert!(HardwareTrustRoot::from_pem(&trailing, now()).is_err());
    assert_eq!(ca.pinned().id.len(), 64);
}

#[test]
fn leaf_ca_missing_ku_eku_unknown_critical_and_root_as_leaf_are_refused() {
    let ca = Ca::new("Root");
    let root_der = ca.issuer.der().to_vec();
    let freshness = grdr_crypto::sha256_digest(&binding("apple_mda"));
    assert!(check("apple_mda", &apple_evidence(&[root_der]), &[ca.pinned()]).is_err());

    // TPM leaf missing EKU.
    let key = KeyPair::generate().expect("k");
    let mut no_eku = CertificateParams::default();
    no_eku.distinguished_name.push(DnType::CommonName, "no eku");
    no_eku.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let no_eku_cert = no_eku.signed_by(&key, &ca.issuer).expect("cert");
    let no_eku_ak = Ak {
        key,
        chain_der: vec![no_eku_cert.der().to_vec()],
    };
    assert!(
        check(
            "tpm2",
            &tpm_evidence(&AkKey::Ecdsa, &no_eku_ak, &quote(&binding("tpm2"))),
            &[ca.pinned()]
        )
        .is_err()
    );

    // TPM leaf missing digitalSignature KU.
    let key2 = KeyPair::generate().expect("k2");
    let mut no_ku = CertificateParams::default();
    no_ku.distinguished_name.push(DnType::CommonName, "no ku");
    no_ku.extended_key_usages = vec![ExtendedKeyUsagePurpose::Other(vec![2, 23, 133, 8, 3])];
    let no_ku_cert = no_ku.signed_by(&key2, &ca.issuer).expect("cert");
    let no_ku_ak = Ak {
        key: key2,
        chain_der: vec![no_ku_cert.der().to_vec()],
    };
    assert!(
        check(
            "tpm2",
            &tpm_evidence(&AkKey::Ecdsa, &no_ku_ak, &quote(&binding("tpm2"))),
            &[ca.pinned()]
        )
        .is_err()
    );

    // Leaf marked as CA with unknown critical extension.
    let mut crit_params = CertificateParams::default();
    crit_params
        .distinguished_name
        .push(DnType::CommonName, "crit leaf");
    let mut octets = vec![0x04, u8::try_from(freshness.len()).expect("len")];
    octets.extend_from_slice(&freshness);
    crit_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 2, 840, 113_635, 100, 8, 11, 1],
            octets.clone(),
        ));
    let mut unknown = CustomExtension::from_oid_content(&[1, 2, 3, 4, 5, 6, 7], vec![0x05, 0x00]);
    unknown.set_criticality(true);
    crit_params.custom_extensions.push(unknown);
    let crit_key = KeyPair::generate().expect("crit key");
    let crit_cert = crit_params.signed_by(&crit_key, &ca.issuer).expect("cert");
    assert!(
        check(
            "apple_mda",
            &apple_evidence(&[crit_cert.der().to_vec()]),
            &[ca.pinned()]
        )
        .is_err()
    );

    // Apple raw unwrapped freshness code and duplicate freshness extension.
    let mut raw_params = CertificateParams::default();
    raw_params
        .distinguished_name
        .push(DnType::CommonName, "raw apple");
    raw_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 2, 840, 113_635, 100, 8, 11, 1],
            freshness.to_vec(),
        ));
    let raw_cert = raw_params
        .signed_by(&KeyPair::generate().expect("raw"), &ca.issuer)
        .expect("cert");
    assert!(
        check(
            "apple_mda",
            &apple_evidence(&[raw_cert.der().to_vec()]),
            &[ca.pinned()]
        )
        .is_err()
    );

    let mut dup_params = CertificateParams::default();
    dup_params
        .distinguished_name
        .push(DnType::CommonName, "dup apple");
    dup_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 2, 840, 113_635, 100, 8, 11, 1],
            octets.clone(),
        ));
    dup_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 2, 840, 113_635, 100, 8, 11, 1],
            octets,
        ));
    let dup_cert = dup_params
        .signed_by(&KeyPair::generate().expect("dup"), &ca.issuer)
        .expect("cert");
    assert!(
        check(
            "apple_mda",
            &apple_evidence(&[dup_cert.der().to_vec()]),
            &[ca.pinned()]
        )
        .is_err()
    );

    // Intermediate without keyCertSign and intermediate exceeding pathLenConstraint=0.
    let mut inter_params = CertificateParams::default();
    inter_params
        .distinguished_name
        .push(DnType::CommonName, "bad inter");
    inter_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    inter_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let inter_key = KeyPair::generate().expect("inter key");
    let bad_inter = inter_params
        .signed_by(&inter_key, &ca.issuer)
        .expect("inter");
    let bad_inter_issuer = rcgen::Issuer::new(inter_params, inter_key);
    let mut leaf_under_bad = CertificateParams::default();
    leaf_under_bad
        .distinguished_name
        .push(DnType::CommonName, "leaf under bad");
    let mut good_octets = vec![0x04, u8::try_from(freshness.len()).expect("len")];
    good_octets.extend_from_slice(&freshness);
    leaf_under_bad
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 2, 840, 113_635, 100, 8, 11, 1],
            good_octets.clone(),
        ));
    let leaf_cert = leaf_under_bad
        .signed_by(&KeyPair::generate().expect("leaf"), &bad_inter_issuer)
        .expect("leaf");
    assert!(
        check(
            "apple_mda",
            &apple_evidence(&[leaf_cert.der().to_vec(), bad_inter.der().to_vec()]),
            &[ca.pinned()]
        )
        .is_err()
    );

    // Control characters in TPM model rejected.
    let ctrl_ak = ca.tpm_ak(AkKey::Ecdsa, Some("SLB\n9670"));
    assert!(matches!(
        check(
            "tpm2",
            &tpm_evidence(&AkKey::Ecdsa, &ctrl_ak, &quote(&binding("tpm2"))),
            &[ca.pinned()]
        ),
        Err(AttestationError::Malformed(_))
    ));
}
