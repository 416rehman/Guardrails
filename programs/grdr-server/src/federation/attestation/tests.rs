// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::SigningKeypair;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_RSA_SHA256, RsaKeySize,
};
use serde_json::json;

use super::fixtures::{
    APPLE_FRESHNESS_OID, APPLE_SERIAL_OID, APPLE_UDID_OID, Ak, AkKey, Ca, DEFAULT_QUALIFIED_SIGNER,
    REQUIRED_CERTIFIED_ATTRS, TPM_ALG_ECC, TPM_ALG_NULL, TPM_ECC_NIST_P256, certify_info,
    certify_info_with_names, der, now, quote, quote_with_signer, sign_apple_leaf_pop,
    sign_device_pop, sign_quote, sign_tpm_key_pop, tpm_name_sha256, tpmt_public_ecc,
    tpmt_public_ecc_with_policy,
};
use super::{
    AttestationError, HardwareKeyCurve, HardwareTrustRoot, KeyResidencyProof, VerifiedHardware,
    VerifyInput, attestation_binding, decode_b64, key_protection_for_residency, vendor,
    verify_device_pop,
};
use crate::federation::types::KeyProtectionGrade;

const DEVICE_KEY: &str = "device-public-key-b64";
const TRUST_DOMAIN: &str = "org-default";
const MAX_CHAIN: usize = 5;
const MAX_PROP_LEN: usize = 256;
const SERIAL: &str = "C02XYZ123456";
const UDID: &str = "00008103-001234567890001E";

fn binding(vendor_id: &str) -> [u8; 32] {
    attestation_binding(b"server-challenge", TRUST_DOMAIN, vendor_id, DEVICE_KEY)
}

#[allow(clippy::too_many_arguments)]
fn tpm_evidence_parts(
    kind: &AkKey,
    ak: &Ak,
    quote_bytes: &[u8],
    certify_bytes: &[u8],
    certified_pub: &[u8],
    certify_signer: &KeyPair,
    certified_pop_b64: &str,
) -> String {
    json!({
        "ak_chain_b64": ak.chain_der.iter().map(|d| B64.encode(d)).collect::<Vec<_>>(),
        "quote_b64": B64.encode(quote_bytes),
        "signature_b64": B64.encode(sign_quote(kind, &ak.key, quote_bytes)),
        "certify_info_b64": B64.encode(certify_bytes),
        "certify_signature_b64": B64.encode(sign_quote(kind, certify_signer, certify_bytes)),
        "certified_public_b64": B64.encode(certified_pub),
        "certified_pop_signature_b64": certified_pop_b64,
    })
    .to_string()
}

fn tpm_evidence(kind: &AkKey, ak: &Ak, quote_bytes: &[u8]) -> String {
    let b = binding("tpm2");
    let certified_key = KeyPair::generate().expect("certified key");
    let certified_pub =
        tpmt_public_ecc(TPM_ECC_NIST_P256, REQUIRED_CERTIFIED_ATTRS, &certified_key);
    let cert_bytes = certify_info(DEFAULT_QUALIFIED_SIGNER, &b, &certified_pub);
    let pop = sign_tpm_key_pop(&certified_key, &b);
    tpm_evidence_parts(
        kind,
        ak,
        quote_bytes,
        &cert_bytes,
        &certified_pub,
        &ak.key,
        &pop,
    )
}

fn apple_evidence(chain: &[Vec<u8>], leaf_pop_b64: &str) -> String {
    json!({
        "chain_b64": chain.iter().map(|d| B64.encode(d)).collect::<Vec<_>>(),
        "leaf_pop_signature_b64": leaf_pop_b64,
    })
    .to_string()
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
        max_property_len: MAX_PROP_LEN,
    })
}

#[test]
fn a_tpm_quote_and_certify_over_the_challenge_verify_for_both_ak_types() {
    for kind in [AkKey::Ecdsa, AkKey::Rsa] {
        let ca = Ca::new("TPM vendor root");
        let ak = ca.tpm_ak(kind, Some("SLB9670"));
        let evidence = tpm_evidence(&kind, &ak, &quote(&binding("tpm2")));
        let verified = check("tpm2", &evidence, &[ca.pinned()]).expect("valid quote and certify");
        assert_eq!(verified.root_id, ca.pinned().id);
        assert_eq!(verified.model.as_deref(), Some("SLB9670"));
        assert!(matches!(
            verified.residency,
            KeyResidencyProof::HardwareBound {
                curve: HardwareKeyCurve::P256,
                ..
            }
        ));
    }

    // adminWithPolicy (bit 7) satisfies auth policy requirement with a 32-byte SHA-256 authPolicy.
    let ca = Ca::new("TPM policy root");
    let ak = ca.tpm_ak(AkKey::Ecdsa, None);
    let b = binding("tpm2");
    let cert_key = KeyPair::generate().expect("cert key");
    let raw = cert_key.public_key_raw();
    let policy_attrs = (REQUIRED_CERTIFIED_ATTRS & !(1 << 6)) | (1 << 7);
    let pub_bytes = tpmt_public_ecc_with_policy(
        TPM_ALG_ECC,
        0x000b,
        policy_attrs,
        &[0xaa; 32],
        TPM_ALG_NULL,
        0x0018,
        0x000b,
        TPM_ECC_NIST_P256,
        TPM_ALG_NULL,
        &raw[1..33],
        &raw[33..65],
    );
    let cert_bytes = certify_info(DEFAULT_QUALIFIED_SIGNER, &b, &pub_bytes);
    let pop = sign_tpm_key_pop(&cert_key, &b);
    let ev = tpm_evidence_parts(
        &AkKey::Ecdsa,
        &ak,
        &quote(&b),
        &cert_bytes,
        &pub_bytes,
        &ak.key,
        &pop,
    );
    assert!(check("tpm2", &ev, &[ca.pinned()]).is_ok());
}

#[test]
fn tpm_rejects_restricted_reserved_self_cert_bad_pop_and_bad_policy() {
    let ca = Ca::new("TPM vendor root");
    let ak = ca.tpm_ak(AkKey::Ecdsa, None);
    let b = binding("tpm2");
    let good_quote = quote(&b);
    let cert_key = KeyPair::generate().expect("cert key");
    let raw = cert_key.public_key_raw();
    let good_pop = sign_tpm_key_pop(&cert_key, &b);

    for bad_attr in [
        REQUIRED_CERTIFIED_ATTRS & !(1 << 1),
        REQUIRED_CERTIFIED_ATTRS & !(1 << 4),
        REQUIRED_CERTIFIED_ATTRS & !(1 << 5),
        REQUIRED_CERTIFIED_ATTRS & !(1 << 6),
        REQUIRED_CERTIFIED_ATTRS & !(1 << 18),
        REQUIRED_CERTIFIED_ATTRS | (1 << 11),
        REQUIRED_CERTIFIED_ATTRS | (1 << 16),
        REQUIRED_CERTIFIED_ATTRS | (1 << 17),
        REQUIRED_CERTIFIED_ATTRS | (1 << 0),
        REQUIRED_CERTIFIED_ATTRS | (1 << 3),
        REQUIRED_CERTIFIED_ATTRS | (1 << 8),
        REQUIRED_CERTIFIED_ATTRS | (1 << 12),
        REQUIRED_CERTIFIED_ATTRS | (1 << 20),
    ] {
        let pub_bytes = tpmt_public_ecc(TPM_ECC_NIST_P256, bad_attr, &cert_key);
        let cert_bytes = certify_info(DEFAULT_QUALIFIED_SIGNER, &b, &pub_bytes);
        let ev = tpm_evidence_parts(
            &AkKey::Ecdsa,
            &ak,
            &good_quote,
            &cert_bytes,
            &pub_bytes,
            &ak.key,
            &good_pop,
        );
        assert!(
            check("tpm2", &ev, &[ca.pinned()]).is_err(),
            "attr {bad_attr:#x}"
        );
    }

    // Reject authPolicy lengths other than 0 or 32 bytes.
    for bad_policy in [vec![0x11; 16], vec![0x22; 64]] {
        let pub_bytes = tpmt_public_ecc_with_policy(
            TPM_ALG_ECC,
            0x000b,
            REQUIRED_CERTIFIED_ATTRS,
            &bad_policy,
            TPM_ALG_NULL,
            0x0018,
            0x000b,
            TPM_ECC_NIST_P256,
            TPM_ALG_NULL,
            &raw[1..33],
            &raw[33..65],
        );
        let cert_bytes = certify_info(DEFAULT_QUALIFIED_SIGNER, &b, &pub_bytes);
        let ev = tpm_evidence_parts(
            &AkKey::Ecdsa,
            &ak,
            &good_quote,
            &cert_bytes,
            &pub_bytes,
            &ak.key,
            &good_pop,
        );
        assert!(check("tpm2", &ev, &[ca.pinned()]).is_err());
    }

    for (ktype, name_alg, sym, scheme, hash, curve, kdf, x, y) in [
        (
            0x0001,
            0x000b,
            TPM_ALG_NULL,
            0x0018,
            0x000b,
            TPM_ECC_NIST_P256,
            TPM_ALG_NULL,
            &raw[1..33],
            &raw[33..65],
        ),
        (
            TPM_ALG_ECC,
            0x0004,
            TPM_ALG_NULL,
            0x0018,
            0x000b,
            TPM_ECC_NIST_P256,
            TPM_ALG_NULL,
            &raw[1..33],
            &raw[33..65],
        ),
        (
            TPM_ALG_ECC,
            0x000b,
            0x0006,
            0x0018,
            0x000b,
            TPM_ECC_NIST_P256,
            TPM_ALG_NULL,
            &raw[1..33],
            &raw[33..65],
        ),
        (
            TPM_ALG_ECC,
            0x000b,
            TPM_ALG_NULL,
            0x001a,
            0x000b,
            TPM_ECC_NIST_P256,
            TPM_ALG_NULL,
            &raw[1..33],
            &raw[33..65],
        ),
        (
            TPM_ALG_ECC,
            0x000b,
            TPM_ALG_NULL,
            0x0018,
            0x0004,
            TPM_ECC_NIST_P256,
            TPM_ALG_NULL,
            &raw[1..33],
            &raw[33..65],
        ),
        (
            TPM_ALG_ECC,
            0x000b,
            TPM_ALG_NULL,
            0x0018,
            0x000b,
            0x0004,
            TPM_ALG_NULL,
            &raw[1..33],
            &raw[33..65],
        ),
        (
            TPM_ALG_ECC,
            0x000b,
            TPM_ALG_NULL,
            0x0018,
            0x000b,
            TPM_ECC_NIST_P256,
            0x0022,
            &raw[1..33],
            &raw[33..65],
        ),
        (
            TPM_ALG_ECC,
            0x000b,
            TPM_ALG_NULL,
            0x0018,
            0x000b,
            TPM_ECC_NIST_P256,
            TPM_ALG_NULL,
            &[0u8; 32],
            &[0u8; 32],
        ),
    ] {
        let pub_bytes = tpmt_public_ecc_with_policy(
            ktype,
            name_alg,
            REQUIRED_CERTIFIED_ATTRS,
            &[],
            sym,
            scheme,
            hash,
            curve,
            kdf,
            x,
            y,
        );
        let cert_bytes = certify_info(DEFAULT_QUALIFIED_SIGNER, &b, &pub_bytes);
        let ev = tpm_evidence_parts(
            &AkKey::Ecdsa,
            &ak,
            &good_quote,
            &cert_bytes,
            &pub_bytes,
            &ak.key,
            &good_pop,
        );
        assert!(check("tpm2", &ev, &[ca.pinned()]).is_err());
    }

    // AK self-certification: same SPKI point, certified_name == signer, qualified_name == signer,
    // and qualified_name == certified_name.
    let ak_pub = tpmt_public_ecc(TPM_ECC_NIST_P256, REQUIRED_CERTIFIED_ATTRS, &ak.key);
    let ak_certify = certify_info(DEFAULT_QUALIFIED_SIGNER, &b, &ak_pub);
    let ak_pop = sign_tpm_key_pop(&ak.key, &b);
    assert!(
        check(
            "tpm2",
            &tpm_evidence_parts(
                &AkKey::Ecdsa,
                &ak,
                &good_quote,
                &ak_certify,
                &ak_pub,
                &ak.key,
                &ak_pop
            ),
            &[ca.pinned()]
        )
        .is_err()
    );

    let good_pub = tpmt_public_ecc(TPM_ECC_NIST_P256, REQUIRED_CERTIFIED_ATTRS, &cert_key);
    let good_name = tpm_name_sha256(&good_pub);
    let self_name_quote = quote_with_signer(&good_name, &b);
    let self_name_certify = certify_info(&good_name, &b, &good_pub);
    assert!(
        check(
            "tpm2",
            &tpm_evidence_parts(
                &AkKey::Ecdsa,
                &ak,
                &self_name_quote,
                &self_name_certify,
                &good_pub,
                &ak.key,
                &good_pop
            ),
            &[ca.pinned()]
        )
        .is_err()
    );

    let self_qn_certify = certify_info_with_names(
        DEFAULT_QUALIFIED_SIGNER,
        &b,
        &good_name,
        DEFAULT_QUALIFIED_SIGNER,
    );
    assert!(
        check(
            "tpm2",
            &tpm_evidence_parts(
                &AkKey::Ecdsa,
                &ak,
                &good_quote,
                &self_qn_certify,
                &good_pub,
                &ak.key,
                &good_pop
            ),
            &[ca.pinned()]
        )
        .is_err()
    );

    let same_qn_certify =
        certify_info_with_names(DEFAULT_QUALIFIED_SIGNER, &b, &good_name, &good_name);
    assert!(
        check(
            "tpm2",
            &tpm_evidence_parts(
                &AkKey::Ecdsa,
                &ak,
                &good_quote,
                &same_qn_certify,
                &good_pub,
                &ak.key,
                &good_pop
            ),
            &[ca.pinned()]
        )
        .is_err()
    );

    // Missing, wrong-key, wrong-binding, whitespace-padded, and malformed certified key PoP.
    let good_certify = certify_info(DEFAULT_QUALIFIED_SIGNER, &b, &good_pub);
    let other_pub = tpmt_public_ecc(
        TPM_ECC_NIST_P256,
        REQUIRED_CERTIFIED_ATTRS,
        &KeyPair::generate().expect("other"),
    );
    assert!(
        check(
            "tpm2",
            &tpm_evidence_parts(
                &AkKey::Ecdsa,
                &ak,
                &good_quote,
                &good_certify,
                &other_pub,
                &ak.key,
                &good_pop
            ),
            &[ca.pinned()]
        )
        .is_err()
    );

    let intruder = KeyPair::generate().expect("intruder");
    assert!(
        check(
            "tpm2",
            &tpm_evidence_parts(
                &AkKey::Ecdsa,
                &ak,
                &good_quote,
                &good_certify,
                &good_pub,
                &intruder,
                &good_pop
            ),
            &[ca.pinned()]
        )
        .is_err()
    );

    let other_binding = attestation_binding(b"other", TRUST_DOMAIN, "tpm2", DEVICE_KEY);
    let stale_certify = certify_info(DEFAULT_QUALIFIED_SIGNER, &other_binding, &good_pub);
    assert!(
        check(
            "tpm2",
            &tpm_evidence_parts(
                &AkKey::Ecdsa,
                &ak,
                &good_quote,
                &stale_certify,
                &good_pub,
                &ak.key,
                &good_pop
            ),
            &[ca.pinned()]
        )
        .is_err()
    );

    let mut wrong_signer = DEFAULT_QUALIFIED_SIGNER.to_vec();
    wrong_signer[2] ^= 0xff;
    let mismatched_certify = certify_info(&wrong_signer, &b, &good_pub);
    assert!(
        check(
            "tpm2",
            &tpm_evidence_parts(
                &AkKey::Ecdsa,
                &ak,
                &good_quote,
                &mismatched_certify,
                &good_pub,
                &ak.key,
                &good_pop
            ),
            &[ca.pinned()]
        )
        .is_err()
    );

    let missing_certify = json!({
        "ak_chain_b64": ak.chain_der.iter().map(|d| B64.encode(d)).collect::<Vec<_>>(),
        "quote_b64": B64.encode(&good_quote),
        "signature_b64": B64.encode(sign_quote(&AkKey::Ecdsa, &ak.key, &good_quote)),
    })
    .to_string();
    assert!(matches!(
        check("tpm2", &missing_certify, &[ca.pinned()]),
        Err(AttestationError::Malformed(_))
    ));

    let wrong_key = KeyPair::generate().expect("wrong key");
    for bad_pop in [
        String::new(),
        "not-base64!!!".to_owned(),
        format!(" {good_pop}"),
        sign_tpm_key_pop(&wrong_key, &b),
        sign_tpm_key_pop(&cert_key, &other_binding),
    ] {
        assert!(
            check(
                "tpm2",
                &tpm_evidence_parts(
                    &AkKey::Ecdsa,
                    &ak,
                    &good_quote,
                    &good_certify,
                    &good_pub,
                    &ak.key,
                    &bad_pop
                ),
                &[ca.pinned()]
            )
            .is_err()
        );
    }

    let missing_pop = json!({
        "ak_chain_b64": ak.chain_der.iter().map(|d| B64.encode(d)).collect::<Vec<_>>(),
        "quote_b64": B64.encode(&good_quote),
        "signature_b64": B64.encode(sign_quote(&AkKey::Ecdsa, &ak.key, &good_quote)),
        "certify_info_b64": B64.encode(&good_certify),
        "certify_signature_b64": B64.encode(sign_quote(&AkKey::Ecdsa, &ak.key, &good_certify)),
        "certified_public_b64": B64.encode(&good_pub),
    })
    .to_string();
    assert!(matches!(
        check("tpm2", &missing_pop, &[ca.pinned()]),
        Err(AttestationError::Malformed(_))
    ));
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
    let intruder = KeyPair::generate().expect("intruder");
    let b = binding("tpm2");
    let quote_bytes = quote(&b);
    let cert_key = KeyPair::generate().expect("cert key");
    let cert_pub = tpmt_public_ecc(TPM_ECC_NIST_P256, REQUIRED_CERTIFIED_ATTRS, &cert_key);
    let cert_bytes = certify_info(DEFAULT_QUALIFIED_SIGNER, &b, &cert_pub);
    let forged = json!({
        "ak_chain_b64": ak.chain_der.iter().map(|d| B64.encode(d)).collect::<Vec<_>>(),
        "quote_b64": B64.encode(&quote_bytes),
        "signature_b64": B64.encode(sign_quote(&AkKey::Ecdsa, &intruder, &quote_bytes)),
        "certify_info_b64": B64.encode(&cert_bytes),
        "certify_signature_b64": B64.encode(sign_quote(&AkKey::Ecdsa, &ak.key, &cert_bytes)),
        "certified_public_b64": B64.encode(&cert_pub),
        "certified_pop_signature_b64": sign_tpm_key_pop(&cert_key, &b),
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
fn evidence_whose_chain_ends_at_an_unpinned_root_and_expired_chain_are_refused() {
    let ca = Ca::new("TPM vendor root");
    let other = Ca::new("Another root");
    let ak = ca.tpm_ak(AkKey::Ecdsa, None);
    let evidence = tpm_evidence(&AkKey::Ecdsa, &ak, &quote(&binding("tpm2")));
    assert!(matches!(
        check("tpm2", &evidence, &[other.pinned()]),
        Err(AttestationError::Untrusted(_))
    ));
    assert!(check("tpm2", &evidence, &[]).is_err());

    let far_future = now().saturating_add(3_000 * 365 * 24 * 3600);
    let expired = vendor("tpm2").expect("vendor").verify(&VerifyInput {
        evidence: &evidence,
        binding: binding("tpm2"),
        roots: &[ca.pinned()],
        now_secs: far_future,
        max_chain: MAX_CHAIN,
        max_property_len: MAX_PROP_LEN,
    });
    assert!(expired.is_err());
}

#[test]
fn an_apple_chain_with_freshness_device_props_and_leaf_pop_verifies() {
    let ca = Ca::new("Apple Enterprise Attestation Root");
    let b = binding("apple_mda");
    let freshness = grdr_crypto::sha256_digest(&b);
    let (leaf_key, chain) =
        ca.apple_leaf_chain_with_props(Some(&freshness), Some(SERIAL), Some(UDID));
    let pop = sign_apple_leaf_pop(&leaf_key, &b);
    let verified =
        check("apple_mda", &apple_evidence(&chain, &pop), &[ca.pinned()]).expect("valid");
    assert_eq!(verified.root_id, ca.pinned().id);
    assert_eq!(verified.model, None);
    let props = verified.apple_properties.expect("apple properties");
    assert_eq!(props.serial, SERIAL);
    assert_eq!(props.udid, UDID);
    assert!(matches!(
        verified.residency,
        KeyResidencyProof::HardwareBound {
            curve: HardwareKeyCurve::P256,
            ..
        }
    ));
}

#[test]
fn apple_rejects_bad_pop_missing_or_forged_props_non_p256_and_missing_ku() {
    let ca = Ca::new("Apple Enterprise Attestation Root");
    let b = binding("apple_mda");
    let freshness = grdr_crypto::sha256_digest(&b);
    let (leaf_key, chain) =
        ca.apple_leaf_chain_with_props(Some(&freshness), Some(SERIAL), Some(UDID));
    let good_pop = sign_apple_leaf_pop(&leaf_key, &b);

    let wrong_key = KeyPair::generate().expect("wrong key");
    let wrong_pop = sign_apple_leaf_pop(&wrong_key, &b);
    let other_binding = attestation_binding(b"other", TRUST_DOMAIN, "apple_mda", DEVICE_KEY);
    let wrong_binding_pop = sign_apple_leaf_pop(&leaf_key, &other_binding);
    let padded_pop = format!(" {good_pop}");
    for bad_pop in [
        "",
        "not-base64!!!",
        padded_pop.as_str(),
        wrong_pop.as_str(),
        wrong_binding_pop.as_str(),
    ] {
        assert!(
            check(
                "apple_mda",
                &apple_evidence(&chain, bad_pop),
                &[ca.pinned()]
            )
            .is_err()
        );
    }

    let extra_field = json!({
        "chain_b64": chain.iter().map(|d| B64.encode(d)).collect::<Vec<_>>(),
        "leaf_pop_signature_b64": good_pop,
        "serial_number": SERIAL,
    })
    .to_string();
    assert!(check("apple_mda", &extra_field, &[ca.pinned()]).is_err());

    let (no_serial_k, no_serial) =
        ca.apple_leaf_chain_with_props(Some(&freshness), None, Some(UDID));
    assert!(
        check(
            "apple_mda",
            &apple_evidence(&no_serial, &sign_apple_leaf_pop(&no_serial_k, &b)),
            &[ca.pinned()]
        )
        .is_err()
    );

    let (no_udid_k, no_udid) = ca.apple_leaf_chain_with_props(Some(&freshness), Some(SERIAL), None);
    assert!(
        check(
            "apple_mda",
            &apple_evidence(&no_udid, &sign_apple_leaf_pop(&no_udid_k, &b)),
            &[ca.pinned()]
        )
        .is_err()
    );

    let (ws_serial_k, ws_serial) =
        ca.apple_leaf_chain_with_props(Some(&freshness), Some(" C02XYZ "), Some(UDID));
    assert!(
        check(
            "apple_mda",
            &apple_evidence(&ws_serial, &sign_apple_leaf_pop(&ws_serial_k, &b)),
            &[ca.pinned()]
        )
        .is_err()
    );

    let (ctrl_k, ctrl_chain) =
        ca.apple_leaf_chain_with_props(Some(&freshness), Some("ABC\n123"), Some(UDID));
    assert!(
        check(
            "apple_mda",
            &apple_evidence(&ctrl_chain, &sign_apple_leaf_pop(&ctrl_k, &b)),
            &[ca.pinned()]
        )
        .is_err()
    );

    let (no_fresh_k, no_fresh) = ca.apple_leaf_chain_with_props(None, Some(SERIAL), Some(UDID));
    assert!(
        check(
            "apple_mda",
            &apple_evidence(&no_fresh, &sign_apple_leaf_pop(&no_fresh_k, &b)),
            &[ca.pinned()]
        )
        .is_err()
    );

    let other = Ca::new("Other root");
    assert!(
        check(
            "apple_mda",
            &apple_evidence(&chain, &good_pop),
            &[other.pinned()]
        )
        .is_err()
    );

    let mut octets = vec![0x04, u8::try_from(freshness.len()).expect("len")];
    octets.extend_from_slice(&freshness);
    let mut no_ku = CertificateParams::default();
    no_ku
        .distinguished_name
        .push(DnType::CommonName, "no ku apple");
    no_ku
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            APPLE_FRESHNESS_OID,
            octets.clone(),
        ));
    no_ku
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            APPLE_SERIAL_OID,
            der(0x0c, SERIAL.as_bytes()),
        ));
    no_ku
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            APPLE_UDID_OID,
            der(0x13, UDID.as_bytes()),
        ));
    let no_ku_key = KeyPair::generate().expect("no ku key");
    let no_ku_cert = no_ku.signed_by(&no_ku_key, &ca.issuer).expect("cert");
    assert!(
        check(
            "apple_mda",
            &apple_evidence(
                &[no_ku_cert.der().to_vec()],
                &sign_apple_leaf_pop(&no_ku_key, &b)
            ),
            &[ca.pinned()]
        )
        .is_err()
    );

    let mut dup_params = CertificateParams::default();
    dup_params
        .distinguished_name
        .push(DnType::CommonName, "dup serial");
    dup_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    dup_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            APPLE_FRESHNESS_OID,
            octets.clone(),
        ));
    dup_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            APPLE_SERIAL_OID,
            der(0x0c, SERIAL.as_bytes()),
        ));
    dup_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            APPLE_SERIAL_OID,
            der(0x0c, SERIAL.as_bytes()),
        ));
    dup_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            APPLE_UDID_OID,
            der(0x13, UDID.as_bytes()),
        ));
    let dup_key = KeyPair::generate().expect("dup key");
    let dup_cert = dup_params
        .signed_by(&dup_key, &ca.issuer)
        .expect("dup cert");
    assert!(
        check(
            "apple_mda",
            &apple_evidence(
                &[dup_cert.der().to_vec()],
                &sign_apple_leaf_pop(&dup_key, &b)
            ),
            &[ca.pinned()]
        )
        .is_err()
    );

    let mut rsa_params = CertificateParams::default();
    rsa_params
        .distinguished_name
        .push(DnType::CommonName, "rsa apple");
    rsa_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    rsa_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            APPLE_FRESHNESS_OID,
            octets.clone(),
        ));
    rsa_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            APPLE_SERIAL_OID,
            der(0x0c, SERIAL.as_bytes()),
        ));
    rsa_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            APPLE_UDID_OID,
            der(0x13, UDID.as_bytes()),
        ));
    let rsa_key = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048).expect("rsa");
    let rsa_cert = rsa_params
        .signed_by(&rsa_key, &ca.issuer)
        .expect("rsa cert");
    assert!(
        check(
            "apple_mda",
            &apple_evidence(
                &[rsa_cert.der().to_vec()],
                &sign_apple_leaf_pop(&rsa_key, &b)
            ),
            &[ca.pinned()]
        )
        .is_err()
    );

    let mut inter_params = CertificateParams::default();
    inter_params
        .distinguished_name
        .push(DnType::CommonName, "inter with props");
    inter_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    inter_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            APPLE_SERIAL_OID,
            der(0x0c, SERIAL.as_bytes()),
        ));
    inter_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            APPLE_UDID_OID,
            der(0x13, UDID.as_bytes()),
        ));
    let inter_key = KeyPair::generate().expect("inter key");
    let inter_cert = inter_params
        .signed_by(&inter_key, &ca.issuer)
        .expect("inter cert");
    let inter_issuer = rcgen::Issuer::new(inter_params, inter_key);
    let mut leaf_no_props = CertificateParams::default();
    leaf_no_props
        .distinguished_name
        .push(DnType::CommonName, "leaf no props");
    leaf_no_props.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_no_props
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            APPLE_FRESHNESS_OID,
            octets,
        ));
    let leaf_np_key = KeyPair::generate().expect("np key");
    let leaf_np_cert = leaf_no_props
        .signed_by(&leaf_np_key, &inter_issuer)
        .expect("np cert");
    assert!(
        check(
            "apple_mda",
            &apple_evidence(
                &[leaf_np_cert.der().to_vec(), inter_cert.der().to_vec()],
                &sign_apple_leaf_pop(&leaf_np_key, &b)
            ),
            &[ca.pinned()]
        )
        .is_err()
    );
}

#[test]
fn leaf_ca_missing_ku_eku_decode_b64_and_grade_stays_file_until_p256_auth() {
    let ca = Ca::new("Root");
    let ak = ca.tpm_ak(AkKey::Ecdsa, None);
    let leaf_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        B64.encode(&ak.chain_der[0])
    );
    assert!(HardwareTrustRoot::from_pem(&leaf_pem, now()).is_err());
    assert!(HardwareTrustRoot::from_pem("not a certificate", now()).is_err());
    assert!(HardwareTrustRoot::from_pem(&format!("{}trailing\n", ca.issuer.pem()), now()).is_err());

    let key = KeyPair::generate().expect("k");
    let mut no_eku = CertificateParams::default();
    no_eku.distinguished_name.push(DnType::CommonName, "no eku");
    no_eku.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let no_eku_ak = Ak {
        chain_der: vec![
            no_eku
                .signed_by(&key, &ca.issuer)
                .expect("cert")
                .der()
                .to_vec(),
        ],
        key,
    };
    assert!(
        check(
            "tpm2",
            &tpm_evidence(&AkKey::Ecdsa, &no_eku_ak, &quote(&binding("tpm2"))),
            &[ca.pinned()]
        )
        .is_err()
    );

    let key2 = KeyPair::generate().expect("k2");
    let mut no_ku = CertificateParams::default();
    no_ku.distinguished_name.push(DnType::CommonName, "no ku");
    no_ku.extended_key_usages = vec![ExtendedKeyUsagePurpose::Other(vec![2, 23, 133, 8, 3])];
    let no_ku_ak = Ak {
        chain_der: vec![
            no_ku
                .signed_by(&key2, &ca.issuer)
                .expect("cert")
                .der()
                .to_vec(),
        ],
        key: key2,
    };
    assert!(
        check(
            "tpm2",
            &tpm_evidence(&AkKey::Ecdsa, &no_ku_ak, &quote(&binding("tpm2"))),
            &[ca.pinned()]
        )
        .is_err()
    );

    let ctrl_ak = ca.tpm_ak(AkKey::Ecdsa, Some("SLB\n9670"));
    assert!(matches!(
        check(
            "tpm2",
            &tpm_evidence(&AkKey::Ecdsa, &ctrl_ak, &quote(&binding("tpm2"))),
            &[ca.pinned()]
        ),
        Err(AttestationError::Malformed(_))
    ));

    assert!(decode_b64("", "empty").is_err());
    assert!(decode_b64(" AQ==", "leading space").is_err());
    assert!(decode_b64("AQ== ", "trailing space").is_err());

    let dev = SigningKeypair::generate().expect("dev");
    let b = binding("tpm2");
    let pop = sign_device_pop(&dev, &b);
    assert!(verify_device_pop(&dev.public_key_b64(), &b, Some(&pop)).is_ok());
    assert!(verify_device_pop(&dev.public_key_b64(), &b, None).is_err());
    assert!(verify_device_pop(&dev.public_key_b64(), &b, Some(&format!(" {pop}"))).is_err());
    let other_dev = SigningKeypair::generate().expect("other dev");
    assert!(verify_device_pop(&other_dev.public_key_b64(), &b, Some(&pop)).is_err());

    assert_eq!(
        key_protection_for_residency(&KeyResidencyProof::Unverified, true),
        (KeyProtectionGrade::File, None)
    );
    let bound = KeyResidencyProof::HardwareBound {
        curve: HardwareKeyCurve::P256,
        public_key_b64: "cGxhY2Vob2xkZXI=".into(),
    };
    assert_eq!(
        key_protection_for_residency(&bound, false),
        (KeyProtectionGrade::File, None)
    );
    assert_eq!(
        key_protection_for_residency(&bound, true),
        (KeyProtectionGrade::File, Some("cGxhY2Vob2xkZXI=".into()))
    );
}
