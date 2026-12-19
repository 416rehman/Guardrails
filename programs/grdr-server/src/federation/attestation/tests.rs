// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::json;

use super::fixtures::{Ak, AkKey, Ca, now, quote, sign_quote};
use super::{
    AttestationError, HardwareTrustRoot, VerifiedHardware, VerifyInput, attestation_binding, vendor,
};

const DEVICE_KEY: &str = "device-public-key-b64";
const MAX_CHAIN: usize = 5;

fn binding() -> [u8; 32] {
    attestation_binding(b"server-challenge", DEVICE_KEY)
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
        binding: binding(),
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
        let evidence = tpm_evidence(&kind, &ak, &quote(&binding()));
        let verified = check("tpm2", &evidence, &[ca.pinned()]).expect("valid quote");
        assert_eq!(verified.root_id, ca.pinned().id);
        assert_eq!(verified.model.as_deref(), Some("SLB9670"));
    }
}

#[test]
fn a_tpm_quote_for_another_challenge_or_key_is_refused() {
    let ca = Ca::new("TPM vendor root");
    let ak = ca.tpm_ak(AkKey::Ecdsa, None);
    let other = attestation_binding(b"another-challenge", DEVICE_KEY);
    let replayed = tpm_evidence(&AkKey::Ecdsa, &ak, &quote(&other));
    assert!(matches!(
        check("tpm2", &replayed, &[ca.pinned()]),
        Err(AttestationError::Untrusted(_))
    ));
    let other_key = attestation_binding(b"server-challenge", "another-device-key");
    let swapped = tpm_evidence(&AkKey::Ecdsa, &ak, &quote(&other_key));
    assert!(check("tpm2", &swapped, &[ca.pinned()]).is_err());
}

#[test]
fn a_tpm_quote_signed_by_another_key_is_refused() {
    let ca = Ca::new("TPM vendor root");
    let ak = ca.tpm_ak(AkKey::Ecdsa, None);
    let intruder = rcgen::KeyPair::generate().expect("intruder");
    let quote_bytes = quote(&binding());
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
    let evidence = tpm_evidence(&AkKey::Ecdsa, &ak, &quote(&binding()));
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
    let evidence = tpm_evidence(&AkKey::Ecdsa, &ak, &quote(&binding()));
    let far_future = now().saturating_add(3_000 * 365 * 24 * 3600);
    let refused = vendor("tpm2").expect("vendor").verify(&VerifyInput {
        evidence: &evidence,
        binding: binding(),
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
    let mut short = quote(&binding());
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
    let freshness = grdr_crypto::sha256_digest(&binding());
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
    let freshness = grdr_crypto::sha256_digest(&binding());
    let good = ca.apple_leaf_chain(Some(&freshness));
    let other = Ca::new("Other root");
    assert!(check("apple_mda", &apple_evidence(&good), &[other.pinned()]).is_err());
}

#[test]
fn only_a_ca_certificate_can_be_pinned_as_a_root() {
    let ca = Ca::new("Root");
    let ak = ca.tpm_ak(AkKey::Ecdsa, None);
    let leaf_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        B64.encode(&ak.chain_der[0])
    );
    assert!(HardwareTrustRoot::from_pem(&leaf_pem, now()).is_err());
    assert!(HardwareTrustRoot::from_pem("not a certificate", now()).is_err());
    assert_eq!(ca.pinned().id.len(), 64);
}
