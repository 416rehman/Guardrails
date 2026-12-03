// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::SigningKeypair;
use serde_json::{Value, json};

use super::*;
use crate::http_security::validate_exact_endpoint_url;
use crate::jwt_keys::{OkpEd25519Jwk, TokenKeyRing};

fn sample_ed25519_jwk_value() -> (SigningKeypair, Value) {
    let kp = SigningKeypair::generate().expect("ed25519 keypair");
    let jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "use": "sig",
        "kid": kp.key_id(),
        "x": B64_URL.encode(kp.public_key_bytes()),
    });
    (kp, jwk)
}

#[test]
fn rejects_all_private_jwk_fields_and_serde_unknown_fields() {
    let (_, pub_ed) = sample_ed25519_jwk_value();
    for field in PRIVATE_JWK_FIELDS {
        let mut with_priv = pub_ed.clone();
        with_priv[field] = json!("secret-material");
        assert!(
            ExternalJwkSet::from_public_json(&json!({"keys": [with_priv]})).is_err(),
            "ExternalJwkSet must reject private field {field}"
        );
        assert!(
            OkpEd25519Jwk::from_public_json(&with_priv).is_err(),
            "OkpEd25519Jwk must reject private field {field}"
        );
        let serialized = json!({"keys": [with_priv]}).to_string();
        assert!(
            serde_json::from_str::<ExternalJwkSet>(&serialized).is_err(),
            "Serde deserialization must reject {field}"
        );
    }

    assert!(
        serde_json::from_str::<ExternalJwkSet>(&json!({"keys": [pub_ed], "extra": 1}).to_string())
            .is_err()
    );
}

#[test]
fn enforces_bounds_cross_kty_metadata_and_encryption_rules() {
    let (_, pub_ed) = sample_ed25519_jwk_value();
    let too_many_keys: Vec<Value> = (0..65)
        .map(|i| {
            let mut k = pub_ed.clone();
            k["kid"] = json!(format!("kid-{i}"));
            k
        })
        .collect();
    assert!(ExternalJwkSet::from_public_json(&json!({"keys": too_many_keys})).is_err());
    assert!(ExternalJwkSet::from_public_json(&json!({"keys": []})).is_err());

    let mut long_kid = pub_ed.clone();
    long_kid["kid"] = json!("k".repeat(257));
    assert!(ExternalJwkSet::from_public_json(&json!({"keys": [long_kid]})).is_err());
    assert!(OkpEd25519Jwk::from_public_json(&long_kid).is_err());

    let mut padded_kid = pub_ed.clone();
    padded_kid["kid"] = json!(" kid-1 ");
    assert!(ExternalJwkSet::from_public_json(&json!({"keys": [padded_kid]})).is_err());
    assert!(OkpEd25519Jwk::from_public_json(&padded_kid).is_err());

    let mut padded_x = pub_ed.clone();
    padded_x["x"] = json!(format!(" {} ", padded_x["x"].as_str().expect("x")));
    assert!(OkpEd25519Jwk::from_public_json(&padded_x).is_err());
    assert!(ExternalJwkSet::from_public_json(&json!({"keys": [padded_x]})).is_err());

    let mut sign_op = pub_ed.clone();
    sign_op["key_ops"] = json!(["verify", "sign"]);
    assert!(ExternalJwkSet::from_public_json(&json!({"keys": [sign_op]})).is_err());
    assert!(OkpEd25519Jwk::from_public_json(&sign_op).is_err());

    let mut bad_rsa = json!({
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "kid": "rsa-1",
        "n": "AQAB",
        "e": "AQAB",
        "x": pub_ed["x"].clone(),
    });
    assert!(ExternalJwkSet::from_public_json(&json!({"keys": [bad_rsa]})).is_err());
    bad_rsa.as_object_mut().expect("obj").remove("x");
    assert!(ExternalJwkSet::from_public_json(&json!({"keys": [bad_rsa]})).is_err());

    let zero_ed = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "use": "sig",
        "kid": "weak-ed",
        "x": B64_URL.encode([0u8; 32]),
    });
    assert!(OkpEd25519Jwk::from_public_json(&zero_ed).is_err());
    assert!(ExternalJwkSet::from_public_json(&json!({"keys": [zero_ed]})).is_err());

    let off_curve_ec = json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "kid": "bad-ec",
        "x": B64_URL.encode([0u8; 32]),
        "y": B64_URL.encode([0u8; 32]),
    });
    assert!(ExternalJwkSet::from_public_json(&json!({"keys": [off_curve_ec]})).is_err());

    let enc_only = json!({
        "kty": "RSA",
        "use": "enc",
        "kid": "enc-1",
        "n": B64_URL.encode(vec![0x81u8; 256]),
        "e": "AQAB",
    });
    assert!(ExternalJwkSet::from_public_json(&json!({"keys": [pub_ed.clone(), enc_only]})).is_ok());

    let malformed_sig = json!({
        "kty": "RSA",
        "use": "sig",
        "alg": "HS256",
        "kid": "hs-bad",
        "n": B64_URL.encode(vec![0x81u8; 256]),
        "e": "AQAB",
    });
    assert!(ExternalJwkSet::from_public_json(&json!({"keys": [pub_ed, malformed_sig]})).is_err());
}

#[test]
fn verifies_eddsa_oidc_tokens_and_rejects_header_or_sig_tampering() {
    let (kp, pub_ed) = sample_ed25519_jwk_value();
    let jwks = ExternalJwkSet::from_public_json(&json!({"keys": [pub_ed]})).expect("jwks");
    let sign = |header: Value, claims: Value| {
        let msg = format!(
            "{}.{}",
            B64_URL.encode(header.to_string()),
            B64_URL.encode(claims.to_string())
        );
        let sig = kp.sign_ed25519_raw(msg.as_bytes());
        format!("{msg}.{}", B64_URL.encode(sig))
    };

    let valid_claims = json!({"iss": "https://issuer.example.test", "sub": "w1"});
    let ok_tok = sign(
        json!({"alg": "EdDSA", "kid": kp.key_id(), "typ": "JWT"}),
        valid_claims.clone(),
    );
    let parsed: Value = jwks.verify_oidc_token(&ok_tok).expect("valid token");
    assert_eq!(parsed["sub"], "w1");

    for bad_header in [
        json!({"alg": "none", "kid": kp.key_id()}),
        json!({"alg": "HS256", "kid": kp.key_id()}),
        json!({"alg": "EdDSA", "kid": kp.key_id(), "crit": ["exp"]}),
        json!({"alg": "EdDSA", "kid": kp.key_id(), "b64": false}),
        json!({"alg": "EdDSA", "kid": kp.key_id(), "typ": "text/plain"}),
    ] {
        let tok = sign(bad_header, valid_claims.clone());
        assert!(jwks.verify_oidc_token::<Value>(&tok).is_err());
    }

    let mut tampered = ok_tok.into_bytes();
    if let Some(last) = tampered.last_mut() {
        *last = if *last == b'A' { b'B' } else { b'A' };
    }
    let tampered = String::from_utf8(tampered).expect("utf8");
    assert!(jwks.verify_oidc_token::<Value>(&tampered).is_err());

    let _ring = TokenKeyRing::from_active(std::sync::Arc::new(kp));
    assert!(validate_exact_endpoint_url("https://10.0.0.1/oidc", false).is_err());
    assert!(validate_exact_endpoint_url("https://issuer.internal/oidc", false).is_err());
    assert!(validate_exact_endpoint_url("https://[64:ff9b::10.0.0.1]/oidc", false).is_err());
    assert!(validate_exact_endpoint_url("https://[::1]/oidc", false).is_err());
    assert!(validate_exact_endpoint_url("http://[::1]:8080/oidc", true).is_ok());
}
