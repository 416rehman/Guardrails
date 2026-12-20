// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use super::*;

const ISSUER: &str = "https://issuer.example.test/oidc";
const JWKS_URI: &str = "https://issuer.example.test/keys";

#[derive(Deserialize)]
struct Vector {
    key: Value,
    signature: String,
}

impl Vector {
    fn jwt(&self) -> String {
        let header = json!({ "alg": self.key["alg"], "kid": self.key["kid"] });
        let claims = json!({ "iss": ISSUER, "sub": "test-workload" });
        format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string()),
            self.signature,
        )
    }
}

#[test]
fn imported_jwks_requires_public_signing_keys() {
    let vectors: Vec<Vector> =
        serde_json::from_str(include_str!("workload_jws_test_vectors.json")).expect("test vectors");
    let public = vectors.first().expect("public RSA key").key.clone();
    assert!(ExternalJwkSet::from_public_json(&json!({"keys": [&public]})).is_ok());
    let mut private = public;
    private["d"] = json!("test-private-parameter");
    assert!(ExternalJwkSet::from_public_json(&json!({"keys": [private]})).is_err());
}

#[tokio::test]
async fn oidc_discovery_uses_cached_keys_until_rotation_refresh() {
    let vectors: Vec<Vector> =
        serde_json::from_str(include_str!("workload_jws_test_vectors.json")).expect("test vectors");
    let old = json!({"keys": vectors.iter().take(2).map(|test| &test.key).collect::<Vec<_>>()});
    let rotated = json!({"keys": vectors.iter().skip(2).map(|test| &test.key).collect::<Vec<_>>()});
    let requests = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&requests);
    let app = Router::new()
        .route(
            "/oidc/.well-known/openid-configuration",
            get(|| async { Json(json!({"issuer": ISSUER, "jwks_uri": JWKS_URI})) }),
        )
        .route(
            "/keys",
            get(move || {
                let keys = if count.fetch_add(1, Ordering::Relaxed) == 0 {
                    old.clone()
                } else {
                    rotated.clone()
                };
                async move { Json(keys) }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let origin = format!("http://{}", listener.local_addr().expect("bound address"));
    let server = tokio::spawn(async { axum::serve(listener, app).await });
    let fetch = async |url: &str| {
        let path = url::Url::parse(url).map_err(|_| lookup_failed())?;
        let response = reqwest::get(format!("{origin}{}", path.path()))
            .await
            .map_err(|_| lookup_failed())?;
        let body = response
            .error_for_status()
            .map_err(|_| lookup_failed())?
            .bytes()
            .await
            .map_err(|_| lookup_failed())?;
        Ok(body.to_vec())
    };

    let anchor = WorkloadTrustAnchor {
        source: WorkloadKeySource::Discovery,
        cache: Arc::default(),
        refresh_lock: Arc::default(),
    };
    let ttl = Duration::from_secs(300);
    let keys = anchor
        .keys_using(ISSUER, ttl, &fetch)
        .await
        .expect("initial keys");
    for test in vectors.iter().take(2) {
        assert_eq!(
            keys.verify_oidc_token::<Value>(&test.jwt())
                .expect("old signature")["iss"],
            ISSUER
        );
    }
    let cached = anchor
        .keys_using(ISSUER, ttl, &fetch)
        .await
        .expect("cached keys");
    assert!(Arc::ptr_eq(&cached, &keys));
    assert_eq!(requests.load(Ordering::Relaxed), 1);

    anchor
        .cache
        .lock()
        .await
        .as_mut()
        .expect("cache entry")
        .expires = Instant::now();
    let keys = anchor
        .keys_using(ISSUER, ttl, &fetch)
        .await
        .expect("rotated keys");
    for test in vectors.iter().skip(2) {
        assert_eq!(
            keys.verify_oidc_token::<Value>(&test.jwt())
                .expect("new signature")["sub"],
            "test-workload"
        );
    }
    for test in vectors.iter().take(2) {
        assert!(keys.verify_oidc_token::<Value>(&test.jwt()).is_err());
    }
    assert_eq!(requests.load(Ordering::Relaxed), 2);
    server.abort();
}

#[tokio::test]
async fn discovery_requires_an_exact_issuer_and_egress_rejects_loopback() {
    let anchor = WorkloadTrustAnchor {
        source: WorkloadKeySource::Discovery,
        cache: Arc::default(),
        refresh_lock: Arc::default(),
    };
    let fetch_mismatch = async |url: &str| {
        assert!(url.ends_with("/.well-known/openid-configuration"));
        Ok(serde_json::to_vec(
            &json!({"issuer": "https://different.example.test", "jwks_uri": JWKS_URI}),
        )
        .expect("test metadata"))
    };
    assert!(
        anchor
            .keys_using(ISSUER, Duration::from_secs(1), fetch_mismatch)
            .await
            .is_err()
    );
    for bad_url in [
        "https://127.0.0.1/keys",
        "https://10.0.0.1/keys",
        "https://192.168.1.10/keys",
        "https://metadata.google.internal/keys",
        "https://idp.internal/keys",
        "http://issuer.example.test/keys",
        "https://issuer.example.test/a/../b",
        "https://issuer.example.test/keys?x=1",
    ] {
        assert!(issuer_url(Some(bad_url)).is_err(), "must reject {bad_url}");
    }
    assert!(
        reject_self_issuer("https://GRDR.EXAMPLE.COM:443/", "https://grdr.example.com").is_err()
    );
    assert!(fetch("https://127.0.0.1/keys").await.is_err());

    let mut dbg_req = RegisterTrustAnchorRequest {
        kind: TrustAnchorKind::WorkloadOidc,
        jwk: Some(json!({"d": "hidden-secret", "kty": "OKP"})),
        jwks: Some(json!({"keys": [{"d": "hidden-secret"}]})),
        issuer_url: Some(ISSUER.to_owned()),
        hardware_vendor: None,
        certificate_pem: None,
        tenant_id: None,
    };
    let rendered = format!("{dbg_req:?}");
    assert!(!rendered.contains("hidden-secret"));
    assert!(rendered.contains("[REDACTED]"));
    dbg_req.jwk = None;

    let err_anchor = WorkloadTrustAnchor {
        source: WorkloadKeySource::Discovery,
        cache: Arc::default(),
        refresh_lock: Arc::default(),
    };
    for bad_jwks in [
        "http://issuer.example.test/keys",
        "https://issuer.example.test/../keys",
        "https://issuer.example.test/keys?token=1",
    ] {
        let fetch_bad_uri = async move |url: &str| {
            assert!(url.ends_with("/.well-known/openid-configuration"));
            Ok(serde_json::to_vec(&json!({"issuer": ISSUER, "jwks_uri": bad_jwks})).expect("json"))
        };
        assert!(
            err_anchor
                .keys_using(ISSUER, Duration::from_secs(1), fetch_bad_uri)
                .await
                .is_err(),
            "must reject discovery jwks_uri {bad_jwks}"
        );
    }

    let kp = grdr_crypto::SigningKeypair::generate().expect("kp");
    let pub_jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "use": "sig",
        "kid": kp.key_id(),
        "x": URL_SAFE_NO_PAD.encode(kp.public_key_bytes()),
    });
    let mut tenant = TenantFederationState::new("org-test", &[]);
    let bad_vendor_req = RegisterTrustAnchorRequest {
        kind: TrustAnchorKind::HardwareCa,
        jwk: Some(pub_jwk.clone()),
        jwks: None,
        issuer_url: None,
        hardware_vendor: Some("custom_ca".into()),
        certificate_pem: None,
        tenant_id: None,
    };
    assert!(register_hardware_root(&mut tenant, bad_vendor_req, 64, 16).is_err());

    let extra_issuer_req = RegisterTrustAnchorRequest {
        kind: TrustAnchorKind::HardwareCa,
        jwk: Some(pub_jwk.clone()),
        jwks: None,
        issuer_url: Some(ISSUER.to_owned()),
        hardware_vendor: Some("tpm2".into()),
        certificate_pem: None,
        tenant_id: None,
    };
    assert!(register_hardware_root(&mut tenant, extra_issuer_req, 64, 16).is_err());

    let mut priv_jwk = pub_jwk.clone();
    priv_jwk["d"] = json!("secret");
    let priv_req = RegisterTrustAnchorRequest {
        kind: TrustAnchorKind::IdpJag,
        jwk: Some(priv_jwk),
        jwks: None,
        issuer_url: Some(ISSUER.to_owned()),
        hardware_vendor: None,
        certificate_pem: None,
        tenant_id: None,
    };
    assert!(register_ed25519_anchor(&mut tenant, priv_req, 64, "https://grdr.test").is_err());

    for i in 0..MAX_KEYS_PER_ANCHOR {
        let k = grdr_crypto::SigningKeypair::generate().expect("k");
        let jwk = json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "use": "sig",
            "kid": format!("kid-{i}"),
            "x": URL_SAFE_NO_PAD.encode(k.public_key_bytes()),
        });
        let req = RegisterTrustAnchorRequest {
            kind: TrustAnchorKind::IdpJag,
            jwk: Some(jwk),
            jwks: None,
            issuer_url: Some(ISSUER.to_owned()),
            hardware_vendor: None,
            certificate_pem: None,
            tenant_id: None,
        };
        assert!(register_ed25519_anchor(&mut tenant, req, 64, "https://grdr.test").is_ok());
    }
    let overflow_req = RegisterTrustAnchorRequest {
        kind: TrustAnchorKind::IdpJag,
        jwk: Some(pub_jwk),
        jwks: None,
        issuer_url: Some(ISSUER.to_owned()),
        hardware_vendor: None,
        certificate_pem: None,
        tenant_id: None,
    };
    assert!(register_ed25519_anchor(&mut tenant, overflow_req, 64, "https://grdr.test").is_err());
}
