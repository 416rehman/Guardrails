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
    assert!(public_jwks(json!({"keys": [&public]})).is_ok());
    let mut private = public;
    private["d"] = json!("test-private-parameter");
    assert!(public_jwks(json!({"keys": [private]})).is_err());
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
    assert!(fetch("https://127.0.0.1/keys").await.is_err());
}
