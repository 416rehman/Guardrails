// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Workloads and attested machines join with their own proof and no console credential; the
//! organisation's enrolment rules decide who.

use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64_URL};
use grdr_crypto::SigningKeypair;
use grdr_identity::jwt_keys::TokenKeyRing;
use jiff::Timestamp;
use serde_json::{Value, json};

use super::attestation::attestation_binding;
use super::attestation::fixtures::{AkKey, Ca, quote, sign_quote};
use super::tests::{send_json, test_security_config};
use crate::federation::FederationState;
use crate::routes;
use crate::store::{AppState, StorageBackend};

const GITHUB: &str = "https://token.actions.githubusercontent.com";
const CONSOLE: Option<&str> = Some("console-secret");
const CONNECT: &str = "/grdr.api.connect.v1alpha1.ConnectService";
const IDENTITY: &str = "/grdr.api.identity.v1alpha1.IdentityService";
const TRUST_DOMAIN: &str = "org-default";

fn grdr_code(body: &Value) -> &str {
    body["details"][0]["debug"]["metadata"]["code"]
        .as_str()
        .unwrap_or_default()
}

struct Harness {
    app: Router,
    state: AppState,
    ring: TokenKeyRing,
}

impl Harness {
    async fn new() -> Self {
        let state = AppState::init(StorageBackend::Memory, true).expect("state");
        let app = routes::build_router_with_security(state.clone(), None, test_security_config());
        let ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("ring")));
        Self { app, state, ring }
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        send_json(&self.app, method, path, token, &[], body).await
    }

    async fn register_github(&self) {
        let (status, _) = self
            .call(
                "POST",
                &format!("{IDENTITY}/RegisterTrustAnchor"),
                CONSOLE,
                Some(json!({"kind": "workload_oidc", "jwk": self.ring.active_jwk(), "issuer_url": GITHUB})),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    async fn create_repository_rule(&self, repository: &str) -> Value {
        let (status, body) = self
            .call(
                "POST",
                &format!("{CONNECT}/CreateEnrolmentRule"),
                CONSOLE,
                Some(json!({
                    "name": "CI pipelines",
                    "kind": "workload_oidc",
                    "issuer": GITHUB,
                    "claim_matchers": [{"claim": "repository", "value": repository, "operator": "exact"}],
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["rule"].clone()
    }

    fn token(&self, repository: &str, jti: &str) -> (String, i64) {
        let now = Timestamp::now().as_second();
        let jwt = self
            .ring
            .sign_jwt(
                "JWT",
                &json!({
                    "iss": GITHUB,
                    "sub": format!("repo:{repository}:ref:refs/heads/main"),
                    "aud": FederationState::TEST_PUBLIC_URL,
                    "jti": jti,
                    "iat": now,
                    "exp": now.saturating_add(300),
                    "repository": repository,
                    "ref": "refs/heads/main",
                }),
            )
            .expect("jwt");
        (jwt, now)
    }

    async fn enrol_workload(
        &self,
        repository: &str,
        jti: &str,
        device_id: &str,
        key: &SigningKeypair,
        bearer: Option<&str>,
    ) -> (StatusCode, Value) {
        let (jwt, now) = self.token(repository, jti);
        self.call(
            "POST",
            &format!("{CONNECT}/EnrolWorkloadOidc"),
            bearer,
            Some(json!({
                "id_token_jwt": jwt,
                "claim": {
                    "source": "git_hub_actions_oidc",
                    "issuer": GITHUB,
                    "subject": format!("repo:{repository}:ref:refs/heads/main"),
                    "trust_domain": TRUST_DOMAIN,
                    "cluster_or_repo": repository,
                    "workload_ref": "main",
                    "digest": null,
                    "expires_at": Timestamp::from_second(now.saturating_add(300)).expect("ts").to_string(),
                },
                "device_id": device_id,
                "hostname": "gha-runner",
                "boot_id": "boot-1",
                "public_key_b64": key.public_key_b64(),
            })),
        )
        .await
    }

    async fn audit_kinds(&self) -> Vec<String> {
        self.state
            .inner
            .read()
            .await
            .audit
            .iter()
            .map(|entry| entry.kind.clone())
            .collect()
    }
}

#[tokio::test]
async fn a_workload_matching_a_rule_joins_with_no_console_credential() {
    let h = Harness::new().await;
    h.register_github().await;
    let rule = h.create_repository_rule("org/app").await;
    let key = SigningKeypair::generate().expect("key");

    let (status, body) = h
        .enrol_workload("org/app", "jti-1", "dev-gha-1", &key, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["device"]["method"], "workload_oidc");
    assert_eq!(body["device"]["rule_id"], rule["id"]);
    assert_eq!(body["matched_rule_id"], rule["id"]);
    assert!(
        body["workload_spiffe_id"]
            .as_str()
            .expect("spiffe")
            .contains("/wl/gh-actions/")
    );

    let (_, devices) = h
        .call(
            "POST",
            "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices",
            CONSOLE,
            Some(json!({})),
        )
        .await;
    assert!(devices.to_string().contains("dev-gha-1"), "{devices}");

    let endpoint =
        crate::device_auth_tests::TestEndpoint::with_key(&h.state, key, "dev-gha-1".to_owned());
    let (checkin, reply) = crate::device_auth_tests::post(
        &h.app,
        endpoint.request(
            grdr_wire::device_request::CHECKIN_PATH,
            &endpoint.report("gha-runner"),
            None,
        ),
    )
    .await;
    assert_eq!(checkin, StatusCode::OK, "{reply}");

    let (_, listed) = h
        .call(
            "POST",
            &format!("{CONNECT}/ListEnrolmentRules"),
            CONSOLE,
            Some(json!({})),
        )
        .await;
    assert_eq!(listed["rules"][0]["total_joins"], 1);
    assert_eq!(
        listed["rules"][0]["last_joins"][0]["device_id"],
        "dev-gha-1"
    );
    assert!(
        h.audit_kinds()
            .await
            .contains(&"connect.enrol.workload_oidc.admitted".to_owned())
    );
}

#[tokio::test]
async fn a_token_from_another_repository_is_refused_with_a_coded_error_and_an_audit_entry() {
    let h = Harness::new().await;
    h.register_github().await;
    h.create_repository_rule("org/app").await;
    let key = SigningKeypair::generate().expect("key");

    let (status, body) = h
        .enrol_workload("evil/prod", "jti-evil", "dev-evil", &key, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(grdr_code(&body), "GRDR-ENROL-0011", "{body}");
    assert!(
        h.audit_kinds()
            .await
            .contains(&"connect.enrol.workload_oidc.refused".to_owned())
    );
    let (_, devices) = h
        .call(
            "POST",
            "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices",
            CONSOLE,
            Some(json!({})),
        )
        .await;
    assert!(!devices.to_string().contains("dev-evil"));
}

#[tokio::test]
async fn a_console_credential_sent_to_the_enrolment_route_does_not_authorise_it() {
    let h = Harness::new().await;
    h.register_github().await;
    let key = SigningKeypair::generate().expect("key");

    for bearer in [
        Some("console-secret"),
        Some("operator-secret"),
        Some("not-a-token"),
    ] {
        let (status, body) = h
            .enrol_workload(
                "org/app",
                &format!("jti-{bearer:?}"),
                "dev-bearer",
                &key,
                bearer,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{bearer:?} {body}");
        assert_eq!(grdr_code(&body), "GRDR-ENROL-0011", "{body}");
    }
}

#[tokio::test]
async fn an_organisation_without_the_issuer_or_with_another_trust_domain_admits_nothing() {
    let h = Harness::new().await;
    let key = SigningKeypair::generate().expect("key");
    let (status, _) = h
        .enrol_workload("org/app", "jti-none", "dev-none", &key, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    h.register_github().await;
    h.create_repository_rule("org/app").await;
    let (jwt, now) = h.token("org/app", "jti-other-org");
    let (status, _) = h
        .call(
            "POST",
            &format!("{CONNECT}/EnrolWorkloadOidc"),
            None,
            Some(json!({
                "id_token_jwt": jwt,
                "claim": {
                    "source": "git_hub_actions_oidc", "issuer": GITHUB,
                    "subject": "repo:org/app:ref:refs/heads/main", "trust_domain": "org-acme",
                    "cluster_or_repo": "org/app", "workload_ref": "main", "digest": null,
                    "expires_at": Timestamp::from_second(now.saturating_add(300)).expect("ts").to_string(),
                },
                "device_id": "dev-acme", "hostname": "h", "boot_id": "b",
                "public_key_b64": key.public_key_b64(),
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_token_is_single_use_and_a_device_id_cannot_be_taken_twice() {
    let h = Harness::new().await;
    h.register_github().await;
    h.create_repository_rule("org/app").await;
    let key = SigningKeypair::generate().expect("key");
    let (status, _) = h
        .enrol_workload("org/app", "jti-once", "dev-once", &key, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, jwt_now) = h.token("org/app", "jti-once");
    assert!(jwt_now > 0);
    let other = SigningKeypair::generate().expect("other key");
    let (replay, _) = h
        .enrol_workload("org/app", "jti-once", "dev-twice", &other, None)
        .await;
    assert_eq!(replay, StatusCode::FORBIDDEN);
    let (taken, _) = h
        .enrol_workload("org/app", "jti-fresh", "dev-once", &other, None)
        .await;
    assert_eq!(taken, StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn a_rule_needs_a_registered_issuer_a_matcher_and_the_console_permission() {
    let h = Harness::new().await;
    let body = json!({"name": "CI", "kind": "workload_oidc", "issuer": GITHUB,
        "claim_matchers": [{"claim": "repository", "value": "org/app", "operator": "exact"}]});
    let path = format!("{CONNECT}/CreateEnrolmentRule");
    let (status, _) = h.call("POST", &path, CONSOLE, Some(body.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "no issuer registered yet");

    h.register_github().await;
    let (status, _) = h
        .call("POST", &path, CONSOLE, Some(json!({"name": "all", "kind": "workload_oidc", "issuer": GITHUB, "claim_matchers": []})))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a rule with no matcher would admit every workload"
    );
    let (status, _) = h
        .call("POST", &path, Some("ordinary-caller"), Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = h.call("POST", &path, None, Some(body)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn deleting_a_rule_stops_new_joins_and_is_audited() {
    let h = Harness::new().await;
    h.register_github().await;
    let rule = h.create_repository_rule("org/app").await;
    let (status, _) = h
        .call(
            "POST",
            &format!("{CONNECT}/DeleteEnrolmentRule"),
            CONSOLE,
            Some(json!({"id": rule["id"]})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let key = SigningKeypair::generate().expect("key");
    let (status, _) = h
        .enrol_workload("org/app", "jti-gone", "dev-gone", &key, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let kinds = h.audit_kinds().await;
    assert!(kinds.contains(&"connect.enrol.rule.created".to_owned()));
    assert!(kinds.contains(&"connect.enrol.rule.deleted".to_owned()));
}

struct Hardware {
    ca: Ca,
    kind: AkKey,
}

impl Hardware {
    async fn pin(&self, h: &Harness, vendor: &str) -> String {
        let pem = self.ca.issuer.pem();
        let (status, body) = h
            .call(
                "POST",
                &format!("{IDENTITY}/RegisterTrustAnchor"),
                CONSOLE,
                Some(json!({"kind": "hardware_ca", "hardware_vendor": vendor, "certificate_pem": pem})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["kid"].as_str().expect("root id").to_owned()
    }

    async fn challenge(&self, h: &Harness) -> (String, Vec<u8>) {
        let (status, body) = h
            .call(
                "POST",
                &format!("{CONNECT}/IssueEnrolmentChallenge"),
                None,
                Some(json!({"trust_domain": TRUST_DOMAIN})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let challenge = body["challenge"].as_str().expect("challenge").to_owned();
        let nonce = B64_URL.decode(&challenge).expect("b64")[..16].to_vec();
        (challenge, nonce)
    }

    fn tpm_evidence(&self, nonce: &[u8], device_key: &str, model: &str) -> String {
        let ak = self.ca.tpm_ak(self.kind, Some(model));
        let quote_bytes = quote(&attestation_binding(nonce, device_key));
        json!({
            "ak_chain_b64": ak.chain_der.iter().map(|d| B64.encode(d)).collect::<Vec<_>>(),
            "quote_b64": B64.encode(&quote_bytes),
            "signature_b64": B64.encode(sign_quote(&self.kind, &ak.key, &quote_bytes)),
        })
        .to_string()
    }
}

async fn enrol_hardware(
    h: &Harness,
    device_id: &str,
    key: &SigningKeypair,
    challenge: &str,
    evidence: String,
) -> (StatusCode, Value) {
    h.call(
        "POST",
        &format!("{CONNECT}/EnrolAttestedHardware"),
        None,
        Some(json!({
            "trust_domain": TRUST_DOMAIN, "device_id": device_id, "hostname": "laptop", "boot_id": "boot-hw",
            "hardware_vendor": "tpm2", "public_key_b64": key.public_key_b64(),
            "challenge": challenge, "attestation_evidence": evidence,
        })),
    )
    .await
}

async fn create_hardware_rule(h: &Harness, root_id: &str, models: &[&str]) -> Value {
    let (status, body) = h
        .call(
            "POST",
            &format!("{CONNECT}/CreateEnrolmentRule"),
            CONSOLE,
            Some(
                json!({"name": "Laptops", "kind": "attested_hardware", "hardware_vendor": "tpm2",
                "accepted_root_ids": [root_id], "accepted_models": models}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["rule"].clone()
}

#[tokio::test]
async fn a_machine_with_a_tpm_quote_over_the_server_challenge_joins_and_appears_in_the_device_list()
{
    let h = Harness::new().await;
    let hardware = Hardware {
        ca: Ca::new("TPM root"),
        kind: AkKey::Ecdsa,
    };
    let root = hardware.pin(&h, "tpm2").await;
    create_hardware_rule(&h, &root, &["SLB9670"]).await;
    let key = SigningKeypair::generate().expect("key");
    let (challenge, nonce) = hardware.challenge(&h).await;

    let evidence = hardware.tpm_evidence(&nonce, &key.public_key_b64(), "SLB9670");
    let (status, body) = enrol_hardware(&h, "dev-hw-1", &key, &challenge, evidence.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["device"]["method"], "attested_hardware");

    let (_, devices) = h
        .call(
            "POST",
            "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices",
            CONSOLE,
            Some(json!({})),
        )
        .await;
    assert!(devices.to_string().contains("dev-hw-1"), "{devices}");

    let other = SigningKeypair::generate().expect("other");
    let (status, _) = enrol_hardware(
        &h,
        "dev-hw-2",
        &other,
        &challenge,
        hardware.tpm_evidence(&nonce, &other.public_key_b64(), "SLB9670"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a challenge answers one join"
    );
}

#[tokio::test]
async fn a_tpm_join_is_refused_for_a_model_no_rule_accepts_a_stale_challenge_or_forged_evidence() {
    let h = Harness::new().await;
    let hardware = Hardware {
        ca: Ca::new("TPM root"),
        kind: AkKey::Rsa,
    };
    let root = hardware.pin(&h, "tpm2").await;
    create_hardware_rule(&h, &root, &["SLB9670"]).await;
    let key = SigningKeypair::generate().expect("key");
    let (challenge, nonce) = hardware.challenge(&h).await;

    let (status, body) = enrol_hardware(
        &h,
        "dev-model",
        &key,
        &challenge,
        hardware.tpm_evidence(&nonce, &key.public_key_b64(), "OTHER"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(grdr_code(&body), "GRDR-ENROL-0011", "{body}");

    let (status, body) = enrol_hardware(&h, "dev-guess", &key, "AAAA", "{}".to_owned()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(grdr_code(&body), "GRDR-ENROL-0013", "{body}");

    let custom = json!({"device_id": "dev-custom", "boot_id": "b", "hardware_vendor": "tpm2",
        "device_pubkey_b64": key.public_key_b64(), "nonce": "n", "iat": 1, "exp": 2})
    .to_string();
    let (status, body) = enrol_hardware(&h, "dev-custom", &key, &challenge, custom).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(grdr_code(&body), "GRDR-ENROL-0012", "{body}");
    assert!(
        h.audit_kinds()
            .await
            .contains(&"connect.enrol.hardware.refused".to_owned())
    );
}

#[tokio::test]
async fn a_hardware_rule_needs_a_pinned_root_and_only_names_models_the_vendor_reports() {
    let h = Harness::new().await;
    let path = format!("{CONNECT}/CreateEnrolmentRule");
    let (status, _) = h
        .call(
            "POST",
            &path,
            CONSOLE,
            Some(json!({"name": "x", "kind": "attested_hardware", "hardware_vendor": "tpm2"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "no root pinned");

    let hardware = Hardware {
        ca: Ca::new("Apple root"),
        kind: AkKey::Ecdsa,
    };
    hardware.pin(&h, "apple_mda").await;
    let (status, _) = h
        .call(
            "POST",
            &path,
            CONSOLE,
            Some(json!({"name": "x", "kind": "attested_hardware",
            "hardware_vendor": "apple_mda", "accepted_models": ["Mac14,2"]})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "Apple attestation names no model"
    );
    let (status, _) = h
        .call(
            "POST",
            &format!("{IDENTITY}/RegisterTrustAnchor"),
            CONSOLE,
            Some(json!({"kind": "hardware_ca", "hardware_vendor": "tpm2", "jwk": {"kty": "OKP"}})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a hardware root is a certificate"
    );
}
