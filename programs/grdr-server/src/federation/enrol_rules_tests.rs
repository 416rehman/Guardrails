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
use grdr_wire::device_request::device_id_for_key;
use jiff::Timestamp;
use serde_json::{Value, json};

use super::attestation::fixtures::{
    AkKey, Ca, sign_apple_leaf_pop, sign_device_pop, tpm_evidence_json,
};
use super::attestation::{attestation_binding, workload_pop_binding};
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
    fed: FederationState,
    ring: TokenKeyRing,
}

impl Harness {
    async fn new() -> Self {
        Self::build(true).await
    }

    async fn new_unplaced() -> Self {
        Self::build(false).await
    }

    async fn build(place_fleet_key: bool) -> Self {
        let mut state = AppState::init(StorageBackend::Memory, true).expect("state");
        if place_fleet_key {
            state = state.with_placed_fleet_key();
        }
        let fed = FederationState::from_app(state.clone());
        let app = routes::build_console_router_with_federation(
            state.clone(),
            None,
            test_security_config(),
            fed.clone(),
        );
        let ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("ring")));
        Self {
            app,
            state,
            fed,
            ring,
        }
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
                    "source": "git_hub_actions_oidc",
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
        let pop_binding = workload_pop_binding(&jwt, TRUST_DOMAIN, &key.public_key_b64());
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
                "device_pop_signature_b64": sign_device_pop(key, &pop_binding),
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

    let dev_id = device_id_for_key(&key.public_key_b64());
    let (status, body) = h
        .enrol_workload("org/app", "jti-1", &dev_id, &key, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["device"]["method"], "workload_oidc");
    assert_eq!(body["device"]["key_protection"], "file");
    assert!(body["device"].get("hardware_key_b64").is_none());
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
    assert!(devices.to_string().contains(&dev_id), "{devices}");

    let endpoint = crate::device_auth_tests::TestEndpoint::with_key(&h.state, key, dev_id.clone());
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
    assert_eq!(listed["rules"][0]["last_joins"][0]["device_id"], dev_id);
    assert!(
        h.audit_kinds()
            .await
            .contains(&"connect.enrol.workload_oidc.admitted".to_owned())
    );
    assert_eq!(
        h.state
            .inner
            .read()
            .await
            .respond
            .device_orgs
            .get(&dev_id)
            .map(String::as_str),
        Some("org-default")
    );
}

#[tokio::test]
async fn a_token_from_another_repository_is_refused_with_a_coded_error_and_an_audit_entry() {
    let h = Harness::new().await;
    h.register_github().await;
    h.create_repository_rule("org/app").await;
    let key = SigningKeypair::generate().expect("key");

    let dev_id = device_id_for_key(&key.public_key_b64());
    let (status, body) = h
        .enrol_workload("evil/prod", "jti-evil", &dev_id, &key, None)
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
    assert!(!devices.to_string().contains(&dev_id));
}

#[tokio::test]
async fn a_console_credential_sent_to_the_enrolment_route_does_not_authorise_it() {
    let h = Harness::new().await;
    h.register_github().await;
    let key = SigningKeypair::generate().expect("key");

    let dev_id = device_id_for_key(&key.public_key_b64());
    for bearer in [
        Some("console-secret"),
        Some("operator-secret"),
        Some("not-a-token"),
    ] {
        let (status, body) = h
            .enrol_workload("org/app", &format!("jti-{bearer:?}"), &dev_id, &key, bearer)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{bearer:?} {body}");
        assert_eq!(grdr_code(&body), "GRDR-ENROL-0011", "{body}");
    }
}

#[tokio::test]
async fn an_organisation_without_the_issuer_or_with_another_trust_domain_admits_nothing() {
    let h = Harness::new().await;
    let key = SigningKeypair::generate().expect("key");
    let dev_id = device_id_for_key(&key.public_key_b64());
    let (status, _) = h
        .enrol_workload("org/app", "jti-none", &dev_id, &key, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    h.register_github().await;
    h.create_repository_rule("org/app").await;
    let (jwt, now) = h.token("org/app", "jti-other-org");
    let other_pop = workload_pop_binding(&jwt, "org-acme", &key.public_key_b64());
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
                "device_id": dev_id, "hostname": "h", "boot_id": "b",
                "public_key_b64": key.public_key_b64(),
                "device_pop_signature_b64": sign_device_pop(&key, &other_pop),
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
    let dev_id = device_id_for_key(&key.public_key_b64());
    let (status, _) = h
        .enrol_workload("org/app", "jti-once", &dev_id, &key, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let other = SigningKeypair::generate().expect("other key");
    let other_id = device_id_for_key(&other.public_key_b64());
    let (replay, _) = h
        .enrol_workload("org/app", "jti-once", &other_id, &other, None)
        .await;
    assert_eq!(replay, StatusCode::FORBIDDEN);
    let (mismatch, _) = h
        .enrol_workload("org/app", "jti-mismatch", &dev_id, &other, None)
        .await;
    assert_eq!(mismatch, StatusCode::BAD_REQUEST);
    let (taken, _) = h
        .enrol_workload("org/app", "jti-fresh", &dev_id, &key, None)
        .await;
    assert_eq!(taken, StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn a_rule_needs_a_registered_issuer_a_matcher_and_the_console_permission() {
    let h = Harness::new().await;
    let body = json!({"name": "CI", "kind": "workload_oidc", "source": "git_hub_actions_oidc", "issuer": GITHUB,
        "claim_matchers": [{"claim": "repository", "value": "org/app", "operator": "exact"}]});
    let path = format!("{CONNECT}/CreateEnrolmentRule");
    let (status, _) = h.call("POST", &path, CONSOLE, Some(body.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "no issuer registered yet");

    h.register_github().await;
    let (status, _) = h
        .call("POST", &path, CONSOLE, Some(json!({"name": "all", "kind": "workload_oidc", "source": "git_hub_actions_oidc", "issuer": GITHUB, "claim_matchers": []})))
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
        .enrol_workload(
            "org/app",
            "jti-gone",
            &device_id_for_key(&key.public_key_b64()),
            &key,
            None,
        )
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
                Some(json!({"trust_domain": TRUST_DOMAIN, "hardware_vendor": "tpm2"})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let challenge = body["challenge"].as_str().expect("challenge").to_owned();
        let nonce = B64_URL.decode(&challenge).expect("b64")[..16].to_vec();
        (challenge, nonce)
    }

    fn tpm_evidence(&self, nonce: &[u8], device_key: &str, model: &str) -> String {
        let ak = self.ca.tpm_ak(self.kind, Some(model));
        let binding = attestation_binding(nonce, TRUST_DOMAIN, "tpm2", device_key);
        tpm_evidence_json(&self.kind, &ak, &binding)
    }
}

async fn enrol_hardware(
    h: &Harness,
    device_id: &str,
    key: &SigningKeypair,
    challenge: &str,
    evidence: String,
) -> (StatusCode, Value) {
    let pop_sig = B64_URL
        .decode(challenge)
        .ok()
        .and_then(|raw| raw.get(..16).map(|nonce| nonce.to_vec()))
        .map(|nonce| {
            let binding = attestation_binding(&nonce, TRUST_DOMAIN, "tpm2", &key.public_key_b64());
            sign_device_pop(key, &binding)
        })
        .unwrap_or_default();
    h.call(
        "POST",
        &format!("{CONNECT}/EnrolAttestedHardware"),
        None,
        Some(json!({
            "trust_domain": TRUST_DOMAIN, "device_id": device_id, "hostname": "laptop", "boot_id": "boot-hw",
            "hardware_vendor": "tpm2", "public_key_b64": key.public_key_b64(),
            "device_pop_signature_b64": pop_sig,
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
    let dev_id = device_id_for_key(&key.public_key_b64());
    let (challenge, nonce) = hardware.challenge(&h).await;

    let evidence = hardware.tpm_evidence(&nonce, &key.public_key_b64(), "SLB9670");
    let (status, body) = enrol_hardware(&h, &dev_id, &key, &challenge, evidence.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["device"]["method"], "attested_hardware");
    assert_eq!(body["device"]["key_protection"], "file");
    assert!(body["device"]["hardware_key_b64"].as_str().is_some());

    let (_, devices) = h
        .call(
            "POST",
            "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices",
            CONSOLE,
            Some(json!({})),
        )
        .await;
    assert!(devices.to_string().contains(&dev_id), "{devices}");

    let other = SigningKeypair::generate().expect("other");
    let (status, _) = enrol_hardware(
        &h,
        &device_id_for_key(&other.public_key_b64()),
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
    let dev_id = device_id_for_key(&key.public_key_b64());
    let (challenge, nonce) = hardware.challenge(&h).await;

    let (status, body) = enrol_hardware(
        &h,
        &dev_id,
        &key,
        &challenge,
        hardware.tpm_evidence(&nonce, &key.public_key_b64(), "OTHER"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(grdr_code(&body), "GRDR-ENROL-0011", "{body}");
    assert!(
        h.audit_kinds()
            .await
            .contains(&"connect.enrol.hardware.refused".to_owned())
    );

    let audit_before = h.audit_kinds().await.len();
    let (status, body) = enrol_hardware(&h, &dev_id, &key, "AAAA", "{}".to_owned()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(grdr_code(&body), "GRDR-ENROL-0013", "{body}");

    let custom = json!({"device_id": dev_id, "boot_id": "b", "hardware_vendor": "tpm2",
        "device_pubkey_b64": key.public_key_b64(), "nonce": "n", "iat": 1, "exp": 2})
    .to_string();
    let (status, body) = enrol_hardware(&h, &dev_id, &key, &challenge, custom).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(grdr_code(&body), "GRDR-ENROL-0012", "{body}");
    assert_eq!(
        h.audit_kinds().await.len(),
        audit_before,
        "unverified evidence must not flood the audit log"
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

#[tokio::test]
async fn rule_validation_source_binding_pseudonymisation_and_root_removal_hold() {
    let h = Harness::new().await;
    h.register_github().await;
    let create = format!("{CONNECT}/CreateEnrolmentRule");
    // B3: reserved claims and un-delimited prefixes rejected.
    for bad_claim in ["iss", "aud", "iat", "exp", "nbf", "jti", "azp"] {
        let (status, _) = h
            .call(
                "POST",
                &create,
                CONSOLE,
                Some(json!({
                    "name": "bad", "kind": "workload_oidc", "source": "git_hub_actions_oidc",
                    "issuer": GITHUB,
                    "claim_matchers": [{"claim": bad_claim, "value": "x", "operator": "exact"}],
                })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "must reject {bad_claim}");
    }
    for bad_prefix in [
        "org/app",
        "repo:",
        "project_path:",
        "system:serviceaccount:",
        "spiffe://",
        " org/app/",
    ] {
        let (status, _) = h
            .call(
                "POST",
                &create,
                CONSOLE,
                Some(json!({
                    "name": "bad-prefix", "kind": "workload_oidc", "source": "git_hub_actions_oidc",
                    "issuer": GITHUB,
                    "claim_matchers": [{"claim": "repository", "value": bad_prefix, "operator": "prefix"}],
                })),
            )
            .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "must reject prefix {bad_prefix:?}"
        );
    }

    // H6: unknown fields rejected.
    let (status, _) = h
        .call(
            "POST",
            &create,
            CONSOLE,
            Some(json!({
                "name": "extra", "kind": "workload_oidc", "source": "git_hub_actions_oidc",
                "issuer": GITHUB, "unexpected": true,
                "claim_matchers": [{"claim": "repository", "value": "org/app", "operator": "exact"}],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // B2: source mismatch refused at enrolment time.
    let (status, body) = h
        .call(
            "POST",
            &create,
            CONSOLE,
            Some(json!({
                "name": "k8s-only", "kind": "workload_oidc", "source": "kubernetes_oidc",
                "issuer": GITHUB,
                "claim_matchers": [{"claim": "repository", "value": "org/app", "operator": "exact"}],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let key = SigningKeypair::generate().expect("key");
    let dev_id = device_id_for_key(&key.public_key_b64());
    let (status, body) = h
        .enrol_workload("org/app", "jti-wrong-src", &dev_id, &key, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(grdr_code(&body), "GRDR-ENROL-0011");

    // H5: Pseudonymous hides raw identity_summary/subject/hostname in ListEnrolmentRules.
    h.create_repository_rule("org/app").await;
    let (status, body) = h
        .enrol_workload("org/app", "jti-pseudo", &dev_id, &key, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    h.state.inner.write().await.privacy.identity_mode = grdr_model::IdentityMode::Pseudonymous;
    let (status, listed) = h
        .call(
            "POST",
            &format!("{CONNECT}/ListEnrolmentRules"),
            CONSOLE,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let rendered = listed["rules"][0]["last_joins"].to_string();
    assert!(!rendered.contains("repo:org/app"), "{rendered}");
    assert!(!rendered.contains("gha-runner"), "{rendered}");
    h.state.inner.write().await.privacy.identity_mode = grdr_model::IdentityMode::Named;

    // H1 & H2 & H3: bad challenge refused before root lookup; cross-vendor challenge refused;
    // hardware root list/remove prunes dangling rules.
    let (status, body) = h
        .call(
            "POST",
            &format!("{CONNECT}/EnrolAttestedHardware"),
            None,
            Some(json!({
                "trust_domain": "org-unknown", "device_id": dev_id, "hostname": "h", "boot_id": "b",
                "hardware_vendor": "tpm2", "public_key_b64": key.public_key_b64(),
                "challenge": "AAAA", "attestation_evidence": "{}",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(grdr_code(&body), "GRDR-ENROL-0013", "{body}");

    let hardware = Hardware {
        ca: Ca::new("TPM root"),
        kind: AkKey::Ecdsa,
    };
    let root_id = hardware.pin(&h, "tpm2").await;
    let (bad_root_st, bad_root_body) = h
        .call(
            "POST",
            &create,
            CONSOLE,
            Some(json!({
                "name": "bad-root", "kind": "attested_hardware", "hardware_vendor": "tpm2",
                "accepted_root_ids": ["secret-unpinned-probe"]
            })),
        )
        .await;
    assert_eq!(bad_root_st, StatusCode::BAD_REQUEST);
    assert!(!bad_root_body.to_string().contains("secret-unpinned-probe"));
    create_hardware_rule(&h, &root_id, &[]).await;
    let (_, anchors) = h
        .call(
            "POST",
            &format!("{IDENTITY}/ListTrustAnchors"),
            CONSOLE,
            None,
        )
        .await;
    assert!(anchors.to_string().contains(&root_id), "{anchors}");
    let (challenge, _) = hardware.challenge(&h).await;
    let apple = Hardware {
        ca: Ca::new("Apple root"),
        kind: AkKey::Ecdsa,
    };
    apple.pin(&h, "apple_mda").await;
    let other_key = SigningKeypair::generate().expect("other key");
    let (cross_vendor, cross_body) = h
        .call(
            "POST",
            &format!("{CONNECT}/EnrolAttestedHardware"),
            None,
            Some(json!({
                "trust_domain": TRUST_DOMAIN, "device_id": device_id_for_key(&other_key.public_key_b64()),
                "hostname": "mac", "boot_id": "b", "hardware_vendor": "apple_mda",
                "public_key_b64": other_key.public_key_b64(),
                "challenge": challenge, "attestation_evidence": "{}",
            })),
        )
        .await;
    assert_eq!(cross_vendor, StatusCode::FORBIDDEN);
    assert_eq!(grdr_code(&cross_body), "GRDR-ENROL-0013", "{cross_body}");

    let (rm_st, _) = h
        .call(
            "POST",
            &format!("{IDENTITY}/RemoveTrustAnchor"),
            CONSOLE,
            Some(json!({"kind": "hardware_ca", "hardware_vendor": "tpm2", "root_id": root_id})),
        )
        .await;
    assert_eq!(rm_st, StatusCode::OK);
    let (_, after_rules) = h
        .call(
            "POST",
            &format!("{CONNECT}/ListEnrolmentRules"),
            CONSOLE,
            Some(json!({})),
        )
        .await;
    assert!(
        !after_rules["rules"].to_string().contains("Laptops"),
        "removing pinned root must prune dangling rule: {after_rules}"
    );

    // H-R1: conflicting kind fields rejected; removing workload issuer prunes its rules.
    for bad_rm in [
        json!({"kind": "workload_oidc", "hardware_vendor": "tpm2", "root_id": "abc"}),
        json!({"kind": "idp_jag", "issuer_url": GITHUB}),
        json!({"kind": "ssf_transmitter", "issuer_url": GITHUB}),
        json!({"issuer_url": GITHUB, "hardware_vendor": "tpm2", "root_id": "abc"}),
    ] {
        let (bad_rm_st, _) = h
            .call(
                "POST",
                &format!("{IDENTITY}/RemoveTrustAnchor"),
                CONSOLE,
                Some(bad_rm.clone()),
            )
            .await;
        assert_eq!(bad_rm_st, StatusCode::BAD_REQUEST, "{bad_rm}");
    }
    let (rm_wl, _) = h
        .call(
            "POST",
            &format!("{IDENTITY}/RemoveTrustAnchor"),
            CONSOLE,
            Some(json!({"kind": "workload_oidc", "issuer_url": GITHUB})),
        )
        .await;
    assert_eq!(rm_wl, StatusCode::OK);
    let (_, final_rules) = h
        .call(
            "POST",
            &format!("{CONNECT}/ListEnrolmentRules"),
            CONSOLE,
            Some(json!({})),
        )
        .await;
    assert_eq!(final_rules["rules"], json!([]));
}

#[tokio::test]
async fn cross_tenant_revoke_per_org_cap_agent_lineage_and_route_buckets_hold() {
    let mut state = AppState::init(StorageBackend::Memory, false)
        .expect("state")
        .with_placed_fleet_key();
    let mut limits = (*state.limits).clone();
    limits.server.enrolment.max_devices_default = 1;
    limits.server.enrolment.verify_rate_per_min_per_ip = 3;
    state.limits = Arc::new(limits);
    let mut security = test_security_config();
    security.trusted_proxies = vec!["10.0.0.0/8".into()];
    let fed = FederationState::from_app(state.clone());
    let app =
        routes::build_console_router_with_federation(state.clone(), None, security, fed.clone());
    let ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("ring")));
    let h = Harness {
        app,
        state,
        fed,
        ring,
    };

    // B1 & H7: per-org cap allows org-acme even after org-default hits cap, and revoked devices
    // free the cap.
    h.register_github().await;
    h.create_repository_rule("org/app").await;
    let k1 = SigningKeypair::generate().expect("k1");
    let d1 = device_id_for_key(&k1.public_key_b64());
    let (st1, body1) = h
        .enrol_workload("org/app", "jti-cap-1", &d1, &k1, None)
        .await;
    assert_eq!(st1, StatusCode::OK, "{body1}");
    let acme_ctx = crate::auth::AuthContext {
        principal_id: "usr_acme".into(),
        tenant_id: "org-acme".into(),
        plane: crate::auth::AuthPlane::Console,
        kind: crate::auth::PrincipalKind::ServiceAccount,
        roles: vec!["owner".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: crate::auth::ConfirmAssertion::None,
    };
    let err = crate::device_auth::require_device_admin_for(&h.state, &acme_ctx, &d1)
        .await
        .expect_err("cross-tenant revoke must fail");
    assert_eq!(err.code, grdr_model::error::CODE_NOT_FOUND);
    let agent_ctx = crate::auth::AuthContext {
        principal_id: "agent-1".into(),
        tenant_id: "org-default".into(),
        plane: crate::auth::AuthPlane::Console,
        kind: crate::auth::PrincipalKind::AgentSession,
        roles: vec!["owner".into()],
        token_scopes: None,
        sponsor: Some("usr_owner".into()),
        confirmation: crate::auth::ConfirmAssertion::None,
    };
    assert!(super::enrol_rules_api::require_human_console(&agent_ctx).is_err());
    h.state
        .revoke_endpoint("org-default", &d1)
        .await
        .expect("revoke");
    let k2 = SigningKeypair::generate().expect("k2");
    let d2 = device_id_for_key(&k2.public_key_b64());
    let (st2, body2) = h
        .enrol_workload("org/app", "jti-cap-2", &d2, &k2, None)
        .await;
    assert_eq!(st2, StatusCode::OK, "revoked device must free cap: {body2}");

    // B5: exhausting the challenge bucket does not block the workload enrolment bucket.
    for _ in 0..3 {
        let _ = h
            .call(
                "POST",
                &format!("{CONNECT}/IssueEnrolmentChallenge"),
                None,
                Some(json!({"trust_domain": TRUST_DOMAIN, "hardware_vendor": "tpm2"})),
            )
            .await;
    }
    let (st_ch_limited, _) = h
        .call(
            "POST",
            &format!("{CONNECT}/IssueEnrolmentChallenge"),
            None,
            Some(json!({"trust_domain": TRUST_DOMAIN, "hardware_vendor": "tpm2"})),
        )
        .await;
    assert_eq!(st_ch_limited, StatusCode::TOO_MANY_REQUESTS);
    let k3 = SigningKeypair::generate().expect("k3");
    let d3 = device_id_for_key(&k3.public_key_b64());
    let (st_wl_after, wl_body) = h
        .enrol_workload("org/app", "jti-bucket", &d3, &k3, None)
        .await;
    assert_ne!(
        st_wl_after,
        StatusCode::TOO_MANY_REQUESTS,
        "challenge flood must not starve workload enrolment: {wl_body}"
    );
}

#[tokio::test]
async fn trusted_proxy_client_ip_and_prefix_boundary_hold() {
    use super::enrol_rules::MatchOperator;
    use crate::device_auth::{client_ip, parse_trusted_proxies};
    use axum::http::HeaderMap;
    use std::net::SocketAddr;

    let trusted = parse_trusted_proxies(&["10.0.0.0/8".into()]).expect("cidrs");
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        "203.0.113.9, 10.1.2.3".parse().expect("header"),
    );
    let proxy: SocketAddr = "10.0.0.1:443".parse().expect("addr");
    assert_eq!(client_ip(&headers, Some(proxy), &trusted), "203.0.113.9");
    let direct: SocketAddr = "198.51.100.4:443".parse().expect("addr");
    assert_eq!(client_ip(&headers, Some(direct), &trusted), "198.51.100.4");

    assert!(MatchOperator::Prefix.holds("org/app/sub", "org/app/"));
    assert!(!MatchOperator::Prefix.holds("org/app-evil", "org/app"));
    assert!(MatchOperator::Prefix.holds("ns:prod:api", "ns:prod:"));

    // H6: colliding tenant trust domains fail closed.
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let fed = FederationState::from_app(state);
    let mut rt = fed.runtime.write().await;
    rt.tenant_mut("acme");
    rt.tenant_mut("org-acme");
    assert_eq!(
        super::runtime::tenant_for_trust_domain(&rt, "org-acme"),
        None
    );
}

#[tokio::test]
async fn unplaced_server_checks_auth_first_and_preserves_tokens_challenges_and_keys() {
    let h = Harness::new_unplaced().await;
    h.register_github().await;
    h.create_repository_rule("org/app").await;

    let dep_key = h
        .state
        .create_deployment_key_as(
            &crate::auth::AuthContext::test_console(crate::auth::DEFAULT_TENANT, "acc_test"),
            grdr_model::CreateDeploymentKeyRequest {
                label: "Wave".into(),
                wave: String::new(),
                install_profile: Some(grdr_model::InstallProfile::Protected),
                max_uses: 5,
                ttl_days: 1,
                requires_approval: false,
                readers: Vec::new(),
            },
        )
        .await
        .expect("deployment key");
    let dev_key = SigningKeypair::generate().expect("device key");
    let dev_id = device_id_for_key(&dev_key.public_key_b64());
    let admit_body = json!({
        "deployment_key_id": dep_key.key.id,
        "device_id": dev_id,
        "hostname": "laptop",
        "boot_id": "boot-1",
        "public_key_b64": dev_key.public_key_b64(),
    });
    let (unauth_status, unauth_body) = h
        .call(
            "POST",
            &format!("{CONNECT}/AdmitDeploymentKey"),
            None,
            Some(admit_body.clone()),
        )
        .await;
    assert_eq!(unauth_status, StatusCode::UNAUTHORIZED, "{unauth_body}");
    let (admin_status, admin_body) = h
        .call(
            "POST",
            &format!("{CONNECT}/AdmitDeploymentKey"),
            CONSOLE,
            Some(admit_body),
        )
        .await;
    assert_eq!(
        admin_status,
        StatusCode::PRECONDITION_FAILED,
        "{admin_body}"
    );
    assert_eq!(grdr_code(&admin_body), grdr_ports::CODE_KEYS_CONFIG);
    assert_eq!(
        h.state
            .deployment_keys(crate::auth::DEFAULT_TENANT)
            .expect("keys")[0]
            .used_count,
        0
    );

    let (bad_wl_status, bad_wl_body) = h
        .call(
            "POST",
            &format!("{CONNECT}/EnrolWorkloadOidc"),
            None,
            Some(json!({
                "id_token_jwt": "not-a-valid-jwt",
                "claim": {
                    "source": "git_hub_actions_oidc",
                    "issuer": GITHUB,
                    "subject": "repo:org/app:ref:refs/heads/main",
                    "trust_domain": TRUST_DOMAIN,
                    "cluster_or_repo": "org/app",
                    "workload_ref": "main",
                    "digest": null,
                    "expires_at": Timestamp::from_second(Timestamp::now().as_second().saturating_add(300)).expect("ts").to_string(),
                },
                "device_id": dev_id,
                "hostname": "gha-runner",
                "boot_id": "boot-1",
                "public_key_b64": dev_key.public_key_b64(),
            })),
        )
        .await;
    assert_eq!(bad_wl_status, StatusCode::FORBIDDEN, "{bad_wl_body}");

    let (wl_status, wl_body) = h
        .enrol_workload("org/app", "jti-unplaced", &dev_id, &dev_key, None)
        .await;
    assert_eq!(wl_status, StatusCode::PRECONDITION_FAILED, "{wl_body}");
    let wl_text = wl_body.to_string();
    assert!(wl_text.contains("FLEET_KEY_MISSING"), "{wl_text}");
    assert!(!wl_text.contains("grdr server init"), "{wl_text}");
    assert!(!wl_text.contains("--phase place"), "{wl_text}");

    let hw = Hardware {
        ca: Ca::new("TPM Test CA"),
        kind: AkKey::Ecdsa,
    };
    let root_id = hw.pin(&h, "tpm2").await;
    create_hardware_rule(&h, &root_id, &["Model-A"]).await;
    let (challenge, nonce) = hw.challenge(&h).await;
    let evidence = hw.tpm_evidence(&nonce, &dev_key.public_key_b64(), "Model-A");
    let (bad_hw_status, bad_hw_body) =
        enrol_hardware(&h, &dev_id, &dev_key, "invalid-challenge", evidence.clone()).await;
    assert_eq!(bad_hw_status, StatusCode::FORBIDDEN, "{bad_hw_body}");

    let (hw_status, hw_body) =
        enrol_hardware(&h, &dev_id, &dev_key, &challenge, evidence.clone()).await;
    assert_eq!(hw_status, StatusCode::PRECONDITION_FAILED, "{hw_body}");
    let hw_text = hw_body.to_string();
    assert!(hw_text.contains("FLEET_KEY_MISSING"), "{hw_text}");
    assert!(!hw_text.contains("grdr server init"), "{hw_text}");
    assert!(!hw_text.contains("--phase place"), "{hw_text}");

    let placed_state = h.state.clone().with_placed_fleet_key();
    let placed_fed = FederationState {
        app: placed_state.clone(),
        ..h.fed.clone()
    };
    let placed_app = routes::build_console_router_with_federation(
        placed_state,
        None,
        test_security_config(),
        placed_fed,
    );
    let (wl_retry, wl_retry_body) = {
        let (jwt, now) = h.token("org/app", "jti-unplaced");
        let wl_binding = workload_pop_binding(&jwt, TRUST_DOMAIN, &dev_key.public_key_b64());
        send_json(
            &placed_app,
            "POST",
            &format!("{CONNECT}/EnrolWorkloadOidc"),
            None,
            &[],
            Some(json!({
                "id_token_jwt": jwt,
                "claim": {
                    "source": "git_hub_actions_oidc",
                    "issuer": GITHUB,
                    "subject": "repo:org/app:ref:refs/heads/main",
                    "trust_domain": TRUST_DOMAIN,
                    "cluster_or_repo": "org/app",
                    "workload_ref": "main",
                    "digest": null,
                    "expires_at": Timestamp::from_second(now.saturating_add(300)).expect("ts").to_string(),
                },
                "device_id": dev_id,
                "hostname": "gha-runner",
                "boot_id": "boot-1",
                "public_key_b64": dev_key.public_key_b64(),
                "device_pop_signature_b64": sign_device_pop(&dev_key, &wl_binding),
            })),
        )
        .await
    };
    assert_eq!(
        wl_retry,
        StatusCode::OK,
        "jti must not have been consumed when unplaced: {wl_retry_body}"
    );

    let hw_key2 = SigningKeypair::generate().expect("device key 2");
    let hw_id2 = device_id_for_key(&hw_key2.public_key_b64());
    let evidence2 = hw.tpm_evidence(&nonce, &hw_key2.public_key_b64(), "Model-A");
    let hw_binding2 = attestation_binding(&nonce, TRUST_DOMAIN, "tpm2", &hw_key2.public_key_b64());
    let (hw_retry, hw_retry_body) = send_json(
        &placed_app,
        "POST",
        &format!("{CONNECT}/EnrolAttestedHardware"),
        None,
        &[],
        Some(json!({
            "trust_domain": TRUST_DOMAIN,
            "device_id": hw_id2,
            "hostname": "laptop",
            "boot_id": "boot-hw",
            "hardware_vendor": "tpm2",
            "public_key_b64": hw_key2.public_key_b64(),
            "device_pop_signature_b64": sign_device_pop(&hw_key2, &hw_binding2),
            "challenge": challenge,
            "attestation_evidence": evidence2,
        })),
    )
    .await;
    assert_eq!(
        hw_retry,
        StatusCode::OK,
        "challenge nonce must not have been consumed when unplaced: {hw_retry_body}"
    );
}

#[tokio::test]
async fn pop_failure_never_consumes_jti_or_challenge_and_apple_mda_enrols_with_hardware_grade() {
    let h = Harness::new().await;
    h.register_github().await;
    h.create_repository_rule("org/app").await;
    let wl_key = SigningKeypair::generate().expect("wl key");
    let other_key = SigningKeypair::generate().expect("other key");
    let wl_dev_id = device_id_for_key(&wl_key.public_key_b64());
    let (jwt, now) = h.token("org/app", "jti-pop-check");
    let wl_binding = workload_pop_binding(&jwt, TRUST_DOMAIN, &wl_key.public_key_b64());

    for bad_pop in [
        None,
        Some(String::new()),
        Some(sign_device_pop(&other_key, &wl_binding)),
    ] {
        let mut req = json!({
            "id_token_jwt": jwt,
            "claim": {
                "source": "git_hub_actions_oidc",
                "issuer": GITHUB,
                "subject": "repo:org/app:ref:refs/heads/main",
                "trust_domain": TRUST_DOMAIN,
                "cluster_or_repo": "org/app",
                "workload_ref": "main",
                "digest": null,
                "expires_at": Timestamp::from_second(now.saturating_add(300)).expect("ts").to_string(),
            },
            "device_id": wl_dev_id,
            "hostname": "gha-runner",
            "boot_id": "boot-1",
            "public_key_b64": wl_key.public_key_b64(),
        });
        if let Some(sig) = bad_pop {
            req["device_pop_signature_b64"] = Value::String(sig);
        }
        let (st, body) = h
            .call(
                "POST",
                &format!("{CONNECT}/EnrolWorkloadOidc"),
                None,
                Some(req),
            )
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(grdr_code(&body), "GRDR-ENROL-0012", "{body}");
    }
    let (ok_wl, ok_wl_body) = h
        .call(
            "POST",
            &format!("{CONNECT}/EnrolWorkloadOidc"),
            None,
            Some(json!({
                "id_token_jwt": jwt,
                "claim": {
                    "source": "git_hub_actions_oidc",
                    "issuer": GITHUB,
                    "subject": "repo:org/app:ref:refs/heads/main",
                    "trust_domain": TRUST_DOMAIN,
                    "cluster_or_repo": "org/app",
                    "workload_ref": "main",
                    "digest": null,
                    "expires_at": Timestamp::from_second(now.saturating_add(300)).expect("ts").to_string(),
                },
                "device_id": wl_dev_id,
                "hostname": "gha-runner",
                "boot_id": "boot-1",
                "public_key_b64": wl_key.public_key_b64(),
                "device_pop_signature_b64": sign_device_pop(&wl_key, &wl_binding),
            })),
        )
        .await;
    assert_eq!(
        ok_wl,
        StatusCode::OK,
        "bad PoP must not burn jti: {ok_wl_body}"
    );
    assert_eq!(ok_wl_body["device"]["key_protection"], "file");

    let apple = Hardware {
        ca: Ca::new("Apple root"),
        kind: AkKey::Ecdsa,
    };
    let apple_root = apple.pin(&h, "apple_mda").await;
    let (rule_st, rule_body) = h
        .call(
            "POST",
            &format!("{CONNECT}/CreateEnrolmentRule"),
            CONSOLE,
            Some(json!({
                "name": "Macs",
                "kind": "attested_hardware",
                "hardware_vendor": "apple_mda",
                "accepted_root_ids": [apple_root],
            })),
        )
        .await;
    assert_eq!(rule_st, StatusCode::OK, "{rule_body}");
    let (ch_st, ch_body) = h
        .call(
            "POST",
            &format!("{CONNECT}/IssueEnrolmentChallenge"),
            None,
            Some(json!({"trust_domain": TRUST_DOMAIN, "hardware_vendor": "apple_mda"})),
        )
        .await;
    assert_eq!(ch_st, StatusCode::OK, "{ch_body}");
    let challenge = ch_body["challenge"].as_str().expect("challenge").to_owned();
    let nonce = B64_URL.decode(&challenge).expect("b64")[..16].to_vec();
    let mac_key = SigningKeypair::generate().expect("mac key");
    let mac_id = device_id_for_key(&mac_key.public_key_b64());
    let binding = attestation_binding(&nonce, TRUST_DOMAIN, "apple_mda", &mac_key.public_key_b64());
    let freshness = grdr_crypto::sha256_digest(&binding);
    let (leaf_key, chain) = apple.ca.apple_leaf_chain_with_props(
        Some(&freshness),
        Some("C02MAC123"),
        Some("00008103-UDID1"),
    );
    let apple_ev = json!({
        "chain_b64": chain.iter().map(|d| B64.encode(d)).collect::<Vec<_>>(),
        "leaf_pop_signature_b64": sign_apple_leaf_pop(&leaf_key, &binding),
    })
    .to_string();

    let (bad_st, bad_body) = h
        .call(
            "POST",
            &format!("{CONNECT}/EnrolAttestedHardware"),
            None,
            Some(json!({
                "trust_domain": TRUST_DOMAIN,
                "device_id": mac_id,
                "hostname": "macbook",
                "boot_id": "boot-mac",
                "hardware_vendor": "apple_mda",
                "public_key_b64": mac_key.public_key_b64(),
                "device_pop_signature_b64": sign_device_pop(&other_key, &binding),
                "challenge": challenge,
                "attestation_evidence": apple_ev,
            })),
        )
        .await;
    assert_eq!(bad_st, StatusCode::FORBIDDEN, "{bad_body}");
    assert_eq!(grdr_code(&bad_body), "GRDR-ENROL-0012", "{bad_body}");

    let (ok_st, ok_body) = h
        .call(
            "POST",
            &format!("{CONNECT}/EnrolAttestedHardware"),
            None,
            Some(json!({
                "trust_domain": TRUST_DOMAIN,
                "device_id": mac_id,
                "hostname": "macbook",
                "boot_id": "boot-mac",
                "hardware_vendor": "apple_mda",
                "public_key_b64": mac_key.public_key_b64(),
                "device_pop_signature_b64": sign_device_pop(&mac_key, &binding),
                "challenge": challenge,
                "attestation_evidence": apple_ev,
            })),
        )
        .await;
    assert_eq!(
        ok_st,
        StatusCode::OK,
        "bad PoP must not burn challenge: {ok_body}"
    );
    assert_eq!(ok_body["device"]["key_protection"], "file");
    assert!(ok_body["device"]["hardware_key_b64"].as_str().is_some());
    assert!(ok_body["device"]["hardware_serial_hmac"].as_str().is_some());
    assert!(ok_body["device"]["hardware_udid_hmac"].as_str().is_some());
    assert!(!ok_body.to_string().contains("C02MAC123"));
    assert!(!ok_body.to_string().contains("00008103-UDID1"));

    let legacy_record: super::types::EnrolledDeviceRecord = serde_json::from_value(json!({
        "device_id": "dev-legacy",
        "hostname": "legacy",
        "profile": "protected",
        "essentials_floor_locked": true,
        "state": "admitted",
        "method": "attested_hardware",
        "rule_id": "enr_1",
        "key_id": "kid_1",
        "enrolled_at": Timestamp::now().to_string(),
    }))
    .expect("legacy record");
    assert_eq!(
        legacy_record.key_protection,
        super::types::KeyProtectionGrade::File
    );
    assert_eq!(legacy_record.hardware_key_b64, None);
    assert_eq!(legacy_record.hardware_serial_hmac, None);
    assert_eq!(legacy_record.hardware_udid_hmac, None);
}
