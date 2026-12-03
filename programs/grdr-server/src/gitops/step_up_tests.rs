// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Step-up is a signed, single-use, per-request proof. No header value or token stands in for it.

use axum::Router;
use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::step_up::{CHALLENGE_HEADER, PROOF_HEADER, ProofScope, STEP_UP_DOMAIN, proof_payload};
use crate::store::{AppState, StorageBackend};

use super::tests::{operator_key, send_req, send_req_with, test_security};

fn reason(body: &Value) -> &str {
    body["details"][0]["debug"]["reason"].as_str().unwrap_or("")
}

async fn challenge(app: &Router, token: &str) -> (StatusCode, Value) {
    send_req(
        app,
        "POST",
        "/v1/step-up:challenge",
        token,
        None,
        Some(json!({})),
    )
    .await
}

fn proof_headers(
    principal: &str,
    signer: &str,
    nonce: &str,
    method: &str,
    path: &str,
    body: &Value,
) -> [(&'static str, String); 2] {
    let body_sha256 = grdr_crypto::sha256_hex(&serde_json::to_vec(body).unwrap());
    let scope = ProofScope {
        method,
        path,
        if_match: "",
        body_sha256: &body_sha256,
    };
    let proof =
        operator_key(signer).sign_bytes(STEP_UP_DOMAIN, &proof_payload(principal, nonce, scope));
    [(CHALLENGE_HEADER, nonce.to_owned()), (PROOF_HEADER, proof)]
}

async fn awaiting_widening_change(app: &Router, label: &str) -> String {
    let (st, created) = send_req(
        app,
        "POST",
        "/v1/policy-changes",
        "human-admin",
        Some(&format!("idem-su-create-{label}")),
        Some(json!({
            "title": format!("Relax credential stores {label}"),
            "operations": [{
                "kind": "update_rule_mode",
                "rule_id": "essentials.credential-stores",
                "mode": "off"
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let id = created["change"]["id"].as_str().unwrap().to_owned();
    let (st, applied) = send_req(
        app,
        "POST",
        &format!("/v1/policy-changes/{id}:apply"),
        "human-admin",
        Some(&format!("idem-su-apply-{label}")),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(applied["change"]["state"], "AWAITING_APPROVAL");
    id
}

#[tokio::test]
async fn only_a_signed_single_use_proof_from_the_approvers_own_key_satisfies_step_up() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let app = crate::routes::build_console_router_with_security(state, None, test_security());
    let change = awaiting_widening_change(&app, "a").await;
    let path = format!("/v1/policy-changes/{change}:approve");
    let approve = |headers: Vec<(&'static str, String)>, idem: &'static str| {
        let app = app.clone();
        let path = path.clone();
        async move {
            let headers: Vec<(&str, String)> = headers;
            send_req_with(
                &app,
                "POST",
                &path,
                "human-normal",
                Some(idem),
                Some(json!({})),
                &headers,
            )
            .await
        }
    };

    // Neither the retired shared header nor a made-up proof is accepted.
    let (st, _) = approve(
        vec![("x-grdr-step-up", "step-up-secret".into())],
        "idem-su-1",
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // A principal with no registered key cannot even get a challenge.
    let (st_nokey, nokey) = challenge(&app, "human-admin").await;
    assert_eq!(st_nokey, StatusCode::PRECONDITION_FAILED);
    assert_eq!(reason(&nokey), "STEP_UP_KEY_NOT_REGISTERED");

    // A proof signed with someone else's key fails and burns the challenge.
    let (st_c, issued) = challenge(&app, "human-normal").await;
    assert_eq!(st_c, StatusCode::OK);
    let nonce = issued["challenge"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let forged = proof_headers("bob", "op-carol", &nonce, "POST", &path, &json!({}));
    let (st, _) = approve(forged.to_vec(), "idem-su-2").await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let genuine = proof_headers("bob", "bob", &nonce, "POST", &path, &json!({}));
    let (st, _) = approve(genuine.to_vec(), "idem-su-3").await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "a spent challenge cannot be reused"
    );

    // A proof made for another path does not carry over.
    let (_, issued) = challenge(&app, "human-normal").await;
    let nonce = issued["challenge"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let other_path = proof_headers(
        "bob",
        "bob",
        &nonce,
        "POST",
        "/v1/policy-changes/other:approve",
        &json!({}),
    );
    let (st, _) = approve(other_path.to_vec(), "idem-su-4").await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // The right key, challenge and path approve it.
    let (_, issued) = challenge(&app, "human-normal").await;
    let nonce = issued["challenge"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let good = proof_headers("bob", "bob", &nonce, "POST", &path, &json!({}));
    let (st, approved) = approve(good.to_vec(), "idem-su-5").await;
    assert_eq!(st, StatusCode::OK, "{approved}");
    assert_eq!(approved["change"]["state"], "APPLIED");
}

#[tokio::test]
async fn an_agent_cannot_obtain_a_step_up_challenge() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let app = crate::routes::build_console_router_with_security(state, None, test_security());
    let (st, _) = challenge(&app, "agent-tok").await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_proof_for_one_body_is_rejected_for_a_different_body_on_the_same_route() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let app = crate::routes::build_console_router_with_security(state, None, test_security());
    let change = awaiting_widening_change(&app, "body").await;
    let path = format!("/v1/policy-changes/{change}:approve");
    let signed_body = json!({ "note": "approve the relaxation" });
    let sent_body = json!({ "note": "something else entirely" });

    let (_, issued) = challenge(&app, "human-normal").await;
    let nonce = issued["challenge"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let proof = proof_headers("bob", "bob", &nonce, "POST", &path, &signed_body);
    let (st, _) = send_req_with(
        &app,
        "POST",
        &path,
        "human-normal",
        Some("idem-su-body-1"),
        Some(sent_body),
        &proof,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "the body changed after it was signed"
    );

    let (_, issued) = challenge(&app, "human-normal").await;
    let nonce = issued["challenge"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let proof = proof_headers("bob", "bob", &nonce, "POST", &path, &signed_body);
    let (st, approved) = send_req_with(
        &app,
        "POST",
        &path,
        "human-normal",
        Some("idem-su-body-2"),
        Some(signed_body),
        &proof,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{approved}");
}
