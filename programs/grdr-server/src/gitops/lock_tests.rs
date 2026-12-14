// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Router;
use axum::http::StatusCode;
use grdr_model::SigningKeypairExt as _;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::store::{AppState, StorageBackend};

use super::binding_verify::{
    BUNDLE_SIGNING_DOMAIN, PackChange, apply_packs_to_store, bundle_signing_payload,
};
use super::diff::compute_effective_hash;
use super::lock_ops::ATTEST_DOMAIN;
use super::tests::{both_apps, ci_key, git_binding_body, operator_key, send_req, send_req_with};
use super::types::GitopsBundle;

fn idem(label: &str) -> String {
    format!("idem-{label}-{}", Uuid::now_v7().simple())
}

fn reason(body: &Value) -> &str {
    body["details"][0]["debug"]["reason"].as_str().unwrap_or("")
}

/// Fetches a challenge and answers it with the operator's own key.
pub(super) async fn prove(
    op_app: &Router,
    token: &str,
    principal: &str,
    op_id: &str,
    diff_hash: &str,
) -> (StatusCode, Value) {
    let (st, issued) = send_req(
        op_app,
        "POST",
        &format!("/v1/gitops-operations/{op_id}:challenge"),
        token,
        Some(&idem("challenge")),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "challenge for {principal}: {issued}");
    let nonce = issued["challenge"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let proof = operator_key(principal).sign_bytes(
        ATTEST_DOMAIN,
        format!("{op_id}|{diff_hash}|{nonce}|{principal}").as_bytes(),
    );
    send_req(
        op_app,
        "POST",
        &format!("/v1/gitops-operations/{op_id}:attest"),
        token,
        Some(&idem("attest")),
        Some(json!({ "diffHash": diff_hash, "challenge": nonce, "proof": proof })),
    )
    .await
}

async fn bound_apps() -> (AppState, Router, Router) {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let body = git_binding_body();
    let (app, op_app) = both_apps(state.clone());
    let (st, _) = send_req(
        &op_app,
        "PUT",
        "/v1/gitops-binding",
        "op-alice",
        Some("idem-bind"),
        Some(body),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    (state, app, op_app)
}

#[tokio::test]
async fn the_lock_is_operator_only_and_cannot_be_rebound_directly() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let body = git_binding_body();
    let (app, op_app) = both_apps(state);

    let (st_console, _) = send_req(
        &app,
        "PUT",
        "/v1/gitops-binding",
        "human-admin",
        Some("idem-c"),
        Some(body.clone()),
    )
    .await;
    assert_eq!(st_console, StatusCode::METHOD_NOT_ALLOWED);
    let (st_wrong_plane, _) = send_req(
        &op_app,
        "PUT",
        "/v1/gitops-binding",
        "human-admin",
        Some("idem-w"),
        Some(body.clone()),
    )
    .await;
    assert_eq!(st_wrong_plane, StatusCode::UNAUTHORIZED);
    let (st_nosigner, _) = send_req(
        &op_app,
        "PUT",
        "/v1/gitops-binding",
        "op-alice",
        Some("idem-n"),
        Some(json!({ "source": "git", "repoUrl": "https://git.example/security-policy" })),
    )
    .await;
    assert_eq!(st_nosigner, StatusCode::BAD_REQUEST);

    let (st_b, bound) = send_req(
        &op_app,
        "PUT",
        "/v1/gitops-binding",
        "op-alice",
        Some("idem-b"),
        Some(body.clone()),
    )
    .await;
    assert_eq!(st_b, StatusCode::OK);
    assert_eq!(bound["binding"]["driftStatus"], "IN_SYNC");

    let (st_again, again) = send_req(
        &op_app,
        "PUT",
        "/v1/gitops-binding",
        "op-alice",
        Some("idem-b2"),
        Some(body),
    )
    .await;
    assert_eq!(st_again, StatusCode::PRECONDITION_FAILED);
    assert_eq!(reason(&again), "GITOPS_LOCKED");
    let (st_unlock, unlock) = send_req(
        &op_app,
        "PUT",
        "/v1/gitops-binding",
        "op-alice",
        Some("idem-u"),
        Some(json!({ "source": "none" })),
    )
    .await;
    assert_eq!(st_unlock, StatusCode::PRECONDITION_FAILED);
    assert_eq!(reason(&unlock), "GITOPS_LOCKED");

    let (st_rest, err_rest) = send_req(
        &app,
        "POST",
        "/v1/rules",
        "human-admin",
        Some("idem-lock-1"),
        Some(json!({
            "title": "Blocked UI rule",
            "description": "must fail",
            "mode": "MODE_WATCH",
            "reasonTemplate": "blocked",
            "matcher": { "actionClasses": ["ACTION_CLASS_EXEC"] }
        })),
    )
    .await;
    assert_eq!(st_rest, StatusCode::PRECONDITION_FAILED);
    assert_eq!(reason(&err_rest), "GITOPS_LOCKED");
}

#[tokio::test]
async fn edit_anyway_applies_only_after_both_operators_prove_it_with_their_own_keys() {
    let (state, app, op_app) = bound_apps().await;
    let edit = json!({
        "reason": "emergency break-glass",
        "operations": [{
            "kind": "update_rule_mode",
            "rule_id": "essentials.credential-stores",
            "mode": "watch"
        }]
    });
    let (st_console, _) = send_req(
        &app,
        "POST",
        "/v1/gitops-binding:edit-anyway",
        "human-admin",
        Some("idem-ea-c"),
        Some(edit.clone()),
    )
    .await;
    assert_eq!(st_console, StatusCode::NOT_FOUND);
    let (st_req, requested) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:edit-anyway",
        "op-alice",
        Some("idem-ea"),
        Some(edit),
    )
    .await;
    assert_eq!(st_req, StatusCode::OK);
    let op_id = requested["operation"]["id"].as_str().unwrap().to_owned();
    let hash = requested["operation"]["diffHash"]
        .as_str()
        .unwrap()
        .to_owned();
    let before = compute_effective_hash(&state.inner.read().await.packs).unwrap();

    // An operator with no registered key gets no challenge; the global step-up secret does not help.
    let (st_nokey, nokey) = send_req(
        &op_app,
        "POST",
        &format!("/v1/gitops-operations/{op_id}:challenge"),
        "op-plain",
        Some("idem-nokey"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_nokey, StatusCode::PRECONDITION_FAILED);
    assert_eq!(reason(&nokey), "STEP_UP_KEY_NOT_REGISTERED");
    let (st_blind, blind) = send_req(
        &op_app,
        "POST",
        &format!("/v1/gitops-operations/{op_id}:attest"),
        "op-alice",
        Some("idem-blind"),
        Some(json!({ "diffHash": hash, "challenge": "x", "proof": "y" })),
    )
    .await;
    assert_eq!(st_blind, StatusCode::PRECONDITION_FAILED);
    assert_eq!(reason(&blind), "CHALLENGE_REQUIRED");

    // The requester's own proof alone changes nothing.
    let (st_alice, alice) = prove(&op_app, "op-alice", "op-alice", &op_id, &hash).await;
    assert_eq!(st_alice, StatusCode::OK);
    assert!(alice["binding"].is_null());
    assert_eq!(
        compute_effective_hash(&state.inner.read().await.packs).unwrap(),
        before
    );

    // A proof signed with another operator's key is refused, and the challenge is spent.
    let (_, issued) = send_req(
        &op_app,
        "POST",
        &format!("/v1/gitops-operations/{op_id}:challenge"),
        "op-bob",
        Some(&idem("c")),
        Some(json!({})),
    )
    .await;
    let nonce = issued["challenge"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let forged = operator_key("op-carol").sign_bytes(
        ATTEST_DOMAIN,
        format!("{op_id}|{hash}|{nonce}|op-bob").as_bytes(),
    );
    let attest_body = json!({ "diffHash": hash, "challenge": nonce, "proof": forged });
    let attest_path = format!("/v1/gitops-operations/{op_id}:attest");
    let (st_forged, forged_err) = send_req(
        &op_app,
        "POST",
        &attest_path,
        "op-bob",
        Some(&idem("f")),
        Some(attest_body.clone()),
    )
    .await;
    assert_eq!(st_forged, StatusCode::PRECONDITION_FAILED);
    assert_eq!(reason(&forged_err), "ATTESTATION_REJECTED");
    let (st_spent, spent) = send_req(
        &op_app,
        "POST",
        &attest_path,
        "op-bob",
        Some(&idem("s")),
        Some(attest_body),
    )
    .await;
    assert_eq!(st_spent, StatusCode::PRECONDITION_FAILED);
    assert_eq!(reason(&spent), "CHALLENGE_REQUIRED");

    let (st_bob, bob) = prove(&op_app, "op-bob", "op-bob", &op_id, &hash).await;
    assert_eq!(st_bob, StatusCode::OK);
    assert_eq!(bob["binding"]["driftStatus"], "DRIFTED");
    assert_eq!(bob["operation"]["state"], "applied");
    {
        // The tenant sees the effect under a realm-neutral actor, with no operator identity,
        // and a drift Finding for the bypass; the operators are named only in their own ledger.
        let guard = state.inner.read().await;
        let applied = guard
            .audit
            .iter()
            .find(|a| a.kind == "policy.gitops.applied")
            .expect("tenant audit records the pack change");
        assert_eq!(applied.actor, super::binding_verify::OPERATOR_GITOPS_ACTOR);
        assert!(!applied.summary.contains("op-alice") && !applied.summary.contains("op-bob"));
        assert!(
            guard.findings.iter().any(|f| f.session_id == "gitops-drift"
                && f.target == compute_effective_hash(&guard.packs).unwrap()),
            "an EditAnyway bypass raises a drift Finding"
        );
    }
    let ledger = state.operator_audit_entries().unwrap();
    let operator_entry = ledger
        .iter()
        .find(|e| e.kind == "policy.gitops.applied")
        .expect("operator ledger names the operators");
    assert!(operator_entry.actor.contains("op-alice") && operator_entry.actor.contains("op-bob"));

    let (st_late, late) = send_req(
        &op_app,
        "POST",
        &format!("/v1/gitops-operations/{op_id}:challenge"),
        "op-carol",
        Some(&idem("late")),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_late, StatusCode::PRECONDITION_FAILED);
    assert_eq!(reason(&late), "GITOPS_OPERATION_NOT_PENDING");
}

/// Drops the lock through the two-operator flow.
pub(super) async fn remove_lock(op_app: &Router) {
    let (st, requested) = send_req(
        op_app,
        "POST",
        "/v1/gitops-binding:change",
        "op-alice",
        Some(&idem("remove")),
        Some(json!({ "reason": "retire the repository", "binding": { "source": "none" } })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{requested}");
    let op_id = requested["operation"]["id"].as_str().unwrap().to_owned();
    let hash = requested["operation"]["diffHash"]
        .as_str()
        .unwrap()
        .to_owned();
    for operator in ["op-alice", "op-bob"] {
        let (st, body) = prove(op_app, operator, operator, &op_id, &hash).await;
        assert_eq!(st, StatusCode::OK, "{body}");
    }
}

#[tokio::test]
async fn removing_the_lock_takes_two_operators_and_leaves_an_audit_entry() {
    let (state, app, op_app) = bound_apps().await;
    let (st_req, requested) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:change",
        "op-alice",
        Some("idem-rm"),
        Some(json!({ "reason": "retire the repository", "binding": { "source": "none" } })),
    )
    .await;
    assert_eq!(st_req, StatusCode::OK);
    let op_id = requested["operation"]["id"].as_str().unwrap().to_owned();
    let hash = requested["operation"]["diffHash"]
        .as_str()
        .unwrap()
        .to_owned();

    let (_, still) = send_req(&app, "GET", "/v1/gitops-binding", "human-admin", None, None).await;
    assert_eq!(still["binding"]["source"], "git");
    prove(&op_app, "op-alice", "op-alice", &op_id, &hash).await;
    let (_, still) = send_req(&app, "GET", "/v1/gitops-binding", "human-admin", None, None).await;
    assert_eq!(
        still["binding"]["source"], "git",
        "one operator cannot remove the lock"
    );

    let (st_bob, _) = prove(&op_app, "op-bob", "op-bob", &op_id, &hash).await;
    assert_eq!(st_bob, StatusCode::OK);
    let (_, gone) = send_req(&app, "GET", "/v1/gitops-binding", "human-admin", None, None).await;
    assert_eq!(gone["binding"]["source"], "none");

    let customer_audit = state.inner.read().await.audit.clone();
    assert!(
        !customer_audit
            .iter()
            .any(|a| a.kind == "policy.gitops.binding.changed"),
        "operator binding changes must not leak into customer audit"
    );
    let operator_audit = state.operator_audit_entries().unwrap();
    let entry = operator_audit
        .iter()
        .find(|a| a.kind == "policy.gitops.binding.changed")
        .expect("the removal is audited in operator realm");
    assert!(entry.actor.contains("op-alice") && entry.actor.contains("op-bob"));
}

fn ci_signed(exported: &Value, version: u64) -> Value {
    let mut bundle: GitopsBundle = serde_json::from_value(exported.clone()).unwrap();
    let key = ci_key();
    for pack in &mut bundle.packs {
        key.sign_pack(pack).unwrap();
    }
    bundle.effective_hash = compute_effective_hash(&bundle.packs).unwrap();
    bundle.version = version;
    bundle.key_id = key.key_id().to_owned();
    bundle.signature_b64 = key.sign_bytes(BUNDLE_SIGNING_DOMAIN, &bundle_signing_payload(&bundle));
    serde_json::to_value(&bundle).unwrap()
}

#[tokio::test]
async fn reconcile_trusts_only_the_signers_configured_on_the_binding() {
    let (state, app, op_app) = bound_apps().await;
    // The bundle is the tenant's own enforced policy: a console read, with no operator route.
    let (st_operator_bundle, _) =
        send_req(&op_app, "GET", "/v1/gitops-bundle", "op-alice", None, None).await;
    assert_eq!(st_operator_bundle, StatusCode::NOT_FOUND);

    let (st_export, exported) =
        send_req(&app, "GET", "/v1/gitops-bundle", "human-admin", None, None).await;
    assert_eq!(st_export, StatusCode::OK, "{exported}");
    assert_eq!(exported["version"], 1);

    // The server signs its own export, but the server key is not a configured signer.
    let (st_self, self_signed) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:reconcile",
        "op-alice",
        Some("idem-r1"),
        Some(json!({ "bundle": exported.clone() })),
    )
    .await;
    assert_eq!(st_self, StatusCode::FORBIDDEN);
    assert_eq!(reason(&self_signed), "UNTRUSTED_BUNDLE_SIGNATURE");

    let mut other_repo = ci_signed(&exported, 1);
    other_repo["repoUrl"] = json!("https://git.example/another-repo");
    let (st_repo, _) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:reconcile",
        "op-alice",
        Some("idem-r2"),
        Some(json!({ "bundle": other_repo })),
    )
    .await;
    assert_eq!(st_repo, StatusCode::PRECONDITION_FAILED);

    let mut tampered = ci_signed(&exported, 1);
    tampered["packs"][0]["signature"] = json!(null);
    let (st_hash, _) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:reconcile",
        "op-alice",
        Some("idem-r3"),
        Some(json!({ "bundle": tampered })),
    )
    .await;
    assert_eq!(st_hash, StatusCode::BAD_REQUEST);

    let (st_old, _) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:reconcile",
        "op-alice",
        Some("idem-r4"),
        Some(json!({ "bundle": ci_signed(&exported, 0) })),
    )
    .await;
    assert_eq!(st_old, StatusCode::PRECONDITION_FAILED);

    let (st_ok, ok) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:reconcile",
        "op-alice",
        Some("idem-r5"),
        Some(json!({ "bundle": ci_signed(&exported, 1) })),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "{ok}");
    assert_eq!(ok["binding"]["bundleVersion"], 1);
    {
        let guard = state.inner.read().await;
        assert!(
            guard.audit.iter().any(|a| a.kind == "policy.gitops.applied"
                && a.actor == super::binding_verify::OPERATOR_GITOPS_ACTOR),
            "a reconcile is visible in the tenant audit"
        );
        assert!(
            !guard
                .findings
                .iter()
                .any(|f| f.session_id == "gitops-drift"),
            "a signed reconcile is not drift"
        );
    }

    let (st_replay, replay) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:reconcile",
        "op-alice",
        Some("idem-r6"),
        Some(json!({ "bundle": ci_signed(&exported, 1) })),
    )
    .await;
    assert_eq!(st_replay, StatusCode::PRECONDITION_FAILED);
    assert_eq!(reason(&replay), "BUNDLE_VERSION_STALE");
}

#[tokio::test]
async fn a_principals_file_gives_the_shipped_binary_operators_who_can_reach_the_lock() {
    let token = "operator-token-from-the-file";
    let read_only_token = "operator-readonly-token-from-file";
    let digest = grdr_crypto::encode_lower_hex(&grdr_crypto::sha256_digest(token.as_bytes()));
    let ro_digest =
        grdr_crypto::encode_lower_hex(&grdr_crypto::sha256_digest(read_only_token.as_bytes()));
    let raw = json!({
        "schema": "grdr.principals.v1alpha1",
        "principals": [
            {
                "id": "op-file",
                "tenant": "operator-realm",
                "plane": "operator",
                "scopes": ["operator:read", "operator:write"],
                "token_sha256": digest,
                "step_up_public_key": operator_key("op-file").public_key_b64(),
            },
            {
                "id": "op-reader",
                "tenant": "operator-realm",
                "plane": "operator",
                "scopes": ["operator:read"],
                "token_sha256": ro_digest,
            },
        ],
    })
    .to_string();
    let loaded = crate::principals::parse_principals(&raw).unwrap();
    let security = crate::auth::ServerSecurityConfig {
        operator_token: Some("built-in-operator".into()),
        principal_token_hashes: loaded.by_token_sha256,
        step_up_public_keys: loaded.step_up_public_keys,
        ..Default::default()
    };
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let body = git_binding_body();
    let op_app = crate::routes::build_operator_router_with_security(state, None, security);

    let (st_ro, _) = send_req(
        &op_app,
        "PUT",
        "/v1/gitops-binding",
        read_only_token,
        Some("idem-ro"),
        Some(body.clone()),
    )
    .await;
    assert_eq!(
        st_ro,
        StatusCode::FORBIDDEN,
        "read-only operator cannot write gitops binding"
    );
    let (st_file, bound) = send_req(
        &op_app,
        "PUT",
        "/v1/gitops-binding",
        token,
        Some("idem-file"),
        Some(body),
    )
    .await;
    assert_eq!(st_file, StatusCode::OK, "{bound}");
    let (st_built_in, pending_bi) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:change",
        "built-in-operator",
        Some("idem-bi"),
        Some(json!({ "reason": "rotate", "binding": { "source": "none" } })),
    )
    .await;
    assert_eq!(st_built_in, StatusCode::OK, "{pending_bi}");
    let bi_op_id = pending_bi["operation"]["id"].as_str().unwrap();
    let (st_bi_chal, bi_chal_body) = send_req(
        &op_app,
        "POST",
        &format!("/v1/gitops-operations/{bi_op_id}:challenge"),
        "built-in-operator",
        Some("idem-bi-chal"),
        Some(json!({})),
    )
    .await;
    assert_eq!(
        st_bi_chal,
        StatusCode::PRECONDITION_FAILED,
        "built-in operator without step-up approval key cannot challenge lock operation: {bi_chal_body}"
    );
    assert_eq!(reason(&bi_chal_body), "STEP_UP_KEY_NOT_REGISTERED");
}

#[tokio::test]
async fn operator_rest_gitops_mutations_require_nonce_and_record_confirmation_evidence() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let (app, op_app) = both_apps(state.clone());

    let (st_bind, bound) = send_req(
        &op_app,
        "PUT",
        "/v1/gitops-binding",
        "op-alice",
        Some("idem-b4-bind"),
        Some(git_binding_body()),
    )
    .await;
    assert_eq!(st_bind, StatusCode::OK, "{bound}");

    let (st_export, exported) =
        send_req(&app, "GET", "/v1/gitops-bundle", "human-admin", None, None).await;
    assert_eq!(st_export, StatusCode::OK, "{exported}");
    let signed_bundle = ci_signed(&exported, 1);

    // Bare confirmation with StepUpVerified principal must be refused without preview nonce (B1).
    let (st_bypass, _) = send_req_with(
        &op_app,
        "POST",
        "/v1/gitops-binding:reconcile",
        "op-alice",
        Some("idem-b4-bypass"),
        Some(json!({ "bundle": signed_bundle.clone() })),
        &[("x-grdr-confirm", "confirmed".to_owned())],
    )
    .await;
    assert_eq!(st_bypass, StatusCode::PRECONDITION_FAILED);

    let (st_rec, reconciled) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:reconcile",
        "op-alice",
        Some("idem-b4-reconcile"),
        Some(json!({ "bundle": signed_bundle })),
    )
    .await;
    assert_eq!(st_rec, StatusCode::OK, "{reconciled}");

    let (st_edit, edit_op) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:edit-anyway",
        "op-alice",
        Some("idem-b4-edit-anyway"),
        Some(json!({
            "reason": "emergency change",
            "operations": [{
                "kind": "update_rule_mode",
                "rule_id": "essentials.credential-stores",
                "mode": "ask"
            }]
        })),
    )
    .await;
    assert_eq!(st_edit, StatusCode::OK, "{edit_op}");

    let (st_chg, chg_op) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:change",
        "op-alice",
        Some("idem-b4-binding-change"),
        Some(json!({
            "reason": "rotate source",
            "binding": { "source": "none" }
        })),
    )
    .await;
    assert_eq!(st_chg, StatusCode::OK, "{chg_op}");
    let chg_op_id = chg_op["operation"]["id"].as_str().unwrap().to_owned();
    let chg_diff_hash = chg_op["operation"]["diffHash"].as_str().unwrap().to_owned();

    // Unconfirmed :challenge and :attest requests must fail closed without confirmation nonce.
    let (st_chal_bypass, _) = send_req_with(
        &op_app,
        "POST",
        &format!("/v1/gitops-operations/{chg_op_id}:challenge"),
        "op-alice",
        Some("idem-b4-chal-bypass"),
        Some(json!({})),
        &[("x-grdr-confirm", "confirmed".to_owned())],
    )
    .await;
    assert_eq!(st_chal_bypass, StatusCode::PRECONDITION_FAILED);

    let (st_att_bypass, _) = send_req_with(
        &op_app,
        "POST",
        &format!("/v1/gitops-operations/{chg_op_id}:attest"),
        "op-alice",
        Some("idem-b4-att-bypass"),
        Some(json!({ "diffHash": chg_diff_hash, "challenge": "c", "proof": "p" })),
        &[("x-grdr-confirm", "confirmed".to_owned())],
    )
    .await;
    assert_eq!(st_att_bypass, StatusCode::PRECONDITION_FAILED);

    // First operator (:challenge + non-final :attest) and second operator (:challenge + final :attest).
    let (st_first_attest, first_attest) =
        prove(&op_app, "op-alice", "op-alice", &chg_op_id, &chg_diff_hash).await;
    assert_eq!(st_first_attest, StatusCode::OK, "{first_attest}");
    assert!(first_attest["binding"].is_null());

    let (st_second_attest, second_attest) =
        prove(&op_app, "op-bob", "op-bob", &chg_op_id, &chg_diff_hash).await;
    assert_eq!(st_second_attest, StatusCode::OK, "{second_attest}");
    assert_eq!(second_attest["binding"]["source"], "none");

    let ledger = state
        .operator_realm
        .verified_ledger(&state.operator_kv)
        .unwrap();
    for expected_kind in [
        "policy.gitops.binding.created",
        "policy.gitops.applied",
        "policy.gitops.edit_anyway.requested",
        "policy.gitops.binding_change.requested",
        "policy.gitops.challenge.issued",
        "policy.gitops.attestation.recorded",
        "policy.gitops.binding.changed",
    ] {
        let matching: Vec<_> = ledger
            .entries()
            .iter()
            .filter(|e| e.kind == expected_kind)
            .collect();
        assert!(
            !matching.is_empty(),
            "missing operator ledger entry `{expected_kind}`"
        );
        for entry in matching {
            assert!(
                entry.summary.contains("[confirm:")
                    && entry.summary.contains("class=consequence")
                    && entry.summary.contains("nonce=")
                    && entry.summary.contains("digest="),
                "operator audit `{expected_kind}` missing confirmation evidence: {}",
                entry.summary
            );
        }
    }
    let challenge_entries: Vec<_> = ledger
        .entries()
        .iter()
        .filter(|e| e.kind == "policy.gitops.challenge.issued")
        .collect();
    assert_eq!(challenge_entries.len(), 2);
    assert!(
        !ledger
            .entries()
            .iter()
            .any(|e| e.kind == "operator.action.confirmed"),
        "operator gitops mutations should attach confirmation evidence directly without fallback duplicates"
    );
}

#[tokio::test]
async fn operator_reconcile_and_edit_anyway_override_org_packs_and_receipt_orgs() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    {
        let mut guard = state.inner.write().await;
        guard
            .respond
            .device_orgs
            .insert("dev-beta-ops".into(), "org-beta".into());
    }
    state
        .evaluate_and_record(grdr_model::DecideInput {
            session_id: Some("sess-beta-ops".into()),
            device_id: Some("dev-beta-ops".into()),
            device_name: Some("beta-host".into()),
            agent_name: "claude-code".into(),
            action_class: grdr_model::ActionClass::FileRead,
            control_point: None,
            target: "/Users/beta/.ssh/id_rsa".into(),
            summary: None,
        })
        .await
        .unwrap();
    {
        let mut guard = state.inner.write().await;
        assert!(guard.packs_by_org.is_empty());
        let mut custom = guard.packs[0].clone();
        custom.id = "pack-beta-stale".into();
        custom.rules.clear();
        guard.org_packs_mut("org-beta").push(custom);
    }

    let (app, op_app) = both_apps(state.clone());
    let (st_bind, bound) = send_req(
        &op_app,
        "PUT",
        "/v1/gitops-binding",
        "op-alice",
        Some(&idem("bind-ops")),
        Some(git_binding_body()),
    )
    .await;
    assert_eq!(st_bind, StatusCode::OK, "{bound}");

    let (st_export, mut exported) =
        send_req(&app, "GET", "/v1/gitops-bundle", "human-admin", None, None).await;
    assert_eq!(st_export, StatusCode::OK, "{exported}");
    let mut bundle: GitopsBundle = serde_json::from_value(exported.clone()).unwrap();
    let mut extra_pack = bundle.packs[0].clone();
    extra_pack.id = "pack-gitops-reconciled".into();
    extra_pack.name = "Reconciled Extra".into();
    let mut extra_rule = bundle.packs[0].rules[0].clone();
    extra_rule.id = "custom.gitops.reconciled".into();
    extra_rule.title = "GitOps Reconciled Watch".into();
    extra_rule.locked = false;
    extra_rule.mode = grdr_model::Mode::Watch;
    extra_pack.rules = vec![extra_rule];
    bundle.packs.push(extra_pack);
    exported = serde_json::to_value(&bundle).unwrap();

    let (st_rec, rec) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:reconcile",
        "op-alice",
        Some(&idem("rec-ops")),
        Some(json!({ "bundle": ci_signed(&exported, 1) })),
    )
    .await;
    assert_eq!(st_rec, StatusCode::OK, "{rec}");
    {
        let guard = state.inner.read().await;
        assert!(guard.packs_by_org.is_empty());
        assert!(
            guard
                .packs_for("org-beta")
                .iter()
                .any(|p| p.id == "pack-gitops-reconciled"),
            "GitOps reconcile must take effect in org-beta despite prior receipts or overrides"
        );
    }

    {
        let mut guard = state.inner.write().await;
        let _ = guard.org_packs_mut("org-beta");
    }
    let (st_ea, requested) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:edit-anyway",
        "op-alice",
        Some(&idem("ea-ops")),
        Some(json!({
            "reason": "emergency break-glass across orgs",
            "operations": [{
                "kind": "update_rule_mode",
                "rule_id": "essentials.credential-stores",
                "mode": "watch"
            }]
        })),
    )
    .await;
    assert_eq!(st_ea, StatusCode::OK, "{requested}");
    let op_id = requested["operation"]["id"].as_str().unwrap().to_owned();
    let hash = requested["operation"]["diffHash"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        prove(&op_app, "op-alice", "op-alice", &op_id, &hash)
            .await
            .0,
        StatusCode::OK
    );
    let (st_bob, bob) = prove(&op_app, "op-bob", "op-bob", &op_id, &hash).await;
    assert_eq!(st_bob, StatusCode::OK, "{bob}");
    let guard = state.inner.read().await;
    assert!(guard.packs_by_org.is_empty());
    let beta_mode = guard
        .packs_for("org-beta")
        .iter()
        .flat_map(|p| &p.rules)
        .find(|r| r.id == "essentials.credential-stores")
        .map(|r| r.mode);
    assert_eq!(beta_mode, Some(grdr_model::Mode::Watch));
}

#[tokio::test]
async fn apply_packs_to_store_persists_pruned_rule_hits_and_rolls_back_on_failure() {
    let dir = std::env::temp_dir().join(format!("grdr-apply-rule-hits-{}", Uuid::now_v7()));
    let backend = StorageBackend::Disk(dir.clone());
    let state = AppState::init(backend.clone(), false).unwrap();

    let mut default_custom_pack = state.inner.read().await.packs[0].clone();
    let mut default_rule = default_custom_pack.rules[0].clone();
    default_rule.id = "custom.default.pruned".into();
    default_rule.title = "Default Custom Watch".into();
    default_rule.locked = false;
    default_rule.mode = grdr_model::Mode::Watch;
    default_rule.enabled = true;
    default_rule.matcher = grdr_model::RuleMatch {
        action_classes: vec![grdr_model::ActionClass::NetRequest],
        target_prefixes: vec!["http://default-pruned.example/".into()],
        target_contains: Vec::new(),
        agents: Vec::new(),
    };
    default_rule.cedar = Some(grdr_core::policy::render_rule_cedar(&default_rule));
    default_custom_pack.rules.push(default_rule.clone());

    let mut beta_custom_pack = state.inner.read().await.packs[0].clone();
    let mut beta_rule = default_rule.clone();
    beta_rule.id = "custom.beta.pruned".into();
    beta_rule.title = "Beta Custom Watch".into();
    beta_rule.matcher.target_prefixes = vec!["http://beta-pruned.example/".into()];
    beta_rule.cedar = Some(grdr_core::policy::render_rule_cedar(&beta_rule));
    beta_custom_pack.rules.push(beta_rule.clone());

    {
        let mut guard = state.inner.write().await;
        guard
            .respond
            .device_orgs
            .insert("dev-beta-prune".into(), "org-beta".into());
    }

    apply_packs_to_store(
        &state,
        vec![default_custom_pack],
        None,
        PackChange::Operator {
            operators: "op-alice",
            source: grdr_model::PolicyAuditSource::Git,
            source_ref: Some("seed-default"),
            change_id: "chg-seed-default",
            operator_summary: "Seed global custom rule",
            tenant_summary: "Seed global custom rule",
            bypass: false,
        },
    )
    .await
    .unwrap();

    apply_packs_to_store(
        &state,
        vec![beta_custom_pack],
        None,
        PackChange::Console {
            org_id: "org-beta",
            actor: "alice",
            approver: Some("carol"),
            source: grdr_model::PolicyAuditSource::Api,
            source_ref: None,
            change_id: "chg-seed-beta",
            summary: "Seed org-beta custom rule",
        },
    )
    .await
    .unwrap();

    let r_default_custom = state
        .evaluate_and_record(grdr_model::DecideInput {
            session_id: Some("sess-def-custom".into()),
            device_id: Some("dev-def-prune".into()),
            device_name: Some("def-host".into()),
            agent_name: "claude-code".into(),
            action_class: grdr_model::ActionClass::NetRequest,
            control_point: None,
            target: "http://default-pruned.example/call".into(),
            summary: None,
        })
        .await
        .unwrap();
    assert_eq!(
        r_default_custom.rule_id.as_deref(),
        Some("custom.default.pruned")
    );

    let r_default_ess = state
        .evaluate_and_record(grdr_model::DecideInput {
            session_id: Some("sess-def-ess".into()),
            device_id: Some("dev-def-prune".into()),
            device_name: Some("def-host".into()),
            agent_name: "claude-code".into(),
            action_class: grdr_model::ActionClass::FileRead,
            control_point: None,
            target: "/Users/dev/.ssh/id_rsa".into(),
            summary: None,
        })
        .await
        .unwrap();
    assert_eq!(
        r_default_ess.rule_id.as_deref(),
        Some("essentials.credential-stores")
    );

    let r_beta_custom = state
        .evaluate_and_record(grdr_model::DecideInput {
            session_id: Some("sess-beta-custom".into()),
            device_id: Some("dev-beta-prune".into()),
            device_name: Some("beta-host".into()),
            agent_name: "claude-code".into(),
            action_class: grdr_model::ActionClass::NetRequest,
            control_point: None,
            target: "http://beta-pruned.example/call".into(),
            summary: None,
        })
        .await
        .unwrap();
    assert_eq!(r_beta_custom.rule_id.as_deref(), Some("custom.beta.pruned"));

    let db = rusqlite::Connection::open(dir.join("relational.sqlite3")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER test_refuse_rule_hits_insert BEFORE INSERT ON tenant_kv
          WHEN NEW.entry_key = 'rule_hits_by_org'
          BEGIN SELECT RAISE(ABORT, 'rule_hits_by_org insert failed'); END;
         CREATE TRIGGER test_refuse_rule_hits_update BEFORE UPDATE ON tenant_kv
          WHEN NEW.entry_key = 'rule_hits_by_org'
          BEGIN SELECT RAISE(ABORT, 'rule_hits_by_org update failed'); END;",
    )
    .unwrap();

    let mut beta_without_custom = state.inner.read().await.packs_for("org-beta").to_vec();
    beta_without_custom[0]
        .rules
        .retain(|r| r.id != "custom.beta.pruned");

    let failed_console = apply_packs_to_store(
        &state,
        beta_without_custom.clone(),
        None,
        PackChange::Console {
            org_id: "org-beta",
            actor: "alice",
            approver: Some("carol"),
            source: grdr_model::PolicyAuditSource::Api,
            source_ref: None,
            change_id: "chg-fail-beta",
            summary: "Fail removing beta custom rule",
        },
    )
    .await;
    assert!(failed_console.is_err());
    {
        let guard = state.inner.read().await;
        assert_eq!(
            guard
                .rule_hits_by_org
                .get("org-beta")
                .and_then(|hits| hits.get("custom.beta.pruned"))
                .map(|c| c.hits),
            Some(1),
            "console persistence failure must roll back rule_hits_by_org"
        );
    }

    let mut global_without_custom = state.inner.read().await.packs.clone();
    global_without_custom[0]
        .rules
        .retain(|r| r.id != "custom.default.pruned");

    let failed_operator = apply_packs_to_store(
        &state,
        global_without_custom.clone(),
        None,
        PackChange::Operator {
            operators: "op-alice",
            source: grdr_model::PolicyAuditSource::Git,
            source_ref: Some("fail-global"),
            change_id: "chg-fail-global",
            operator_summary: "Fail removing global custom rule",
            tenant_summary: "Fail removing global custom rule",
            bypass: false,
        },
    )
    .await;
    assert!(failed_operator.is_err());
    {
        let guard = state.inner.read().await;
        assert_eq!(
            guard
                .rule_hits_by_org
                .get(crate::auth::DEFAULT_TENANT)
                .and_then(|hits| hits.get("custom.default.pruned"))
                .map(|c| c.hits),
            Some(1),
            "operator persistence failure must roll back rule_hits_by_org"
        );
    }

    db.execute_batch(
        "DROP TRIGGER test_refuse_rule_hits_insert;
         DROP TRIGGER test_refuse_rule_hits_update;",
    )
    .unwrap();
    drop(db);

    apply_packs_to_store(
        &state,
        beta_without_custom,
        None,
        PackChange::Console {
            org_id: "org-beta",
            actor: "alice",
            approver: Some("carol"),
            source: grdr_model::PolicyAuditSource::Api,
            source_ref: None,
            change_id: "chg-prune-beta",
            summary: "Remove beta custom rule",
        },
    )
    .await
    .unwrap();

    apply_packs_to_store(
        &state,
        global_without_custom,
        None,
        PackChange::Operator {
            operators: "op-alice",
            source: grdr_model::PolicyAuditSource::Git,
            source_ref: Some("prune-global"),
            change_id: "chg-prune-global",
            operator_summary: "Remove global custom rule",
            tenant_summary: "Remove global custom rule",
            bypass: false,
        },
    )
    .await
    .unwrap();
    drop(state);

    let reopened = AppState::init(backend, false).unwrap();
    let guard = reopened.inner.read().await;
    assert!(
        guard
            .rule_hits_by_org
            .get("org-beta")
            .and_then(|hits| hits.get("custom.beta.pruned"))
            .is_none(),
        "reloading from disk must not resurrect org-beta pruned rule hits"
    );
    assert!(
        guard
            .rule_hits_by_org
            .get(crate::auth::DEFAULT_TENANT)
            .and_then(|hits| hits.get("custom.default.pruned"))
            .is_none(),
        "reloading from disk must not resurrect global pruned rule hits"
    );
    assert_eq!(
        guard
            .rule_hits_by_org
            .get(crate::auth::DEFAULT_TENANT)
            .and_then(|hits| hits.get("essentials.credential-stores"))
            .map(|c| c.hits),
        Some(1),
        "retained baseline rule hit counter must survive reload"
    );
    drop(guard);
    drop(reopened);
    std::fs::remove_dir_all(dir).unwrap();
}
