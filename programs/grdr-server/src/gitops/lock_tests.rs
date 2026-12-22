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
    bundle.repo_url = "https://git.example/security-policy".into();
    bundle.commit = "c0ffee".into();
    bundle.source_ref = "main".into();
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
    for operator_field in ["repoUrl", "commit", "sourceRef"] {
        assert_eq!(
            exported[operator_field], "",
            "the console export leaked operator field `{operator_field}`"
        );
    }

    // The server signs its own export, but the server key is not a configured signer.
    let mut server_signed = exported.clone();
    server_signed["repoUrl"] = json!("https://git.example/security-policy");
    server_signed["commit"] = json!("c0ffee");
    let (st_self, self_signed) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:reconcile",
        "op-alice",
        Some("idem-r1"),
        Some(json!({ "bundle": server_signed })),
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

    let mut unsigned_pack = ci_signed(&exported, 1);
    unsigned_pack["packs"][0]["signature"] = json!(null);
    let (st_unsigned, unsigned) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:reconcile",
        "op-alice",
        Some("idem-r3-unsigned"),
        Some(json!({ "bundle": unsigned_pack })),
    )
    .await;
    assert_eq!(st_unsigned, StatusCode::FORBIDDEN);
    assert_eq!(reason(&unsigned), "UNTRUSTED_BUNDLE_SIGNATURE");

    let mut tampered = ci_signed(&exported, 1);
    tampered["effectiveHash"] = json!("0".repeat(64));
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
                .audit
                .iter()
                .any(|a| a.summary.contains("git.example") || a.summary.contains("c0ffee")),
            "the tenant audit never names the operator's repository or commit"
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
    let keyless_token = "operator-keyless-token-from-file";
    let hex = |t: &str| grdr_crypto::encode_lower_hex(&grdr_crypto::sha256_digest(t.as_bytes()));
    let raw = json!({
        "schema": "grdr.principals.v1alpha1",
        "principals": [
            {
                "id": "op-file",
                "tenant": "operator-realm",
                "plane": "operator",
                "roles": ["gitops-operator"],
                "token_sha256": hex(token),
                "step_up_public_key": operator_key("op-file").public_key_b64(),
            },
            {
                "id": "op-reader",
                "tenant": "operator-realm",
                "plane": "operator",
                "roles": ["platform-observer"],
                "token_sha256": hex(read_only_token),
            },
            {
                "id": "op-keyless",
                "tenant": "operator-realm",
                "plane": "operator",
                "roles": ["gitops-operator"],
                "token_sha256": hex(keyless_token),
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

    for (who, caller) in [
        ("read-only operator", read_only_token),
        ("built-in operator", "built-in-operator"),
    ] {
        let (status, _) = send_req(
            &op_app,
            "PUT",
            "/v1/gitops-binding",
            caller,
            Some(&format!("idem-{caller}")),
            Some(body.clone()),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "the {who} does not hold gitops.manage"
        );
    }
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
    let (st_keyless, pending) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:change",
        keyless_token,
        Some("idem-keyless"),
        Some(json!({ "reason": "rotate", "binding": { "source": "none" } })),
    )
    .await;
    assert_eq!(st_keyless, StatusCode::OK, "{pending}");
    let op_id = pending["operation"]["id"].as_str().unwrap();
    let (st_chal, chal_body) = send_req(
        &op_app,
        "POST",
        &format!("/v1/gitops-operations/{op_id}:challenge"),
        keyless_token,
        Some("idem-keyless-chal"),
        Some(json!({})),
    )
    .await;
    assert_eq!(
        st_chal,
        StatusCode::PRECONDITION_FAILED,
        "an operator without an approval key cannot challenge a lock operation: {chal_body}"
    );
    assert_eq!(reason(&chal_body), "STEP_UP_KEY_NOT_REGISTERED");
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

    let ledger = state.operator_audit_entries().unwrap();
    for expected_kind in [
        "policy.gitops.binding.created",
        "policy.gitops.applied",
        "policy.gitops.operation.requested",
        "policy.gitops.operation.challenge_issued",
        "policy.gitops.operation.attested",
        "policy.gitops.binding.changed",
        "policy.gitops.operation.applied",
    ] {
        let matching: Vec<_> = ledger.iter().filter(|e| e.kind == expected_kind).collect();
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
        .iter()
        .filter(|e| e.kind == "policy.gitops.operation.challenge_issued")
        .collect();
    assert_eq!(challenge_entries.len(), 2);
    assert!(
        !ledger.iter().any(|e| e.kind == "operator.action.confirmed"),
        "operator gitops mutations should attach confirmation evidence directly without fallback duplicates"
    );
}

#[tokio::test]
async fn an_operation_left_applying_past_its_window_is_settled_as_outcome_unrecorded() {
    use super::store::NS_OPERATIONS;
    use super::types::{GitopsOperation, GitopsOperationState};
    use crate::store::kv::Expect;

    let (state, _app, op_app) = bound_apps().await;
    let (st, requested) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:edit-anyway",
        "op-alice",
        Some(&idem("stuck")),
        Some(json!({
            "reason": "emergency break-glass",
            "operations": [{
                "kind": "update_rule_mode",
                "rule_id": "essentials.credential-stores",
                "mode": "watch"
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{requested}");
    let op_id = requested["operation"]["id"].as_str().unwrap().to_owned();
    let stored = state
        .operator_kv
        .get::<GitopsOperation>(NS_OPERATIONS, &op_id)
        .unwrap()
        .unwrap();
    let mut stuck = stored.value;
    stuck.state = GitopsOperationState::Applying;
    stuck.created_unix = 0;
    state
        .operator_kv
        .put(
            NS_OPERATIONS,
            &op_id,
            Expect::Version(stored.version),
            &stuck,
        )
        .unwrap();

    let (st, refused) = send_req(
        &op_app,
        "POST",
        &format!("/v1/gitops-operations/{op_id}:challenge"),
        "op-alice",
        Some(&idem("late")),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);
    assert_eq!(reason(&refused), "GITOPS_OPERATION_NOT_PENDING");
    let settled = state
        .operator_kv
        .get::<GitopsOperation>(NS_OPERATIONS, &op_id)
        .unwrap()
        .unwrap()
        .value;
    assert_eq!(settled.state, GitopsOperationState::OutcomeUnrecorded);
    assert!(
        state
            .operator_audit_entries()
            .unwrap()
            .iter()
            .any(|e| e.kind == "policy.gitops.operation.settled_stale"
                && e.target == op_id
                && e.actor == "server")
    );
}

#[tokio::test]
async fn an_operation_whose_apply_fails_after_both_proofs_is_audited_expired() {
    use super::store::{BINDING_KEY, NS_BINDING, NS_OPERATIONS};
    use super::types::{GitopsOperation, GitopsOperationState};

    let (state, _app, op_app) = bound_apps().await;
    let (st, requested) = send_req(
        &op_app,
        "POST",
        "/v1/gitops-binding:edit-anyway",
        "op-alice",
        Some(&idem("fails")),
        Some(json!({
            "reason": "emergency break-glass",
            "operations": [{
                "kind": "update_rule_mode",
                "rule_id": "essentials.credential-stores",
                "mode": "watch"
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{requested}");
    let op_id = requested["operation"]["id"].as_str().unwrap().to_owned();
    let hash = requested["operation"]["diffHash"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st_alice, _) = prove(&op_app, "op-alice", "op-alice", &op_id, &hash).await;
    assert_eq!(st_alice, StatusCode::OK);
    state.operator_kv.delete(NS_BINDING, BINDING_KEY).unwrap();

    let (st_bob, failed) = prove(&op_app, "op-bob", "op-bob", &op_id, &hash).await;
    assert_eq!(st_bob, StatusCode::PRECONDITION_FAILED, "{failed}");
    assert_eq!(reason(&failed), "GITOPS_NOT_LOCKED");
    let stored = state
        .operator_kv
        .get::<GitopsOperation>(NS_OPERATIONS, &op_id)
        .unwrap()
        .unwrap()
        .value;
    assert_eq!(stored.state, GitopsOperationState::Expired);
    let history = state.operator_audit_entries().unwrap();
    let outcome = history
        .iter()
        .find(|e| e.target == op_id && e.kind.starts_with("policy.gitops.operation."))
        .expect("the newest entry for the operation");
    assert_eq!(outcome.kind, "policy.gitops.operation.expired");
}

async fn request_edit_anyway(op_app: &Router, label: &str) -> (String, String) {
    let (st, requested) = send_req(
        op_app,
        "POST",
        "/v1/gitops-binding:edit-anyway",
        "op-alice",
        Some(&idem(label)),
        Some(json!({
            "reason": "emergency break-glass",
            "operations": [{
                "kind": "update_rule_mode",
                "rule_id": "essentials.credential-stores",
                "mode": "watch"
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{requested}");
    let op_id = requested["operation"]["id"].as_str().unwrap().to_owned();
    let hash = requested["operation"]["diffHash"]
        .as_str()
        .unwrap()
        .to_owned();
    (op_id, hash)
}

#[tokio::test]
async fn the_sweep_settles_an_operation_left_applying_that_nobody_loads_again() {
    use super::store::{GitopsStore, NS_OPERATIONS};
    use super::types::{GitopsOperation, GitopsOperationState};
    use crate::store::kv::Expect;

    let (state, _app, op_app) = bound_apps().await;
    let (stuck_id, _) = request_edit_anyway(&op_app, "swept").await;
    let (open_id, _) = request_edit_anyway(&op_app, "open").await;
    let stored = state
        .operator_kv
        .get::<GitopsOperation>(NS_OPERATIONS, &stuck_id)
        .unwrap()
        .unwrap();
    let mut stuck = stored.value;
    stuck.state = GitopsOperationState::Applying;
    stuck.created_unix = 0;
    state
        .operator_kv
        .put(
            NS_OPERATIONS,
            &stuck_id,
            Expect::Version(stored.version),
            &stuck,
        )
        .unwrap();

    let settled = GitopsStore::new(&state)
        .settle_stuck_operations(&state)
        .await
        .unwrap();
    assert_eq!(settled, 1);
    let state_of = |id: &str| {
        state
            .operator_kv
            .get::<GitopsOperation>(NS_OPERATIONS, id)
            .unwrap()
            .unwrap()
            .value
            .state
    };
    assert_eq!(state_of(&stuck_id), GitopsOperationState::OutcomeUnrecorded);
    assert_eq!(
        state_of(&open_id),
        GitopsOperationState::AwaitingAttestations,
        "an operation still inside its window is left alone"
    );
    assert!(
        state
            .operator_audit_entries()
            .unwrap()
            .iter()
            .any(|e| e.kind == "policy.gitops.operation.settled_stale"
                && e.target == stuck_id
                && e.actor == "server")
    );
}

#[tokio::test]
async fn an_edit_whose_binding_update_fails_after_the_packs_changed_is_audited_applied() {
    use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};

    use super::store::{BINDING_KEY, GitopsStore, NS_BINDING, NS_OPERATIONS};
    use super::types::{AttestRequest, GitopsOperation, GitopsOperationState};

    let (state, _app, op_app) = bound_apps().await;
    let before = compute_effective_hash(&state.inner.read().await.packs).unwrap();
    let (op_id, hash) = request_edit_anyway(&op_app, "binding-gone").await;
    let (st_alice, _) = prove(&op_app, "op-alice", "op-alice", &op_id, &hash).await;
    assert_eq!(st_alice, StatusCode::OK);
    let (st, issued) = send_req(
        &op_app,
        "POST",
        &format!("/v1/gitops-operations/{op_id}:challenge"),
        "op-bob",
        Some(&idem("challenge")),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{issued}");
    let nonce = issued["challenge"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let bob = operator_key("op-bob");
    let proof = bob.sign_bytes(
        ATTEST_DOMAIN,
        format!("{op_id}|{hash}|{nonce}|op-bob").as_bytes(),
    );
    let auth = AuthContext {
        principal_id: "op-bob".into(),
        tenant_id: "operator-realm".into(),
        plane: AuthPlane::Operator,
        kind: PrincipalKind::ServiceAccount,
        roles: vec!["gitops-operator".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::StepUpVerified,
    };

    // Holding a read of the tenant state lets the apply read the packs and the binding, then
    // stops it where it waits to write the packs.
    let held = state.inner.read().await;
    let attest = {
        let (state, op_id) = (state.clone(), op_id.clone());
        let public_key = bob.public_key_b64();
        tokio::spawn(async move {
            GitopsStore::new(&state)
                .attest(
                    &state,
                    &auth,
                    Some(&public_key),
                    &op_id,
                    AttestRequest {
                        diff_hash: hash,
                        challenge: nonce,
                        proof,
                    },
                    None,
                )
                .await
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while state.inner.try_read().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the apply waits to write the packs");
    state.operator_kv.delete(NS_BINDING, BINDING_KEY).unwrap();
    drop(held);

    assert!(
        attest.await.unwrap().is_err(),
        "the caller sees the failure"
    );
    assert_ne!(
        compute_effective_hash(&state.inner.read().await.packs).unwrap(),
        before,
        "the policy packs did change"
    );
    let stored = state
        .operator_kv
        .get::<GitopsOperation>(NS_OPERATIONS, &op_id)
        .unwrap()
        .unwrap()
        .value;
    assert_eq!(stored.state, GitopsOperationState::Applied);
    let history = state.operator_audit_entries().unwrap();
    let outcome = history
        .iter()
        .find(|e| e.target == op_id && e.kind.starts_with("policy.gitops.operation."))
        .expect("the newest entry for the operation");
    assert_eq!(outcome.kind, "policy.gitops.operation.applied");
}

#[tokio::test]
async fn settle_operation_after_applied_records_outcome_not_recorded_instead_of_abort() {
    use super::store::{GitopsStore, NS_OPERATIONS};
    use super::types::{GitopsOperation, GitopsOperationState};
    use crate::store::kv::Expect;

    let (state, _app, op_app) = bound_apps().await;
    let (op_id, _) = request_edit_anyway(&op_app, "settle-cas-fail").await;
    let stored = state
        .operator_kv
        .get::<GitopsOperation>(NS_OPERATIONS, &op_id)
        .unwrap()
        .unwrap();
    let mut in_flight = stored.value;
    in_flight.state = GitopsOperationState::Applying;
    in_flight.created_unix = 0;
    let current_ver = state
        .operator_kv
        .put(
            NS_OPERATIONS,
            &op_id,
            Expect::Version(stored.version),
            &in_flight,
        )
        .unwrap();

    // Another write moves the KV version past `stale_applied.version`, forcing `settle_operation`
    // to fail its CAS put after the policy change took effect.
    state
        .operator_kv
        .put(
            NS_OPERATIONS,
            &op_id,
            Expect::Version(current_ver),
            &in_flight,
        )
        .unwrap();

    let mut stale_applied = in_flight;
    stale_applied.version = stored.version;
    stale_applied.state = GitopsOperationState::Applied;
    GitopsStore::new(&state)
        .settle_operation(
            &state,
            "op-bob",
            &mut stale_applied,
            "policy.gitops.operation.applied",
            "Applied a two-operator GitOps change; the GitOps binding could not record it",
        )
        .await;

    let entries = state.operator_audit_entries().unwrap();
    assert!(
        !entries.iter().any(|e| e.kind == "operator.change.aborted"),
        "a change that took effect never writes a generic abort entry"
    );
    let not_recorded = entries
        .iter()
        .find(|e| e.kind == "policy.gitops.operation.outcome_not_recorded" && e.target == op_id)
        .expect("outcome_not_recorded entry recorded");
    assert!(not_recorded.summary.contains("took effect"));
    assert_eq!(not_recorded.actor, crate::store::SERVER_ACTOR);

    let settled = GitopsStore::new(&state)
        .settle_stuck_operations(&state)
        .await
        .unwrap();
    assert_eq!(settled, 1);
    let final_op = state
        .operator_kv
        .get::<GitopsOperation>(NS_OPERATIONS, &op_id)
        .unwrap()
        .unwrap()
        .value;
    assert_eq!(final_op.state, GitopsOperationState::OutcomeUnrecorded);
}

#[tokio::test]
async fn the_sweep_continues_past_a_failing_operation_to_settle_the_rest() {
    use super::store::{GitopsStore, NS_OPERATIONS};
    use super::types::{GitopsOperation, GitopsOperationState};
    use crate::store::kv::Expect;

    let (state, _app, op_app) = bound_apps().await;
    let (op_a, _) = request_edit_anyway(&op_app, "stuck-a").await;
    let (op_b, _) = request_edit_anyway(&op_app, "stuck-b").await;
    for id in [&op_a, &op_b] {
        let stored = state
            .operator_kv
            .get::<GitopsOperation>(NS_OPERATIONS, id)
            .unwrap()
            .unwrap();
        let mut stuck = stored.value;
        stuck.state = GitopsOperationState::Applying;
        stuck.created_unix = 0;
        state
            .operator_kv
            .put(NS_OPERATIONS, id, Expect::Version(stored.version), &stuck)
            .unwrap();
    }

    let store = GitopsStore::new(&state);
    let stuck = store
        .stuck_operations(jiff::Timestamp::now().as_second())
        .unwrap();
    assert_eq!(stuck.len(), 2);

    // Bump the first listed operation so its CAS check fails during the sweep.
    let first_id = stuck[0].id.clone();
    let second_id = stuck[1].id.clone();
    let first_stored = state
        .operator_kv
        .get::<GitopsOperation>(NS_OPERATIONS, &first_id)
        .unwrap()
        .unwrap();
    state
        .operator_kv
        .put(
            NS_OPERATIONS,
            &first_id,
            Expect::Version(first_stored.version),
            &first_stored.value,
        )
        .unwrap();

    let settled = store.settle_all_stuck(&state, stuck).await;
    assert_eq!(settled, 1);
    let state_of = |id: &str| {
        state
            .operator_kv
            .get::<GitopsOperation>(NS_OPERATIONS, id)
            .unwrap()
            .unwrap()
            .value
            .state
    };
    assert_eq!(state_of(&first_id), GitopsOperationState::Applying);
    assert_eq!(
        state_of(&second_id),
        GitopsOperationState::OutcomeUnrecorded
    );
}

#[tokio::test]
async fn the_sweep_skips_settlement_while_standing_by() {
    use std::sync::{Arc, Mutex};
    use tracing::instrument::WithSubscriber as _;

    use super::store::{GitopsStore, NS_OPERATIONS};
    use super::types::{GitopsOperation, GitopsOperationState};
    use crate::store::kv::Expect;

    #[derive(Clone, Default)]
    struct LogBuf(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let dir = std::env::temp_dir().join(format!("grdr-sweep-standby-{}", Uuid::now_v7()));
    let state = AppState::init(StorageBackend::Disk(dir.clone()), true).unwrap();
    let (_app, op_app) = both_apps(state.clone());
    let (st, _) = send_req(
        &op_app,
        "PUT",
        "/v1/gitops-binding",
        "op-alice",
        Some("idem-bind"),
        Some(git_binding_body()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (op_id, _) = request_edit_anyway(&op_app, "standby-skip").await;
    let stored = state
        .operator_kv
        .get::<GitopsOperation>(NS_OPERATIONS, &op_id)
        .unwrap()
        .unwrap();
    let mut stuck = stored.value;
    stuck.state = GitopsOperationState::Applying;
    stuck.created_unix = 0;
    state
        .operator_kv
        .put(
            NS_OPERATIONS,
            &op_id,
            Expect::Version(stored.version),
            &stuck,
        )
        .unwrap();
    let audits_before = state.operator_audit_entries().unwrap().len();

    assert!(state.holds_store_writer());
    state.release_store_writer();
    assert!(!state.holds_store_writer());

    let logs = LogBuf::default();
    let capture = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || capture.clone())
        .finish();
    let store = GitopsStore::new(&state);
    super::lock_sweep::sweep_stuck_operations_tick(&store, &state)
        .with_subscriber(subscriber)
        .await;

    let logged = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    assert!(
        !logged.contains("GRDR-STORE-0005") && !logged.contains("sweep failed"),
        "standby skips settlement without attempting writes: {logged}"
    );
    let stored_after = state
        .operator_kv
        .get::<GitopsOperation>(NS_OPERATIONS, &op_id)
        .unwrap()
        .unwrap()
        .value;
    assert_eq!(stored_after.state, GitopsOperationState::Applying);
    assert_eq!(state.operator_audit_entries().unwrap().len(), audits_before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rejected_attestation_does_not_mask_outcome_or_miss_concurrent_cleanup() {
    use super::store::{GitopsStore, NS_OPERATIONS};
    use super::types::{GitopsOperation, IssuedChallenge};
    use crate::store::kv::Expect;

    let (state, _app, op_app) = bound_apps().await;
    let (op_id, hash) = request_edit_anyway(&op_app, "reject-cleanup").await;

    let (st_c, issued) = send_req(
        &op_app,
        "POST",
        &format!("/v1/gitops-operations/{op_id}:challenge"),
        "op-bob",
        Some(&idem("c-fail")),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_c, StatusCode::OK, "{issued}");
    let nonce = issued["challenge"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let forged = operator_key("op-carol").sign_bytes(
        ATTEST_DOMAIN,
        format!("{op_id}|{hash}|{nonce}|op-bob").as_bytes(),
    );

    state.operator_kv.fail_writes_in(Some(NS_OPERATIONS));
    let (st_rej, rej) = send_req(
        &op_app,
        "POST",
        &format!("/v1/gitops-operations/{op_id}:attest"),
        "op-bob",
        Some(&idem("a-fail")),
        Some(json!({ "diffHash": hash, "challenge": nonce, "proof": forged })),
    )
    .await;
    state.operator_kv.fail_writes_in(None);
    assert_eq!(st_rej, StatusCode::PRECONDITION_FAILED, "{rej}");
    assert_eq!(reason(&rej), "ATTESTATION_REJECTED");
    assert!(
        state
            .operator_audit_entries()
            .unwrap()
            .iter()
            .any(|e| e.kind == "policy.gitops.operation.attestation_rejected" && e.target == op_id)
    );

    // Concurrent challenge updates bump the operation version; retry removes only the rejected
    // challenge while preserving the newer challenge for another operator.
    let stale = state
        .operator_kv
        .get::<GitopsOperation>(NS_OPERATIONS, &op_id)
        .unwrap()
        .unwrap();
    let bob_issued = stale
        .value
        .challenges
        .iter()
        .find(|c| c.principal_id == "op-bob")
        .cloned()
        .expect("transient failure left op-bob challenge unconsumed");
    let mut updated_stale = stale.value.clone();
    updated_stale
        .challenges
        .retain(|c| c.principal_id != "op-bob");

    let mut concurrent = stale.value;
    concurrent.challenges.push(IssuedChallenge {
        principal_id: "op-alice".into(),
        nonce: "alice-concurrent-nonce".into(),
        expires_unix: bob_issued.expires_unix,
    });
    state
        .operator_kv
        .put(
            NS_OPERATIONS,
            &op_id,
            Expect::Version(stale.version),
            &concurrent,
        )
        .unwrap();

    GitopsStore::new(&state).consume_rejected_challenge(
        &op_id,
        stale.version,
        &updated_stale,
        &bob_issued,
        state.limits.server.operator.cas_attempts,
    );

    let after = state
        .operator_kv
        .get::<GitopsOperation>(NS_OPERATIONS, &op_id)
        .unwrap()
        .unwrap()
        .value;
    assert!(!after.challenges.iter().any(|c| c.principal_id == "op-bob"));
    assert!(
        after
            .challenges
            .iter()
            .any(|c| c.principal_id == "op-alice" && c.nonce == "alice-concurrent-nonce")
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
        .evaluate_and_record(
            grdr_model::DecideInput {
                session_id: Some("sess-beta-ops".into()),
                device_id: Some("dev-beta-ops".into()),
                device_name: Some("beta-host".into()),
                agent_name: "claude-code".into(),
                action_class: grdr_model::ActionClass::FileRead,
                control_point: None,
                target: "/Users/beta/.ssh/id_rsa".into(),
                summary: None,
            },
            "alice",
        )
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

fn open_disk_org(dir: &std::path::Path, id: &str, owner: &str) -> AppState {
    let org_dir = crate::store::organisation::OrganisationDirectory::open_embedded(None).unwrap();
    let mut record = crate::store::organisation::Organisation::new(
        id,
        crate::store::organisation::OwnerOfRecord::Customer,
        owner.into(),
    )
    .unwrap();
    record.id = grdr_ports::OrgId::new(id).unwrap();
    org_dir.insert_initial(&record).unwrap();
    AppState::open_organisation(
        StorageBackend::Disk(dir.to_path_buf()),
        record,
        std::sync::Arc::new(org_dir),
        false,
    )
    .unwrap()
}

#[tokio::test]
async fn apply_packs_to_store_persists_pruned_rule_hits_and_rolls_back_on_failure() {
    let dir = std::env::temp_dir().join(format!("grdr-apply-rule-hits-{}", Uuid::now_v7()));
    let beta_dir =
        std::env::temp_dir().join(format!("grdr-apply-rule-hits-beta-{}", Uuid::now_v7()));
    let backend = StorageBackend::Disk(dir.clone());
    let state = AppState::init(backend.clone(), false).unwrap();
    let beta_state = open_disk_org(&beta_dir, "org-beta", "alice");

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

    let mut beta_custom_pack = beta_state.inner.read().await.packs[0].clone();
    let mut beta_rule = default_rule.clone();
    beta_rule.id = "custom.beta.pruned".into();
    beta_rule.title = "Beta Custom Watch".into();
    beta_rule.matcher.target_prefixes = vec!["http://beta-pruned.example/".into()];
    beta_rule.cedar = Some(grdr_core::policy::render_rule_cedar(&beta_rule));
    beta_custom_pack.rules.push(beta_rule.clone());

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
        &beta_state,
        vec![beta_custom_pack],
        None,
        PackChange::Console {
            org_id: "org-beta",
            actor: "alice",
            author: "alice",
            author_sponsor: None,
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
        .evaluate_and_record(
            grdr_model::DecideInput {
                session_id: Some("sess-def-custom".into()),
                device_id: Some("dev-def-prune".into()),
                device_name: Some("def-host".into()),
                agent_name: "claude-code".into(),
                action_class: grdr_model::ActionClass::NetRequest,
                control_point: None,
                target: "http://default-pruned.example/call".into(),
                summary: None,
            },
            "alice",
        )
        .await
        .unwrap();
    assert_eq!(
        r_default_custom.rule_id.as_deref(),
        Some("custom.default.pruned")
    );

    let r_default_ess = state
        .evaluate_and_record(
            grdr_model::DecideInput {
                session_id: Some("sess-def-ess".into()),
                device_id: Some("dev-def-prune".into()),
                device_name: Some("def-host".into()),
                agent_name: "claude-code".into(),
                action_class: grdr_model::ActionClass::FileRead,
                control_point: None,
                target: "/Users/dev/.ssh/id_rsa".into(),
                summary: None,
            },
            "alice",
        )
        .await
        .unwrap();
    assert_eq!(
        r_default_ess.rule_id.as_deref(),
        Some("essentials.credential-stores")
    );

    let r_beta_custom = beta_state
        .evaluate_and_record(
            grdr_model::DecideInput {
                session_id: Some("sess-beta-custom".into()),
                device_id: Some("dev-beta-prune".into()),
                device_name: Some("beta-host".into()),
                agent_name: "claude-code".into(),
                action_class: grdr_model::ActionClass::NetRequest,
                control_point: None,
                target: "http://beta-pruned.example/call".into(),
                summary: None,
            },
            "alice",
        )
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

    let beta_db = rusqlite::Connection::open(beta_dir.join("relational.sqlite3")).unwrap();
    beta_db
        .execute_batch(
            "CREATE TRIGGER test_refuse_rule_hits_insert BEFORE INSERT ON tenant_kv
              WHEN NEW.entry_key = 'rule_hits_by_org'
              BEGIN SELECT RAISE(ABORT, 'rule_hits_by_org insert failed'); END;
             CREATE TRIGGER test_refuse_rule_hits_update BEFORE UPDATE ON tenant_kv
              WHEN NEW.entry_key = 'rule_hits_by_org'
              BEGIN SELECT RAISE(ABORT, 'rule_hits_by_org update failed'); END;",
        )
        .unwrap();

    let mut beta_without_custom = beta_state.inner.read().await.packs_for("org-beta").to_vec();
    beta_without_custom[0]
        .rules
        .retain(|r| r.id != "custom.beta.pruned");

    let failed_console = apply_packs_to_store(
        &beta_state,
        beta_without_custom.clone(),
        None,
        PackChange::Console {
            org_id: "org-beta",
            actor: "alice",
            author: "alice",
            author_sponsor: None,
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
        let guard = beta_state.inner.read().await;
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
                .get(state.org_id().as_str())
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
    beta_db
        .execute_batch(
            "DROP TRIGGER test_refuse_rule_hits_insert;
             DROP TRIGGER test_refuse_rule_hits_update;",
        )
        .unwrap();
    drop(beta_db);

    apply_packs_to_store(
        &beta_state,
        beta_without_custom,
        None,
        PackChange::Console {
            org_id: "org-beta",
            actor: "alice",
            author: "alice",
            author_sponsor: None,
            approver: Some("carol"),
            source: grdr_model::PolicyAuditSource::Api,
            source_ref: None,
            change_id: "chg-prune-beta",
            summary: "Remove beta custom rule",
        },
    )
    .await
    .unwrap();
    drop(beta_state);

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
    let reopened_beta = open_disk_org(&beta_dir, "org-beta", "alice");
    {
        let beta_guard = reopened_beta.inner.read().await;
        assert!(
            beta_guard
                .rule_hits_by_org
                .get("org-beta")
                .and_then(|hits| hits.get("custom.beta.pruned"))
                .is_none(),
            "reloading from disk must not resurrect org-beta pruned rule hits"
        );
    }
    let guard = reopened.inner.read().await;
    assert!(
        guard
            .rule_hits_by_org
            .get(reopened.org_id().as_str())
            .and_then(|hits| hits.get("custom.default.pruned"))
            .is_none(),
        "reloading from disk must not resurrect global pruned rule hits"
    );
    assert_eq!(
        guard
            .rule_hits_by_org
            .get(reopened.org_id().as_str())
            .and_then(|hits| hits.get("essentials.credential-stores"))
            .map(|c| c.hits),
        Some(1),
        "retained baseline rule hit counter must survive reload"
    );
    drop(guard);
    drop(reopened);
    drop(reopened_beta);
    std::fs::remove_dir_all(dir).unwrap();
    std::fs::remove_dir_all(beta_dir).unwrap();
}
