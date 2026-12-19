// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use grdr_model::{KeyPurpose, Mode, SigningKeypairExt as _};
use serde_json::{Value, json};

use super::diff::compute_effective_hash;
use super::offline_bundle::parse_org_policy_signers;
use super::tests::{send_req, test_security};
use crate::routes;
use crate::store::{AppState, StorageBackend};

const TENANT: &str = "org-1";
const EXPORT: &str = "/v1/policy-bundle";
const IMPORT: &str = "/v1/policy-bundle:import";
const PACK: &str = "pack-essentials-slice0";

struct Site {
    state: AppState,
    app: Router,
}

fn site() -> Site {
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    let app = routes::build_console_router_with_security(state.clone(), None, test_security());
    Site { state, app }
}

fn trust(importer: &mut Site, exporter: &Site) {
    importer.state.org_policy_signers = Arc::from(vec![
        exporter
            .state
            .signing_key
            .public_info_for(&[KeyPurpose::PolicyBundle]),
    ]);
    importer.app =
        routes::build_console_router_with_security(importer.state.clone(), None, test_security());
}

async fn change(site: &Site, id: &str, token: &str, body: Value, key: &str) -> Value {
    let (st, created) = send_req(
        &site.app,
        "POST",
        "/v1/policy-changes",
        token,
        Some(key),
        Some(body),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{created}");
    let change_id = created["change"]["id"].as_str().expect("id").to_owned();
    let (st, applied) = send_req(
        &site.app,
        "POST",
        &format!("/v1/policy-changes/{change_id}:apply"),
        token,
        Some(&format!("{key}-apply-{id}")),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{applied}");
    applied
}

async fn add_watch_rule(site: &Site, id: &str) {
    change(
        site,
        id,
        "human-admin",
        json!({
            "title": format!("Watch {id}"),
            "operations": [{
                "kind": "upsert_rule",
                "pack_id": PACK,
                "id": id,
                "title": id,
                "description": "organisation rule",
                "mode": "watch",
                "matcher": {
                    "action_classes": ["exec"],
                    "target_prefixes": [],
                    "target_contains": ["curl "],
                    "agents": []
                },
                "reason_template": "curl observed"
            }]
        }),
        &format!("idem-add-{id}"),
    )
    .await;
}

async fn relax_to_off(site: &Site) {
    let applied = change(
        site,
        "relax",
        "human-admin",
        json!({
            "title": "Relax credential stores",
            "operations": [{
                "kind": "update_rule_mode",
                "rule_id": "essentials.credential-stores",
                "mode": "off"
            }]
        }),
        "idem-relax",
    )
    .await;
    assert_eq!(applied["change"]["state"], "AWAITING_APPROVAL");
    let approve = applied["change"]["id"].as_str().expect("id");
    let (st, approved) = send_req(
        &site.app,
        "POST",
        &format!("/v1/policy-changes/{approve}:approve"),
        "human-reviewer",
        Some("idem-relax-approve"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{approved}");
}

async fn export(site: &Site) -> Value {
    let (st, bundle) = send_req(&site.app, "GET", EXPORT, "human-admin", None, None).await;
    assert_eq!(st, StatusCode::OK, "{bundle}");
    bundle
}

async fn import(site: &Site, bundle: &Value, key: &str) -> (StatusCode, Value) {
    send_req(
        &site.app,
        "POST",
        IMPORT,
        "human-admin",
        Some(key),
        Some(json!({ "files": bundle["files"] })),
    )
    .await
}

async fn effective_hash(site: &Site) -> String {
    let packs = site.state.inner.read().await.packs_for(TENANT).to_vec();
    compute_effective_hash(&packs).expect("hash")
}

async fn mode_of(site: &Site, rule: &str) -> Mode {
    site.state
        .inner
        .read()
        .await
        .packs_for(TENANT)
        .iter()
        .flat_map(|pack| &pack.rules)
        .find(|r| r.id == rule)
        .expect("rule")
        .mode
}

#[tokio::test]
async fn exported_policy_imports_on_another_server_with_the_same_effective_hash() {
    let a = site();
    let mut b = site();
    trust(&mut b, &a);
    add_watch_rule(&a, "org.watch-curl").await;
    assert_ne!(effective_hash(&a).await, effective_hash(&b).await);

    let bundle = export(&a).await;
    assert_eq!(bundle["organisationId"], TENANT);
    assert_eq!(bundle["revision"], 1);
    assert!(bundle["files"]["grdr.toml"].is_string());
    assert!(bundle["files"][format!("packs/{PACK}/pack.toml")].is_string());

    let (st, imported) = import(&b, &bundle, "idem-import-1").await;
    assert_eq!(st, StatusCode::OK, "{imported}");
    assert_eq!(imported["change"]["state"], "ROLLING_OUT");
    assert_eq!(imported["effectiveHash"], bundle["effectiveHash"]);
    assert_eq!(effective_hash(&b).await, effective_hash(&a).await);
}

#[tokio::test]
async fn a_bundle_with_one_altered_rule_file_is_refused() {
    let a = site();
    let mut b = site();
    trust(&mut b, &a);
    add_watch_rule(&a, "org.watch-curl").await;
    let before = effective_hash(&b).await;

    let mut bundle = export(&a).await;
    let pack_toml = format!("packs/{PACK}/pack.toml");
    let altered = bundle["files"][&pack_toml]
        .as_str()
        .expect("pack file")
        .replace("curl observed", "curl allowed");
    bundle["files"][&pack_toml] = json!(altered);

    let (st, refused) = import(&b, &bundle, "idem-import-altered").await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(
        refused["details"][0]["debug"]["reason"],
        "BUNDLE_INTEGRITY_FAILED"
    );
    assert_eq!(effective_hash(&b).await, before);
}

#[tokio::test]
async fn a_widening_bundle_waits_for_approval_on_the_importing_server() {
    let a = site();
    let mut b = site();
    trust(&mut b, &a);
    relax_to_off(&a).await;
    let enforced_before = mode_of(&b, "essentials.credential-stores").await;
    assert_ne!(enforced_before, Mode::Off);

    let bundle = export(&a).await;
    let (st, imported) = import(&b, &bundle, "idem-import-widening").await;
    assert_eq!(st, StatusCode::OK, "{imported}");
    assert_eq!(imported["change"]["state"], "AWAITING_APPROVAL");
    assert_eq!(imported["change"]["diff"]["isWidening"], true);
    assert_eq!(
        mode_of(&b, "essentials.credential-stores").await,
        enforced_before
    );

    let change_id = imported["change"]["id"].as_str().expect("id");
    let (st, approved) = send_req(
        &b.app,
        "POST",
        &format!("/v1/policy-changes/{change_id}:approve"),
        "human-reviewer",
        Some("idem-import-approve"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{approved}");
    assert_eq!(approved["change"]["state"], "APPLIED");
    assert_eq!(mode_of(&b, "essentials.credential-stores").await, Mode::Off);
    assert_eq!(effective_hash(&b).await, effective_hash(&a).await);
}

#[tokio::test]
async fn the_importing_server_removes_packs_the_bundle_lacks_as_a_widening_change() {
    let a = site();
    let mut b = site();
    trust(&mut b, &a);
    let bundle = export(&a).await;
    add_watch_rule(&b, "org.local-only").await;

    let (st, imported) = import(&b, &bundle, "idem-import-removal").await;
    assert_eq!(st, StatusCode::OK, "{imported}");
    let entries = imported["change"]["diff"]["entries"]
        .as_array()
        .expect("entries");
    assert!(
        entries
            .iter()
            .any(|e| e["ruleId"] == "org.local-only" && e["changeKind"] == "delete_rule"),
        "{entries:?}"
    );
}

#[tokio::test]
async fn a_key_the_server_does_not_trust_cannot_import() {
    let a = site();
    let mut b = site();
    let bundle = export(&a).await;

    let (st, none) = import(&b, &bundle, "idem-import-no-signer").await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED, "{none}");
    assert_eq!(
        none["details"][0]["debug"]["reason"],
        "NO_TRUSTED_ORG_SIGNER"
    );

    let stranger = site();
    trust(&mut b, &stranger);
    let (st, wrong) = import(&b, &bundle, "idem-import-wrong-signer").await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{wrong}");
    assert_eq!(
        wrong["details"][0]["debug"]["reason"],
        "UNTRUSTED_BUNDLE_SIGNATURE"
    );
}

#[tokio::test]
async fn the_same_revision_cannot_be_imported_twice() {
    let a = site();
    let mut b = site();
    trust(&mut b, &a);
    add_watch_rule(&a, "org.watch-curl").await;
    let bundle = export(&a).await;

    let (st, first) = import(&b, &bundle, "idem-import-first").await;
    assert_eq!(st, StatusCode::OK, "{first}");
    let (st, replay) = import(&b, &bundle, "idem-import-replay").await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED, "{replay}");
    assert_eq!(
        replay["details"][0]["debug"]["reason"],
        "BUNDLE_REVISION_STALE"
    );
}

#[tokio::test]
async fn the_export_revision_rises_only_when_the_policy_changes() {
    let a = site();
    let first = export(&a).await;
    assert_eq!(export(&a).await["revision"], first["revision"]);
    assert_eq!(export(&a).await["files"], first["files"]);

    add_watch_rule(&a, "org.watch-curl").await;
    let next = export(&a).await;
    assert_eq!(
        next["revision"],
        json!(first["revision"].as_u64().expect("rev") + 1)
    );
    assert_ne!(next["effectiveHash"], first["effectiveHash"]);
}

#[tokio::test]
async fn an_agent_session_cannot_export_or_import_a_bundle() {
    let a = site();
    let (st, _) = send_req(&a.app, "GET", EXPORT, "agent-tok", None, None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = send_req(
        &a.app,
        "POST",
        IMPORT,
        "agent-tok",
        Some("idem-agent-import"),
        Some(json!({ "files": {} })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[test]
fn trusted_signers_are_pinned_for_the_policy_bundle_purpose() {
    let key = grdr_crypto::SigningKeypair::from_seed([3; 32]);
    let spec = key
        .public_info_for(&[KeyPurpose::PolicyBundle])
        .pinned_spec();
    let parsed = parse_org_policy_signers(&[spec]).expect("pinned");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].key_id, key.key_id());

    let wrong_purpose = key.public_info_for(&[KeyPurpose::Receipt]).pinned_spec();
    assert!(parse_org_policy_signers(&[wrong_purpose]).is_err());
    assert!(parse_org_policy_signers(&["not a pin".into()]).is_err());
}
