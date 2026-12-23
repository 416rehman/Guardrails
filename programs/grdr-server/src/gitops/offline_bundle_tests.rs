// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use grdr_model::{KeyPurpose, Mode, SigningKeypairExt as _};
use serde_json::{Value, json};

use super::diff::compute_effective_hash;
use super::offline_bundle::{NS_PENDING_IMPORTS, import_key, parse_org_policy_signers};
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

#[tokio::test]
async fn cross_org_bundle_is_refused_and_import_keys_do_not_collide() {
    assert_ne!(import_key("a/b", "c"), import_key("a", "b/c"));

    let a = site();
    let mut b = site();
    trust(&mut b, &a);
    let before = effective_hash(&b).await;

    let packs = a
        .state
        .inner
        .read()
        .await
        .packs_for(TENANT)
        .iter()
        .filter(|pack| !super::diff::is_reserved_base_pack(&pack.id))
        .cloned()
        .collect::<Vec<_>>();
    let tree = grdr_core::policy::export_org_bundle(
        &grdr_core::policy::OrgBundleSource {
            organisation_id: "org-2",
            revision: 1,
            packs: &packs,
        },
        &a.state.signing_key,
    )
    .expect("export org-2");
    let files = tree
        .into_iter()
        .map(|(path, bytes)| (path, String::from_utf8(bytes).expect("utf8")))
        .collect::<std::collections::BTreeMap<_, _>>();
    let (st, refused) = import(&b, &json!({ "files": files }), "idem-cross-org").await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(
        refused["details"][0]["debug"]["reason"],
        "BUNDLE_ORG_MISMATCH"
    );
    assert_eq!(effective_hash(&b).await, before);
}

#[tokio::test]
async fn stale_pending_bundle_is_refused_on_approve_after_bounce_and_newer_import() {
    let a = site();
    let mut b = site();
    trust(&mut b, &a);
    relax_to_off(&a).await;

    let rev1 = export(&a).await;
    assert_eq!(rev1["revision"], 1);
    let (st, imported1) = import(&b, &rev1, "idem-rev1").await;
    assert_eq!(st, StatusCode::OK, "{imported1}");
    assert_eq!(imported1["change"]["state"], "AWAITING_APPROVAL");
    let rev1_id = imported1["change"]["id"].as_str().expect("id").to_owned();

    // Bump b's policy hash so approving rev1 bounces back to Draft on ETAG_MISMATCH.
    add_watch_rule(&b, "org.local-bump").await;
    let (st, bounced) = send_req(
        &b.app,
        "POST",
        &format!("/v1/policy-changes/{rev1_id}:approve"),
        "human-reviewer",
        Some("idem-rev1-bounce"),
        Some(json!({})),
    )
    .await;
    assert!(!st.is_success(), "{bounced}");
    assert_eq!(bounced["details"][0]["debug"]["reason"], "ETAG_MISMATCH");

    add_watch_rule(&a, "org.rev2-watch").await;
    let rev2 = export(&a).await;
    assert_eq!(rev2["revision"], 2);
    let (st, imported2) = import(&b, &rev2, "idem-rev2").await;
    assert_eq!(st, StatusCode::OK, "{imported2}");
    let rev2_id = imported2["change"]["id"].as_str().expect("id").to_owned();
    let (st, approved2) = send_req(
        &b.app,
        "POST",
        &format!("/v1/policy-changes/{rev2_id}:approve"),
        "human-reviewer",
        Some("idem-rev2-approve"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{approved2}");
    let rev2_hash = effective_hash(&b).await;

    let (st, rechecked) = send_req(
        &b.app,
        "POST",
        &format!("/v1/policy-changes/{rev1_id}:check"),
        "human-admin",
        Some("idem-rev1-recheck"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rechecked}");

    let (st, stale) = send_req(
        &b.app,
        "POST",
        &format!("/v1/policy-changes/{rev1_id}:approve"),
        "human-reviewer",
        Some("idem-rev1-stale"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED, "{stale}");
    assert_eq!(
        stale["details"][0]["debug"]["reason"],
        "BUNDLE_REVISION_STALE"
    );
    assert_eq!(effective_hash(&b).await, rev2_hash);
}

#[tokio::test]
async fn failed_bundle_check_clears_pending_import() {
    let a = site();
    let mut b = site();
    trust(&mut b, &a);
    relax_to_off(&a).await;
    let bundle = export(&a).await;

    {
        let mut data = b.state.inner.write().await;
        let rule = data
            .org_packs_mut(TENANT)
            .iter_mut()
            .flat_map(|pack| pack.rules.iter_mut())
            .find(|r| r.id == "essentials.credential-stores")
            .expect("rule");
        rule.locked = true;
    }

    let (st, rejected) = import(&b, &bundle, "idem-locked-fail").await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{rejected}");
    assert_eq!(
        rejected["details"][0]["debug"]["reason"],
        "BUNDLE_REJECTED_BY_CHECK"
    );
    let pending = b
        .state
        .kv
        .list::<Value>(NS_PENDING_IMPORTS, "")
        .expect("list pending");
    assert!(pending.is_empty(), "orphaned pending import: {pending:?}");
}

#[tokio::test]
async fn widening_and_narrowing_imports_record_distinct_audit_kinds() {
    let a = site();
    let mut b = site();
    trust(&mut b, &a);
    add_watch_rule(&a, "org.watch-curl").await;
    let narrowing = export(&a).await;
    let (st, imported) = import(&b, &narrowing, "idem-audit-narrow").await;
    assert_eq!(st, StatusCode::OK, "{imported}");
    let narrow_kinds: Vec<String> = b
        .state
        .inner
        .read()
        .await
        .audit
        .iter()
        .map(|entry| entry.kind.clone())
        .collect();
    assert!(narrow_kinds.iter().any(|k| k == "policy.bundle.imported"));
    assert!(
        !narrow_kinds
            .iter()
            .any(|k| k == "policy.bundle.import_proposed")
    );

    let mut c = site();
    trust(&mut c, &a);
    relax_to_off(&a).await;
    let widening = export(&a).await;
    let (st, proposed) = import(&c, &widening, "idem-audit-widen").await;
    assert_eq!(st, StatusCode::OK, "{proposed}");
    assert_eq!(proposed["change"]["state"], "AWAITING_APPROVAL");
    let widen_kinds: Vec<String> = c
        .state
        .inner
        .read()
        .await
        .audit
        .iter()
        .map(|entry| entry.kind.clone())
        .collect();
    assert!(
        widen_kinds
            .iter()
            .any(|k| k == "policy.bundle.import_proposed")
    );
    assert!(!widen_kinds.iter().any(|k| k == "policy.bundle.imported"));
}

#[tokio::test]
async fn export_and_import_reject_blank_principal_before_mutating_state() {
    let exporter = site();
    let a = site();
    let mut b = site();
    trust(&mut b, &a);
    let bundle = export(&a).await;
    let files = serde_json::from_value(bundle["files"].clone()).expect("files map");
    let blank = crate::auth::AuthContext::test_console(TENANT, "   ");
    let exporter_audit_before = exporter.state.inner.read().await.audit.len();
    let importer_audit_before = b.state.inner.read().await.audit.len();

    let export_store = super::store::GitopsStore::new(&exporter.state);
    let export_err = export_store
        .export_policy_bundle(&exporter.state, &blank)
        .await
        .expect_err("blank principal export must fail");
    assert_eq!(export_err.http_status(), StatusCode::UNAUTHORIZED);
    assert!(
        exporter
            .state
            .kv
            .list::<Value>("gitops.bundle_exports", "")
            .expect("list exports")
            .is_empty()
    );
    assert_eq!(
        exporter.state.inner.read().await.audit.len(),
        exporter_audit_before
    );

    let import_store = super::store::GitopsStore::new(&b.state);
    let import_err = import_store
        .import_policy_bundle(
            &b.state,
            &blank,
            super::offline_bundle::ImportPolicyBundleRequest { files, title: None },
        )
        .await
        .expect_err("blank principal import must fail");
    assert_eq!(import_err.http_status(), StatusCode::UNAUTHORIZED);
    assert!(
        b.state
            .kv
            .list::<Value>(NS_PENDING_IMPORTS, "")
            .expect("list pending")
            .is_empty()
    );
    assert!(
        b.state
            .kv
            .list::<Value>(super::store::NS_CHANGES, "")
            .expect("list changes")
            .is_empty()
    );
    assert_eq!(
        b.state.inner.read().await.audit.len(),
        importer_audit_before
    );
}
