// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::PathBuf;

use axum::Router;
use axum::http::StatusCode;
use grdr_core::audit::{AuditChainRecordInput, merkle_root_hex, verify_audit_chain};
use grdr_core::policy::essentials_pack;
use grdr_model::error::CODE_STORE_CORRUPT;
use grdr_model::proto_conv::receipt_to_proto;
use grdr_model::{
    ActionClass, CreateRuleInput, DecideInput, DeviceCheckinResponse, FindingClass, Mode,
    RuleMatch, SignatureStatus, SigningKeypairExt as _, verify_pack, verify_receipt,
};
use grdr_wire::checkin_reply::decode_checkin_reply;
use grdr_wire::device_request::{CHECKIN_PATH, INGEST_PATH};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::device_auth_tests::{TestEndpoint, post};

use super::persistence::KV_NAMESPACE_STATE;
use super::{AppState, StorageBackend};

struct StateDir(PathBuf);

impl StateDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("grdr-store-{}", Uuid::now_v7())))
    }

    fn open(&self) -> AppState {
        crate::fleet_key::ensure_online_keys(&self.0);
        AppState::init(StorageBackend::Disk(self.0.clone()), false).unwrap()
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn endpoint_audit_survives_a_writer_persisting_an_older_snapshot() {
    let dir = StateDir::new();
    let writer = dir.open();
    writer
        .audit_endpoint("device.revoked", "admin", "dev-a", "Credential revoked")
        .await
        .unwrap();
    let stale = writer.inner.read().await.clone();
    writer
        .audit_endpoint(
            "device.checkin_denied",
            "device",
            "dev-a",
            "Request refused",
        )
        .await
        .unwrap();
    writer.persist_store_snapshot(&stale).unwrap();
    let audit = writer.audit_snapshot(&stale).unwrap();
    assert_eq!(audit.len(), 2);
    assert!(audit.iter().any(|event| event.kind == "device.revoked"));
    assert!(
        audit
            .iter()
            .any(|event| event.kind == "device.checkin_denied")
    );
}

#[tokio::test]
async fn a_second_server_on_one_data_directory_is_refused() {
    let dir = StateDir::new();
    let running = dir.open();
    let err = AppState::init(StorageBackend::Disk(dir.0.clone()), false)
        .err()
        .unwrap();
    assert_eq!(err.code, grdr_server_config::dir_lock::CODE_DIR_IN_USE);
    drop(running);
    dir.open();
}

async fn checkin(app: &Router, endpoint: &TestEndpoint) -> DeviceCheckinResponse {
    let request = endpoint.request(CHECKIN_PATH, &endpoint.report("store-test"), None);
    let (status, body) = post(app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    decode_checkin_reply(&serde_json::to_vec(&body).unwrap()).unwrap()
}

fn decision() -> DecideInput {
    DecideInput {
        session_id: Some("sess-store-test".into()),
        device_id: Some("dev-store-test".into()),
        device_name: None,
        agent_name: "store-test".into(),
        action_class: ActionClass::Exec,
        control_point: None,
        target: "git status".into(),
        summary: None,
    }
}

#[tokio::test]
async fn startup_quarantines_unverified_packs_and_receipts_once() {
    let dir = StateDir::new();
    let state = dir.open();
    let app = crate::routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, "quarantine");
    endpoint.enrol(&app, &state, "store-test").await;
    drop(app);
    let valid = state
        .evaluate_and_record(decision(), "acc_test")
        .await
        .unwrap();
    let storage = state.storage.as_ref().unwrap();

    let mut unsigned_pack = essentials_pack();
    unsigned_pack.id = "pack-unsigned".into();
    let mut changed_pack = essentials_pack();
    changed_pack.id = "pack-changed".into();
    state.signing_key.sign_pack(&mut changed_pack).unwrap();
    let rule = changed_pack.rules.first_mut().unwrap();
    rule.enabled = !rule.enabled;
    for pack in [&unsigned_pack, &changed_pack] {
        storage
            .relational
            .upsert_pack(&storage.org_ctx, pack)
            .unwrap();
    }

    let mut unsigned_receipt = valid.clone();
    unsigned_receipt.receipt_id = "rcp-unsigned".into();
    unsigned_receipt.signature = None;
    let mut changed_receipt = valid.clone();
    changed_receipt.receipt_id = "rcp-changed".into();
    state
        .signing_key
        .sign_receipt(&mut changed_receipt)
        .unwrap();
    changed_receipt.reason = "Different explanation".into();
    let previous = storage
        .kv_get(KV_NAMESPACE_STATE, "receipts")
        .unwrap()
        .unwrap();
    let stored = serde_json::to_string(&[&valid, &unsigned_receipt, &changed_receipt]).unwrap();
    assert!(
        storage
            .kv_put_if_unchanged(KV_NAMESPACE_STATE, "receipts", Some(&previous), &stored)
            .unwrap()
    );
    drop(state);

    for _ in 0..2 {
        let state = dir.open();
        let app = crate::routes::build_router(state.clone(), None);
        let reply = checkin(&app, &endpoint).await;
        assert!(reply.packs.is_empty());
        let data = state.inner.read().await;
        assert_eq!(data.packs, vec![essentials_pack()]);
        assert_eq!(data.receipts, vec![valid.clone()]);
        assert_eq!(
            data.findings
                .iter()
                .filter(
                    |f| f.class == FindingClass::Tamper && f.summary.contains(CODE_STORE_CORRUPT)
                )
                .count(),
            4
        );
        let storage = state.storage.as_ref().unwrap();
        let ctx = grdr_ports::TenantCtx::Single(storage.org_ctx.clone());
        assert!(storage.relational.list_pack_rows(&ctx).unwrap().is_empty());
        let quarantine = storage.kv_list("store_quarantine").unwrap();
        assert_eq!(quarantine.len(), 4);
        let artifacts: Vec<Value> = quarantine
            .iter()
            .map(|(_, row)| serde_json::from_str(row).unwrap())
            .collect();
        for pack in [&unsigned_pack, &changed_pack] {
            let raw = serde_json::to_string(pack).unwrap();
            assert!(
                artifacts
                    .iter()
                    .any(|record| record["artifact"]["record"] == raw)
            );
        }
        for receipt in [&unsigned_receipt, &changed_receipt] {
            let value = serde_json::to_value(receipt).unwrap();
            assert!(
                artifacts
                    .iter()
                    .any(|record| record["artifact"]["record"] == value)
            );
        }
    }
}

#[tokio::test]
async fn reviewed_publication_and_decision_survive_restart_with_original_signatures() {
    let dir = StateDir::new();
    let state = dir.open();
    let app = crate::routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, "publication");
    endpoint.enrol(&app, &state, "store-test").await;
    assert!(checkin(&app, &endpoint).await.packs.is_empty());
    let rule = state
        .create_rule(
            super::policy_ops::PolicyWriter::for_test("store-test"),
            CreateRuleInput {
                pack_id: None,
                title: "Observe Git".into(),
                description: "Observe Git commands".into(),
                mode: Mode::Watch,
                min_grade: None,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::Exec],
                    target_prefixes: vec!["git".into()],
                    target_contains: Vec::new(),
                    agents: Vec::new(),
                },
                reason_template: "Git command observed".into(),
                cedar: None,
            },
        )
        .await
        .unwrap();
    let published = checkin(&app, &endpoint).await.packs;
    let pack = published.first().unwrap();
    assert!(pack.rules.contains(&rule));
    assert_eq!(
        verify_pack(pack, &state.trusted_keys()),
        SignatureStatus::Verified
    );
    let receipt = state
        .evaluate_and_record(decision(), "acc_test")
        .await
        .unwrap();
    assert_eq!(
        verify_receipt(&receipt, &state.trusted_keys()),
        SignatureStatus::Verified
    );
    drop(app);
    drop(state);

    let restored = dir.open();
    let app = crate::routes::build_router(restored.clone(), None);
    let reply = checkin(&app, &endpoint).await;
    assert_eq!(reply.packs.len(), 1);
    assert_eq!(reply.packs.first().unwrap().signature, pack.signature);
    assert_eq!(
        verify_pack(reply.packs.first().unwrap(), &reply.trusted_keys),
        SignatureStatus::Verified
    );
    let data = restored.inner.read().await;
    assert_eq!(data.receipts, vec![receipt.clone()]);
    assert!(
        data.findings
            .iter()
            .all(|f| f.class != FindingClass::Tamper)
    );
    drop(data);

    let next = restored
        .evaluate_and_record(decision(), "acc_test")
        .await
        .unwrap();
    let storage = restored.storage.as_ref().unwrap();
    let mut entries: Vec<Value> = storage
        .kv_list("decision_audit")
        .unwrap()
        .into_iter()
        .filter(|(id, _)| id != "head")
        .map(|(_, row)| serde_json::from_str(&row).unwrap())
        .collect();
    entries.sort_by_key(|entry| entry["seq"].as_u64().unwrap());
    let payloads: Vec<_> = entries
        .iter()
        .map(|entry| {
            let payload: BTreeMap<_, _> = entry
                .as_object()
                .unwrap()
                .iter()
                .filter(|(key, _)| key.as_str() != "entry_hash")
                .collect();
            serde_json::to_vec(&payload).unwrap()
        })
        .collect();
    let chain: Vec<_> = entries
        .iter()
        .zip(&payloads)
        .enumerate()
        .map(|(idx, (entry, payload))| AuditChainRecordInput {
            line: idx.saturating_add(1),
            seq: entry["seq"].as_u64(),
            prev_hash: entry["prev_hash"].as_str().unwrap(),
            entry_hash: entry["entry_hash"].as_str().unwrap(),
            canonical_payload: payload,
        })
        .collect();
    assert_eq!(verify_audit_chain(&chain).unwrap().entries, 2);
    for (entry, signed) in entries.iter().zip([receipt, next]) {
        let bytes = serde_json::to_vec(&signed).unwrap();
        assert_eq!(entry["receipt_root"], merkle_root_hex(&[&bytes]));
    }
}

#[tokio::test]
async fn endpoint_receipts_keep_their_original_device_signature() {
    let dir = StateDir::new();
    let state = dir.open();
    let app = crate::routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, "device-receipt");
    endpoint.enrol(&app, &state, "store-test").await;

    let mut input = decision();
    input.device_id = Some(endpoint.id.clone());
    let mut receipt = state.evaluate_and_record(input, "acc_test").await.unwrap();
    receipt.receipt_id = "rcp-device".into();
    endpoint.key.sign_receipt(&mut receipt).unwrap();
    let request = |receipt| {
        endpoint.request(
            INGEST_PATH,
            &json!({"deviceId": endpoint.id, "receipts": [receipt_to_proto(receipt)]}),
            None,
        )
    };
    let mut unsigned = receipt.clone();
    unsigned.signature = None;
    assert_eq!(
        post(&app, request(&unsigned)).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, body) = post(&app, request(&receipt)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accepted"], 1);
    drop(app);
    drop(state);

    let reopened = dir.open();
    assert!(reopened.inner.read().await.receipts.contains(&receipt));
    assert_eq!(
        reopened
            .explain_receipt(reopened.org_id().as_str(), &receipt.receipt_id)
            .await
            .unwrap()
            .signature_status,
        "verified"
    );
    reopened
        .inner
        .write()
        .await
        .receipts
        .iter_mut()
        .find(|stored| stored.receipt_id == receipt.receipt_id)
        .unwrap()
        .reason
        .push_str(" changed");
    assert_eq!(
        reopened
            .explain_receipt(reopened.org_id().as_str(), &receipt.receipt_id)
            .await
            .unwrap()
            .signature_status,
        "invalid"
    );
}

#[tokio::test]
async fn org_intel_kv_rows_are_verified_and_quarantined_on_restart() {
    let dir = StateDir::new();
    let state = dir.open();
    let sample =
        include_str!("../../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json");
    let exp = jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs(3600))
        .unwrap();
    let org_id = grdr_ports::OrgId::new(crate::store::organisation_tests::FIXTURE_ID).unwrap();

    state
        .upsert_org_intel_pack(
            crate::store::organisation_tests::FIXTURE_ID,
            "acc-admin",
            crate::store::org_intel_ops::UpsertOrgIntelPackInput::Draft {
                id: "org.quarantine.test".into(),
                version: 1,
                expires_at: exp,
                mode: Mode::Ask,
                pack: sample.to_owned(),
            },
            jiff::Timestamp::now(),
        )
        .await
        .unwrap();

    // Tamper the persisted pack payload in tenant_kv behind the server's back.
    let storage = state.storage.as_ref().unwrap();
    let row_key = super::org_intel_store::org_pack_key(&org_id, "org.quarantine.test");
    let raw = storage
        .kv_get_for_org(&org_id, "org_intel", &row_key)
        .unwrap()
        .unwrap();
    let mut ver: super::kv::Versioned<grdr_intel::SignedOrgIntelPack> =
        serde_json::from_str(&raw).unwrap();
    ver.value.version = 99;
    let tampered = serde_json::to_string(&ver).unwrap();
    assert!(
        storage
            .kv_put_if_unchanged_for_org(&org_id, "org_intel", &row_key, Some(&raw), &tampered)
            .unwrap()
    );

    // Also tamper the sealed watermarks row in a separate embedded deployment so watermark quarantine is covered.
    let wm_dir = StateDir::new();
    let wm_state = wm_dir.open();
    wm_state
        .upsert_org_intel_pack(
            org_id.as_str(),
            "acc-b",
            crate::store::org_intel_ops::UpsertOrgIntelPackInput::Draft {
                id: "org.b.pack".into(),
                version: 1,
                expires_at: exp,
                mode: Mode::Watch,
                pack: sample.to_owned(),
            },
            jiff::Timestamp::now(),
        )
        .await
        .unwrap();
    let wm_storage = wm_state.storage.as_ref().unwrap();
    let wm_key = super::org_intel_store::org_watermarks_key(&org_id);
    let wm_raw = wm_storage
        .kv_get_for_org(&org_id, "org_intel", &wm_key)
        .unwrap()
        .unwrap();
    let mut wm_ver: super::kv::Versioned<String> = serde_json::from_str(&wm_raw).unwrap();
    wm_ver.value = "corrupt-seal".to_owned();
    let wm_tampered = serde_json::to_string(&wm_ver).unwrap();
    assert!(
        wm_storage
            .kv_put_if_unchanged_for_org(&org_id, "org_intel", &wm_key, Some(&wm_raw), &wm_tampered)
            .unwrap()
    );
    drop(wm_state);
    drop(state);

    let reopened = dir.open();
    assert!(
        reopened
            .list_org_intel_packs(crate::store::organisation_tests::FIXTURE_ID)
            .await
            .unwrap()
            .is_empty()
    );
    let data = reopened.inner.read().await;
    assert!(
        data.findings.iter().any(|f| {
            f.class == FindingClass::Tamper
                && f.title.contains("Organisation intel pack")
                && f.summary.contains(CODE_STORE_CORRUPT)
        }),
        "expected quarantine finding for tampered pack: {:?}",
        data.findings
    );
    let wm_reopened = wm_dir.open();
    let wm_data = wm_reopened.inner.read().await;
    assert!(
        wm_data.findings.iter().any(|f| {
            f.class == FindingClass::Tamper
                && f.title.contains("Organisation intel watermark")
                && f.summary.contains(CODE_STORE_CORRUPT)
        }),
        "expected quarantine finding for tampered watermark: {:?}",
        wm_data.findings
    );
    let quarantine = reopened
        .storage
        .as_ref()
        .unwrap()
        .kv_list_for_org(&org_id, "store_quarantine")
        .unwrap();
    assert!(
        quarantine
            .iter()
            .any(|(_, row)| row.contains("org_intel_pack") && row.contains(&row_key)),
        "expected org_intel_pack record in org quarantine: {quarantine:?}"
    );
    let quarantine_wm = wm_reopened
        .storage
        .as_ref()
        .unwrap()
        .kv_list_for_org(&org_id, "store_quarantine")
        .unwrap();
    assert!(
        quarantine_wm
            .iter()
            .any(|(_, row)| row.contains("org_intel_watermark") && row.contains(&wm_key)),
        "expected org_intel_watermark record in wm_reopened quarantine: {quarantine_wm:?}"
    );
    assert!(
        quarantine_wm.iter().all(|(_, row)| !row.contains(&row_key)),
        "wm_reopened quarantine must stay isolated from dir: {quarantine_wm:?}"
    );
}

#[tokio::test]
async fn list_org_intel_packs_withholds_tombstoned_and_equivocating_watermarks() {
    let dir = StateDir::new();
    let state = dir.open();
    let sample_a =
        include_str!("../../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json");
    let sample_b = sample_a.replace("\"1.0.0\"", "\"1.0.1\"");
    let exp = jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs(3600))
        .unwrap();
    let now = jiff::Timestamp::now();
    let tenant = crate::store::organisation_tests::FIXTURE_ID;
    let org_id = grdr_ports::OrgId::new(tenant).unwrap();

    for id in ["org.keep", "org.tomb", "org.superseded", "org.eq"] {
        state
            .upsert_org_intel_pack(
                tenant,
                "acc-admin",
                super::org_intel_ops::UpsertOrgIntelPackInput::Draft {
                    id: id.into(),
                    version: 1,
                    expires_at: exp,
                    mode: Mode::Ask,
                    pack: sample_a.to_owned(),
                },
                now,
            )
            .await
            .unwrap();
    }

    // Simulate watermark CAS committing before the pack row write or delete completes.
    let newer_sup = grdr_intel::sign_org_intel_pack(
        &state.signing_key,
        grdr_intel::OrgIntelPackDraft {
            id: "org.superseded",
            version: 2,
            expires_at: exp,
            mode: Mode::Ask,
            signer_role: grdr_intel::OrgIntelSignerRole::Deployment,
            pack: &sample_b,
        },
    )
    .unwrap();
    let eq_alt = grdr_intel::sign_org_intel_pack(
        &state.signing_key,
        grdr_intel::OrgIntelPackDraft {
            id: "org.eq",
            version: 1,
            expires_at: exp,
            mode: Mode::Ask,
            signer_role: grdr_intel::OrgIntelSignerRole::Deployment,
            pack: &sample_b,
        },
    )
    .unwrap();

    let org_kv = state.kv.for_org(&org_id).unwrap();
    let (wm_version, mut watermarks) = super::org_intel_store::load_sealed_watermarks_for_org(
        &org_kv,
        &state.signing_key,
        &org_id,
    )
    .unwrap();
    let tomb = watermarks["org.tomb"].clone().into_deleted();
    watermarks.insert("org.tomb".into(), tomb);
    watermarks.insert(
        "org.superseded".into(),
        grdr_intel::OrgIntelWatermark::active(&newer_sup),
    );
    watermarks.insert(
        "org.eq".into(),
        grdr_intel::OrgIntelWatermark::active(&eq_alt),
    );
    let wm_key = super::org_intel_store::org_watermarks_key(&org_id);
    let sealed_wm = super::org_intel_store::seal_json(
        &state.signing_key,
        super::org_intel_store::SEAL_DOMAIN_WATERMARKS,
        wm_key.as_bytes(),
        &watermarks,
    )
    .unwrap();
    org_kv
        .put(
            super::org_intel_store::KV_NAMESPACE_ORG_INTEL,
            &wm_key,
            super::org_intel_store::expect_from_version(wm_version),
            &sealed_wm,
        )
        .unwrap();

    let listed: Vec<String> = state
        .list_org_intel_packs(tenant)
        .await
        .unwrap()
        .into_iter()
        .map(|p| p.id)
        .collect();
    let active: Vec<String> = state
        .active_org_intel_packs(tenant, now)
        .await
        .unwrap()
        .into_iter()
        .map(|p| p.id)
        .collect();
    assert_eq!(listed, vec!["org.keep"]);
    assert_eq!(active, vec!["org.keep"]);

    let app = crate::routes::build_router(state.clone(), None);
    let resp = tower::ServiceExt::oneshot(
        app,
        axum::http::Request::post("/grdr.api.policy.v1alpha1.PolicyService/ListOrgIntelPacks")
            .header(
                axum::http::header::AUTHORIZATION,
                "Bearer test-console-token",
            )
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .header("connect-protocol-version", "1")
            .body(axum::body::Body::from("{}"))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&body_bytes).unwrap();
    let rpc_ids: Vec<&str> = body["packs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    assert_eq!(rpc_ids, vec!["org.keep"]);
}

#[tokio::test]
async fn startup_quarantines_unverified_packs_by_org_once() {
    let dir = StateDir::new();
    let state = dir.open();
    let mut valid_custom = essentials_pack();
    valid_custom.id = "pack-org-alpha-valid".into();
    state.signing_key.sign_pack(&mut valid_custom).unwrap();

    let mut unsigned_pack = essentials_pack();
    unsigned_pack.id = "pack-org-alpha-unsigned".into();

    let mut tampered_pack = essentials_pack();
    tampered_pack.id = "pack-org-beta-tampered".into();
    state.signing_key.sign_pack(&mut tampered_pack).unwrap();
    let rule = tampered_pack.rules.first_mut().unwrap();
    rule.enabled = !rule.enabled;

    let poisoned = serde_json::to_string(&BTreeMap::from([
        (
            "org-alpha",
            vec![valid_custom.clone(), unsigned_pack.clone()],
        ),
        ("org-beta", vec![tampered_pack.clone()]),
    ]))
    .unwrap();
    state
        .storage
        .as_ref()
        .unwrap()
        .relational
        .put_kv(
            &state.storage.as_ref().unwrap().org_ctx,
            KV_NAMESPACE_STATE,
            super::persistence::KV_KEY_PACKS_BY_ORG,
            &poisoned,
        )
        .unwrap();
    drop(state);

    for _ in 0..2 {
        let reopened = dir.open();
        let data = reopened.inner.read().await;
        let alpha = data.packs_by_org.get("org-alpha").expect("org-alpha packs");
        assert_eq!(alpha.len(), 2);
        assert_eq!(alpha[0].id, essentials_pack().id);
        assert_eq!(alpha[0].rules, essentials_pack().rules);
        assert_eq!(
            verify_pack(&alpha[0], &reopened.trusted_keys()),
            SignatureStatus::Verified
        );
        assert_eq!(alpha[1], valid_custom);
        let beta = data
            .packs_by_org
            .get("org-beta")
            .expect("org-beta seeded with verified baseline after quarantine");
        assert_eq!(beta.len(), 1);
        assert_eq!(beta[0].id, essentials_pack().id);
        assert_eq!(beta[0].rules, essentials_pack().rules);
        assert_eq!(
            verify_pack(&beta[0], &reopened.trusted_keys()),
            SignatureStatus::Verified
        );
        assert_eq!(data.packs_for("org-beta"), beta.as_slice());
        assert_eq!(
            data.findings
                .iter()
                .filter(
                    |f| f.class == FindingClass::Tamper && f.summary.contains(CODE_STORE_CORRUPT)
                )
                .count(),
            2
        );
        let storage = reopened.storage.as_ref().unwrap();
        let quarantine = storage.kv_list("store_quarantine").unwrap();
        assert_eq!(quarantine.len(), 2);
    }
}

#[tokio::test]
async fn tampered_essentials_in_packs_by_org_quarantines_and_restores_verified_baseline() {
    let dir = StateDir::new();
    let state = dir.open();

    let mut tampered_essentials = essentials_pack();
    state
        .signing_key
        .sign_pack(&mut tampered_essentials)
        .unwrap();
    let locked_rule = tampered_essentials
        .rules
        .iter_mut()
        .find(|rule| rule.locked)
        .expect("essentials has locked rule");
    locked_rule.mode = Mode::Off;
    locked_rule.enabled = false;

    let mut valid_custom = essentials_pack();
    valid_custom.id = "pack-org-alpha-custom".into();
    valid_custom.rules.retain(|rule| !rule.locked);
    state.signing_key.sign_pack(&mut valid_custom).unwrap();

    let poisoned = serde_json::to_string(&BTreeMap::from([(
        "org-alpha",
        vec![tampered_essentials.clone(), valid_custom.clone()],
    )]))
    .unwrap();
    let storage = state.storage.as_ref().unwrap();
    storage
        .relational
        .put_kv(
            &storage.org_ctx,
            KV_NAMESPACE_STATE,
            super::persistence::KV_KEY_PACKS_BY_ORG,
            &poisoned,
        )
        .unwrap();
    drop(state);

    let tampered_raw = serde_json::to_string(&tampered_essentials).unwrap();
    for _ in 0..2 {
        let reopened = dir.open();
        let data = reopened.inner.read().await;
        let org_packs = data
            .packs_by_org
            .get("org-alpha")
            .expect("org-alpha retains baseline and custom pack");
        assert_eq!(org_packs.len(), 2);
        assert_eq!(org_packs[0].id, essentials_pack().id);
        assert_eq!(org_packs[0].rules, essentials_pack().rules);
        assert_eq!(
            verify_pack(&org_packs[0], &reopened.trusted_keys()),
            SignatureStatus::Verified
        );
        assert_eq!(org_packs[1], valid_custom);
        assert_eq!(data.packs_for("org-alpha"), org_packs.as_slice());
        assert_eq!(
            data.findings
                .iter()
                .filter(
                    |f| f.class == FindingClass::Tamper && f.summary.contains(CODE_STORE_CORRUPT)
                )
                .count(),
            1
        );
        let storage = reopened.storage.as_ref().unwrap();
        let quarantine = storage.kv_list("store_quarantine").unwrap();
        assert_eq!(quarantine.len(), 1);
        let record: Value = serde_json::from_str(&quarantine[0].1).unwrap();
        assert_eq!(record["artifact"]["record"], tampered_raw);

        let persisted_raw = storage
            .kv_get(KV_NAMESPACE_STATE, super::persistence::KV_KEY_PACKS_BY_ORG)
            .unwrap()
            .expect("persisted packs_by_org");
        let persisted: BTreeMap<String, Vec<grdr_model::PolicyPack>> =
            serde_json::from_str(&persisted_raw).unwrap();
        let persisted_alpha = persisted.get("org-alpha").expect("org-alpha persisted");
        assert_eq!(persisted_alpha.len(), 2);
        assert_eq!(persisted_alpha[0].id, essentials_pack().id);
        assert_eq!(
            verify_pack(&persisted_alpha[0], &reopened.trusted_keys()),
            SignatureStatus::Verified
        );
        assert_eq!(persisted_alpha[1], valid_custom);
    }
}

#[tokio::test]
async fn packs_by_org_restore_prefers_verified_global_essentials_when_present() {
    let dir = StateDir::new();
    let state = dir.open();

    let mut global_essentials = essentials_pack();
    let mut extra_rule = global_essentials.rules[0].clone();
    extra_rule.id = "custom.global.baseline".into();
    extra_rule.title = "Global Baseline Watch".into();
    extra_rule.locked = false;
    extra_rule.mode = Mode::Watch;
    global_essentials.rules.push(extra_rule.clone());
    state.signing_key.sign_pack(&mut global_essentials).unwrap();

    let mut valid_custom = essentials_pack();
    valid_custom.id = "pack-org-gamma-custom".into();
    valid_custom.rules.retain(|rule| !rule.locked);
    state.signing_key.sign_pack(&mut valid_custom).unwrap();

    let mut tampered_essentials = essentials_pack();
    state
        .signing_key
        .sign_pack(&mut tampered_essentials)
        .unwrap();
    tampered_essentials.rules[0].enabled = false;

    let storage = state.storage.as_ref().unwrap();
    storage
        .relational
        .upsert_pack(&storage.org_ctx, &global_essentials)
        .unwrap();
    let poisoned = serde_json::to_string(&BTreeMap::from([(
        "org-gamma",
        vec![tampered_essentials, valid_custom.clone()],
    )]))
    .unwrap();
    storage
        .relational
        .put_kv(
            &storage.org_ctx,
            KV_NAMESPACE_STATE,
            super::persistence::KV_KEY_PACKS_BY_ORG,
            &poisoned,
        )
        .unwrap();
    drop(state);

    let reopened = dir.open();
    let data = reopened.inner.read().await;
    let org_packs = data
        .packs_by_org
        .get("org-gamma")
        .expect("org-gamma restored");
    assert_eq!(org_packs.len(), 2);
    assert_eq!(org_packs[0], global_essentials);
    assert_eq!(org_packs[1], valid_custom);
}

#[tokio::test]
async fn org_packs_mut_custom_rule_write_persist_store_and_restart_preserves_verified_packs() {
    let dir = StateDir::new();
    let state = dir.open();
    let org_id = state.org_id().to_string();

    let mut custom_pack = essentials_pack();
    custom_pack.id = "pack-org-alpha-custom".into();
    custom_pack.name = "Org Alpha Custom".into();
    custom_pack.rules.retain(|rule| !rule.locked);
    {
        let mut guard = state.inner.write().await;
        guard.org_packs_mut(&org_id).push(custom_pack.clone());
    }

    let created = state
        .create_rule(
            super::policy_ops::PolicyWriter::for_test_org(&org_id, "alice"),
            CreateRuleInput {
                pack_id: Some("pack-org-alpha-custom".into()),
                title: "Custom Rule On Secondary Pack".into(),
                description: "Verify baseline stays verified across persist_store".into(),
                mode: Mode::Watch,
                min_grade: None,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::NetRequest],
                    target_prefixes: vec!["https://alpha-custom.example/".into()],
                    target_contains: Vec::new(),
                    agents: Vec::new(),
                },
                reason_template: "Observed".into(),
                cedar: None,
            },
        )
        .await
        .unwrap();

    {
        let mut guard = state.inner.write().await;
        state.persist_store(&mut guard).unwrap();
    }
    drop(state);

    let reopened = dir.open();
    let data = reopened.inner.read().await;
    assert!(
        data.findings
            .iter()
            .all(|f| f.class != FindingClass::Tamper),
        "reopening after org_packs_mut -> custom rule write -> persist_store must not emit Tamper findings"
    );
    let storage = reopened.storage.as_ref().unwrap();
    assert!(
        storage.kv_list("store_quarantine").unwrap().is_empty(),
        "no baseline or custom packs should be quarantined"
    );
    let org_packs = data.packs_by_org.get(&org_id).expect("org packs restored");
    assert_eq!(org_packs.len(), 2);
    assert_eq!(org_packs[0].id, essentials_pack().id);
    assert_eq!(
        verify_pack(&org_packs[0], &reopened.trusted_keys()),
        SignatureStatus::Verified
    );
    assert_eq!(org_packs[1].id, "pack-org-alpha-custom");
    assert!(org_packs[1].rules.iter().any(|r| r.id == created.id));
    assert_eq!(
        verify_pack(&org_packs[1], &reopened.trusted_keys()),
        SignatureStatus::Verified
    );
}

#[tokio::test]
async fn org_packs_mut_unsigned_custom_pack_with_persist_store_never_writes_unsigned_packs() {
    let dir = StateDir::new();
    let state = dir.open();
    let org_id = state.org_id().to_string();

    let mut signed_custom = essentials_pack();
    signed_custom.id = "pack-org-alpha-signed".into();
    signed_custom.rules.retain(|rule| !rule.locked);
    state.signing_key.sign_pack(&mut signed_custom).unwrap();

    let mut unsigned_extra = essentials_pack();
    unsigned_extra.id = "pack-org-alpha-unsigned-extra".into();
    unsigned_extra.rules.retain(|rule| !rule.locked);

    {
        let mut guard = state.inner.write().await;
        let org_packs = guard.org_packs_mut(&org_id);
        org_packs.push(signed_custom.clone());
        org_packs.push(unsigned_extra);
        state.persist_store(&mut guard).unwrap();
    }
    drop(state);

    let reopened = dir.open();
    let data = reopened.inner.read().await;
    assert!(
        data.findings
            .iter()
            .all(|f| f.class != FindingClass::Tamper),
        "persist_store must filter out unsigned packs before writing packs_by_org"
    );
    assert!(
        reopened
            .storage
            .as_ref()
            .unwrap()
            .kv_list("store_quarantine")
            .unwrap()
            .is_empty()
    );
    let org_packs = data.packs_by_org.get(&org_id).expect("org packs restored");
    assert_eq!(org_packs.len(), 2);
    assert_eq!(org_packs[0].id, essentials_pack().id);
    assert_eq!(
        verify_pack(&org_packs[0], &reopened.trusted_keys()),
        SignatureStatus::Verified
    );
    assert_eq!(org_packs[1], signed_custom);
}

#[tokio::test]
async fn all_tampered_org_packs_restore_verified_baseline_and_persist_cleanly() {
    let dir = StateDir::new();
    let state = dir.open();

    let mut tampered = essentials_pack();
    state.signing_key.sign_pack(&mut tampered).unwrap();
    tampered.rules[0].enabled = false;

    let storage = state.storage.as_ref().unwrap();
    let poisoned =
        serde_json::to_string(&BTreeMap::from([("org-only-tampered", vec![tampered])])).unwrap();
    storage
        .relational
        .put_kv(
            &storage.org_ctx,
            KV_NAMESPACE_STATE,
            super::persistence::KV_KEY_PACKS_BY_ORG,
            &poisoned,
        )
        .unwrap();
    drop(state);

    for _ in 0..2 {
        let reopened = dir.open();
        let data = reopened.inner.read().await;
        let restored = data
            .packs_by_org
            .get("org-only-tampered")
            .expect("all-tampered org must seed verified baseline in packs_by_org");
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].id, essentials_pack().id);
        assert_eq!(restored[0].rules, essentials_pack().rules);
        assert_eq!(
            verify_pack(&restored[0], &reopened.trusted_keys()),
            SignatureStatus::Verified
        );
        assert_eq!(
            data.findings
                .iter()
                .filter(
                    |f| f.class == FindingClass::Tamper && f.summary.contains(CODE_STORE_CORRUPT)
                )
                .count(),
            1
        );
        assert_eq!(
            reopened
                .storage
                .as_ref()
                .unwrap()
                .kv_list("store_quarantine")
                .unwrap()
                .len(),
            1
        );
    }
}
