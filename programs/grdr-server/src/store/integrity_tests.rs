// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::PathBuf;

use grdr_core::audit::{AuditChainRecordInput, merkle_root_hex, verify_audit_chain};
use grdr_core::policy::essentials_pack;
use grdr_crypto::SigningKeypair;
use grdr_model::error::CODE_STORE_CORRUPT;
use grdr_model::{
    ActionClass, BatchEventsInput, CreateRuleInput, DecideInput, DeviceCheckinRequest,
    FindingClass, InstallProfile, Mode, RuleMatch, SignatureStatus, SigningKeypairExt as _,
    TrustedKeyInfo, verify_pack, verify_receipt,
};
use serde_json::Value;
use uuid::Uuid;

use super::persistence::KV_NAMESPACE_STATE;
use super::{AppState, StorageBackend};

struct StateDir(PathBuf);

impl StateDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("grdr-store-{}", Uuid::now_v7())))
    }

    fn open(&self) -> AppState {
        AppState::init(StorageBackend::Disk(self.0.clone()), false).unwrap()
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn checkin(device_public_key: Option<TrustedKeyInfo>) -> DeviceCheckinRequest {
    DeviceCheckinRequest {
        device_id: Some("dev-store-test".into()),
        hostname: "store-test".into(),
        os: "windows".into(),
        arch: "x86_64".into(),
        install_profile: InstallProfile::User,
        daemon_version: "0.1.0".into(),
        hook_effective: true,
        agents: Vec::new(),
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
        user_id: None,
        user_display: None,
        device_public_key,
        last_refusal: None,
    }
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
        let reply = state.checkin_device(checkin(None)).await.unwrap();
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
    assert!(
        state
            .checkin_device(checkin(None))
            .await
            .unwrap()
            .packs
            .is_empty()
    );
    let rule = state
        .create_rule(CreateRuleInput {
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
        })
        .await
        .unwrap();
    let published = state.checkin_device(checkin(None)).await.unwrap().packs;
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
    drop(state);

    let restored = dir.open();
    let reply = restored.checkin_device(checkin(None)).await.unwrap();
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
    let device_key = SigningKeypair::generate().unwrap();
    let device = checkin(Some(TrustedKeyInfo::device_key(
        device_key.key_id(),
        device_key.public_key_b64(),
    )));
    state.checkin_device(device).await.unwrap();

    let mut receipt = state
        .evaluate_and_record(decision(), "acc_test")
        .await
        .unwrap();
    receipt.receipt_id = "rcp-device".into();
    device_key.sign_receipt(&mut receipt).unwrap();
    let batch = BatchEventsInput {
        device_id: receipt.device_id.clone(),
        attempts: Vec::new(),
        receipts: vec![receipt.clone()],
    };
    let mut unsigned = batch.clone();
    unsigned.receipts.first_mut().unwrap().signature = None;
    assert!(state.ingest_batch(unsigned, "dev_test").await.is_err());
    assert_eq!(
        state
            .ingest_batch(batch, "dev_test")
            .await
            .unwrap()
            .accepted,
        1
    );
    drop(state);

    let reopened = dir.open();
    assert!(reopened.inner.read().await.receipts.contains(&receipt));
    assert_eq!(
        reopened
            .explain_receipt(&receipt.receipt_id)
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
            .explain_receipt(&receipt.receipt_id)
            .await
            .unwrap()
            .signature_status,
        "invalid"
    );
}
