// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use grdr_model::{
    ActionAttempt, ActionClass, BatchEventsInput, ControlPoint, DecisionReceipt, Verdict,
    receipt_target_fingerprint,
};
use grdr_ports::LakeQueryIr;
use grdr_schema::capture::CaptureLevel;
use jiff::Timestamp;

use super::super::surfaces_comply_seed::ensure_compliance_seeded_for;
use super::super::{AppState, StorageBackend};
use crate::auth::DEFAULT_TENANT;
use crate::device_auth_tests::TestEndpoint;
use crate::routes;

const COMMAND: &str = "kubectl rollout restart deploy/payments-api";
const SUMMARY: &str = "Restarted the payments deployment after the config change";
const WEBHOOK: &str = "https://webhook.site/6f1c-demo";

fn token() -> String {
    format!("ghp_{}", "A1b2C3d4".repeat(5))
}

fn attempt(device_id: &str, id: &str, target: &str) -> ActionAttempt {
    ActionAttempt {
        id: id.into(),
        session_id: "sess-capture".into(),
        device_id: device_id.into(),
        device_name: "capture-host".into(),
        agent_name: "claude-code".into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: target.into(),
        summary: SUMMARY.into(),
        timestamp: Timestamp::now(),
        ..ActionAttempt::default()
    }
}

async fn set_level(state: &AppState, level: CaptureLevel) {
    let mut guard = state.inner.write().await;
    ensure_compliance_seeded_for(&mut guard, DEFAULT_TENANT, Timestamp::now());
    guard
        .compliance_mut(DEFAULT_TENANT)
        .expect("seeded compliance")
        .capture_level = level;
}

async fn ingest(state: &AppState, endpoint: &TestEndpoint, attempts: Vec<ActionAttempt>) {
    let proof = endpoint.endpoint_request(state, grdr_wire::device_request::INGEST_PATH, b"{}");
    state
        .ingest_batch(
            &proof,
            BatchEventsInput {
                device_id: endpoint.id.clone(),
                attempts,
                receipts: Vec::new(),
            },
        )
        .await
        .expect("ingest");
}

async fn enrolled(state: &AppState, name: &str) -> TestEndpoint {
    let app = routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(state, name);
    endpoint.enrol(&app, state, &format!("{name}-host")).await;
    endpoint
}

async fn stored_attempt(state: &AppState, id: &str) -> ActionAttempt {
    state
        .inner
        .read()
        .await
        .attempts
        .iter()
        .find(|a| a.id == id)
        .cloned()
        .expect("the attempt is stored")
}

fn files_under(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files_under(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn store_files_holding(dir: &Path, needle: &str) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    files_under(dir, &mut files);
    files
        .into_iter()
        .filter(|path| {
            std::fs::read(path).is_ok_and(|bytes| {
                bytes
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes())
            })
        })
        .collect()
}

#[tokio::test]
async fn metadata_stores_and_returns_an_attempt_without_target_or_summary() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let endpoint = enrolled(&state, "cap-meta").await;

    ingest(
        &state,
        &endpoint,
        vec![attempt(&endpoint.id, "att-meta", COMMAND)],
    )
    .await;

    let stored = stored_attempt(&state, "att-meta").await;
    assert!(stored.target.is_empty() && stored.summary.is_empty());
    assert_eq!(stored.session_id, "sess-capture");
    assert_eq!(stored.agent_name, "claude-code");

    let detail = state
        .session_detail("sess-capture")
        .await
        .expect("the session still renders");
    let shown = format!("{detail:?}");
    assert!(!shown.contains(COMMAND) && !shown.contains(SUMMARY));
    assert_eq!(detail.session.total_actions, 1);
}

#[tokio::test]
async fn redacted_arguments_withhold_an_argument_that_still_holds_a_secret() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let endpoint = enrolled(&state, "cap-secret").await;
    set_level(&state, CaptureLevel::RedactedArguments).await;
    let leaked = format!("git clone https://ci:{}@git.invalid/app.git", token());

    ingest(
        &state,
        &endpoint,
        vec![
            attempt(&endpoint.id, "att-leak", &leaked),
            attempt(&endpoint.id, "att-clean", COMMAND),
        ],
    )
    .await;

    let held = format!("{:?}", state.inner.read().await.attempts);
    assert!(!held.contains(&token()), "the secret is stored nowhere");
    assert!(stored_attempt(&state, "att-leak").await.target.is_empty());
    assert!(stored_attempt(&state, "att-clean").await.summary.is_empty());
}

#[tokio::test]
async fn allowed_content_is_sealed_in_the_store_and_readable_through_the_lake() {
    let dir = std::env::temp_dir().join(format!("grdr-capture-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&dir);
    crate::fleet_key::ensure_online_keys(&dir);
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let endpoint = enrolled(&state, "cap-seal").await;
    set_level(&state, CaptureLevel::RedactedContent).await;
    let mut egress = attempt(&endpoint.id, "att-egress", WEBHOOK);
    egress.action_class = ActionClass::NetRequest;
    egress.control_point = ControlPoint::Proxy;

    ingest(
        &state,
        &endpoint,
        vec![attempt(&endpoint.id, "att-seal", COMMAND), egress],
    )
    .await;

    let stored = stored_attempt(&state, "att-seal").await;
    assert!(stored.target.is_empty() && stored.summary.is_empty());
    {
        let guard = state.inner.read().await;
        let raised: Vec<_> = guard
            .findings
            .iter()
            .filter(|finding| {
                finding
                    .rule_id
                    .as_deref()
                    .is_some_and(|id| id.contains(".r17."))
            })
            .collect();
        assert!(
            !raised.is_empty(),
            "the sealed target must still raise the egress Finding"
        );
        assert!(
            raised
                .iter()
                .all(|finding| finding.target == receipt_target_fingerprint(WEBHOOK)),
            "a Finding names its target by fingerprint only"
        );
    }
    let storage = state.storage.as_ref().expect("disk storage");
    storage
        .flush_lake(Timestamp::now().as_millisecond())
        .expect("flush");

    for needle in [COMMAND, SUMMARY, WEBHOOK] {
        assert_eq!(
            store_files_holding(&dir, needle),
            Vec::<std::path::PathBuf>::new(),
            "`{needle}` is readable in a raw store file"
        );
    }
    let timeline = state
        .query_lake(&LakeQueryIr::Timeline {
            root_session_id: "sess-capture".into(),
            time_window: None,
            include_content: true,
            limit: 10,
        })
        .expect("authorised timeline");
    let read = format!("{:?}", timeline.rows);
    assert!(
        read.contains(COMMAND) && read.contains(SUMMARY) && read.contains(WEBHOOK),
        "{read}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_widening_whose_notice_has_run_out_takes_effect_on_ingest_and_is_audited() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let endpoint = enrolled(&state, "cap-widen").await;
    {
        let mut guard = state.inner.write().await;
        ensure_compliance_seeded_for(&mut guard, DEFAULT_TENANT, Timestamp::now());
        let comp = guard.compliance_mut(DEFAULT_TENANT).expect("seeded");
        comp.pending_capture_change = Some(super::super::surfaces_types::PendingCaptureChange {
            organisation: Some(DEFAULT_TENANT.to_owned()),
            target_capture_level: CaptureLevel::RedactedArguments,
            requested_at: "2026-01-01T00:00:00Z".into(),
            effective_at: "2026-01-02T00:00:00Z".into(),
            notice_rule: "test".into(),
            actor: "privacy-officer".into(),
        });
    }

    ingest(
        &state,
        &endpoint,
        vec![attempt(&endpoint.id, "att-widen", COMMAND)],
    )
    .await;

    let guard = state.inner.read().await;
    assert_eq!(
        guard
            .effective_compliance_for(DEFAULT_TENANT)
            .map(|c| c.capture_level),
        Some(CaptureLevel::RedactedArguments)
    );
    assert!(
        guard
            .audit
            .iter()
            .any(|entry| entry.kind == "compliance.capture.activated")
    );
}

#[tokio::test]
async fn a_signed_receipt_that_carries_content_is_refused() {
    use grdr_model::SigningKeypairExt as _;
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let endpoint = enrolled(&state, "cap-receipt").await;
    let seen = attempt(&endpoint.id, "att-rcpt", COMMAND);
    let build = |target: String| {
        let mut receipt = DecisionReceipt {
            receipt_id: format!("rcpt-{}", target.len()),
            attempt_id: seen.id.clone(),
            session_id: seen.session_id.clone(),
            device_id: endpoint.id.clone(),
            agent_name: seen.agent_name.clone(),
            action_class: seen.action_class,
            control_point: seen.control_point,
            target,
            verdict: Verdict::Allow,
            would_be: None,
            rule_id: None,
            pack_id: None,
            mode_applied: None,
            grant_id: None,
            reason: "allowed".into(),
            next_step: String::new(),
            receipt_digest: "digest".into(),
            decided_at: Timestamp::now(),
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        };
        endpoint.key.sign_receipt(&mut receipt).expect("sign");
        receipt
    };
    let send = |receipt: DecisionReceipt| {
        let proof =
            endpoint.endpoint_request(&state, grdr_wire::device_request::INGEST_PATH, b"{}");
        let batch = BatchEventsInput {
            device_id: endpoint.id.clone(),
            attempts: Vec::new(),
            receipts: vec![receipt],
        };
        let state = state.clone();
        async move { state.ingest_batch(&proof, batch).await }
    };

    let refused = send(build(COMMAND.to_owned()))
        .await
        .expect_err("raw target");
    assert_eq!(
        refused.code,
        grdr_model::content_capture::CODE_CONTENT_CAPTURE
    );
    assert!(!refused.message.contains(COMMAND));
    send(build(receipt_target_fingerprint(COMMAND)))
        .await
        .expect("fingerprinted receipt");
}

fn signed_proxy_pair(
    endpoint: &TestEndpoint,
    id: &str,
    raw_target: &str,
    receipt_raw_target: &str,
    level: CaptureLevel,
) -> (ActionAttempt, DecisionReceipt) {
    use grdr_model::SigningKeypairExt as _;
    use grdr_model::content_capture::{CaptureSite, capture_wire_attempt};
    use grdr_model::proto_conv::{attempt_to_proto, proto_to_attempt};

    let mut raw = attempt(&endpoint.id, id, raw_target);
    raw.control_point = ControlPoint::Proxy;
    let (wire, _) = capture_wire_attempt(&attempt_to_proto(&raw), level, CaptureSite::Device)
        .expect("device capture");
    let captured = proto_to_attempt(wire).expect("model attempt");
    let mut receipt = DecisionReceipt {
        receipt_id: format!("rcpt-{id}"),
        attempt_id: raw.id.clone(),
        session_id: raw.session_id.clone(),
        device_id: endpoint.id.clone(),
        agent_name: raw.agent_name.clone(),
        action_class: raw.action_class,
        control_point: ControlPoint::Proxy,
        target: receipt_target_fingerprint(receipt_raw_target),
        verdict: Verdict::Allow,
        would_be: None,
        rule_id: None,
        pack_id: None,
        mode_applied: None,
        grant_id: None,
        reason: "allowed".into(),
        next_step: String::new(),
        receipt_digest: "digest".into(),
        decided_at: Timestamp::now(),
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    };
    endpoint.key.sign_receipt(&mut receipt).expect("sign");
    (captured, receipt)
}

async fn ingest_records(
    state: &AppState,
    endpoint: &TestEndpoint,
    attempts: Vec<ActionAttempt>,
    receipts: Vec<DecisionReceipt>,
) {
    let proof = endpoint.endpoint_request(state, grdr_wire::device_request::INGEST_PATH, b"{}");
    state
        .ingest_batch(
            &proof,
            BatchEventsInput {
                device_id: endpoint.id.clone(),
                attempts,
                receipts,
            },
        )
        .await
        .expect("ingest records");
}

async fn ingest_pair(
    state: &AppState,
    endpoint: &TestEndpoint,
    pair: (ActionAttempt, DecisionReceipt),
) -> ActionAttempt {
    let id = pair.0.id.clone();
    ingest_records(state, endpoint, vec![pair.0], vec![pair.1]).await;
    stored_attempt(state, &id).await
}

#[tokio::test]
async fn device_captured_mediated_attempts_keep_provenance_at_metadata_and_redacted_levels() {
    use grdr_model::ProvenanceSource;

    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let endpoint = enrolled(&state, "cap-prov").await;

    let meta_pair = signed_proxy_pair(
        &endpoint,
        "att-meta-ok",
        COMMAND,
        COMMAND,
        CaptureLevel::Metadata,
    );
    assert!(meta_pair.0.target.is_empty());
    let stored_meta = ingest_pair(&state, &endpoint, meta_pair).await;
    assert_eq!(stored_meta.provenance, ProvenanceSource::Mediated);

    set_level(&state, CaptureLevel::RedactedArguments).await;
    let leaked = format!("deploy --token {}", token());
    let scrubbed_pair = signed_proxy_pair(
        &endpoint,
        "att-scrub-ok",
        &leaked,
        &leaked,
        CaptureLevel::RedactedArguments,
    );
    assert!(!scrubbed_pair.0.target.contains(&token()));
    let stored_scrubbed = ingest_pair(&state, &endpoint, scrubbed_pair).await;
    assert_eq!(stored_scrubbed.provenance, ProvenanceSource::Mediated);
    assert!(!format!("{stored_scrubbed:?}").contains(&token()));
}

#[tokio::test]
async fn mismatched_target_receipt_never_promotes_to_mediated() {
    use grdr_model::ProvenanceSource;

    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let endpoint = enrolled(&state, "cap-prov-bad").await;

    let meta_unwithheld = signed_proxy_pair(
        &endpoint,
        "att-meta-mismatch",
        "ls -la",
        COMMAND,
        CaptureLevel::RedactedArguments,
    );
    let stored_meta_bad = ingest_pair(&state, &endpoint, meta_unwithheld).await;
    assert_eq!(stored_meta_bad.provenance, ProvenanceSource::Unverified);

    set_level(&state, CaptureLevel::RedactedArguments).await;
    let wrong_clean = signed_proxy_pair(
        &endpoint,
        "att-clean-mismatch",
        "ls -la",
        COMMAND,
        CaptureLevel::RedactedArguments,
    );
    assert_eq!(
        ingest_pair(&state, &endpoint, wrong_clean).await.provenance,
        ProvenanceSource::Unverified
    );

    let widened_below_the_server = signed_proxy_pair(
        &endpoint,
        "att-empty-at-redacted",
        COMMAND,
        COMMAND,
        CaptureLevel::Metadata,
    );
    assert_eq!(
        ingest_pair(&state, &endpoint, widened_below_the_server)
            .await
            .provenance,
        ProvenanceSource::Mediated
    );
}

#[tokio::test]
async fn a_signed_pair_gets_the_same_provenance_on_every_path() {
    use grdr_model::ProvenanceSource;

    let dir = std::env::temp_dir().join(format!("grdr-capture-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&dir);
    crate::fleet_key::ensure_online_keys(&dir);
    let ids = ["att-one-batch", "att-attempt-first", "att-receipt-first"];
    {
        let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
        let endpoint = enrolled(&state, "cap-prov-paths").await;
        set_level(&state, CaptureLevel::RedactedArguments).await;
        let pair = |id: &str| {
            let pair = signed_proxy_pair(&endpoint, id, COMMAND, COMMAND, CaptureLevel::Metadata);
            assert!(pair.0.target.is_empty());
            pair
        };

        let (captured, receipt) = pair(ids[0]);
        ingest_records(&state, &endpoint, vec![captured], vec![receipt]).await;
        let (captured, receipt) = pair(ids[1]);
        ingest_records(&state, &endpoint, vec![captured], Vec::new()).await;
        ingest_records(&state, &endpoint, Vec::new(), vec![receipt]).await;
        let (captured, receipt) = pair(ids[2]);
        ingest_records(&state, &endpoint, Vec::new(), vec![receipt]).await;
        ingest_records(&state, &endpoint, vec![captured], Vec::new()).await;

        for id in ids {
            assert_eq!(
                stored_attempt(&state, id).await.provenance,
                ProvenanceSource::Mediated,
                "{id} before a restart"
            );
        }
    }

    let restarted = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    for id in ids {
        assert_eq!(
            stored_attempt(&restarted, id).await.provenance,
            ProvenanceSource::Mediated,
            "{id} after a restart"
        );
    }
    drop(restarted);
    let _ = std::fs::remove_dir_all(&dir);
}
