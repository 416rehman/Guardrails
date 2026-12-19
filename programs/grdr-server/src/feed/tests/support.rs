// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::routing::post;
use grdr_egress::OrgEgressSettings;
use grdr_integrations::notifications::{NotificationChannelKind, QuietHoursPolicy};
use grdr_integrations::outbox::{ExportStream, OutboxLimits};
use grdr_model::{
    ActionClass, ApprovalGrade, ApprovalRequest, ApprovalState, AuditEntry, ControlPoint,
    DecisionReceipt, Finding, FindingClass, FindingLifecycle, FindingSeverity, Verdict,
};
use grdr_ports::OrgId;
use jiff::Timestamp;
use tokio::net::TcpListener;

use crate::feed::FeedSubscription;
use crate::feed::subscription::NotifyPreferences;
use crate::store::organisation_tests::FIXTURE_ID;
use crate::store::outbox::OutboxWorker;
use crate::store::outbox::bootstrap::resolve_org_id;
use crate::store::outbox::dispatch::{
    OutboxDestinationSpec, OutboxDispatchPayload, OutboxSinkKind, ensure_dest_queue_with_limits,
};
use crate::store::{AppState, StorageBackend};

pub(super) const CONSOLE_URL: &str = "https://console.example.test";

pub(super) type Captured = Arc<Mutex<Vec<String>>>;

pub(super) async fn capture_server() -> (SocketAddr, Captured) {
    let captured: Captured = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&captured);
    let app = Router::new().route(
        "/hook",
        post(move |body: String| {
            let sink = Arc::clone(&sink);
            async move {
                sink.lock().expect("lock").push(body);
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, captured)
}

pub(super) fn destination(
    id: &str,
    addr: SocketAddr,
    sink_kind: OutboxSinkKind,
    feed: FeedSubscription,
) -> OutboxDestinationSpec {
    OutboxDestinationSpec {
        destination_id: id.to_owned(),
        endpoint_url: format!("http://{addr}/hook"),
        host_constraints: Vec::new(),
        sink_kind,
        paused: false,
        feed,
    }
}

pub(super) fn subscription(streams: &[ExportStream]) -> FeedSubscription {
    FeedSubscription {
        streams: streams.iter().copied().collect::<BTreeSet<_>>(),
        min_severity: None,
        notify: None,
        email: None,
    }
}

pub(super) fn finding(id: &str, severity: FindingSeverity) -> Finding {
    Finding {
        organisation: Some(FIXTURE_ID.to_owned()),
        id: id.to_owned(),
        session_id: "sess-1".to_owned(),
        device_id: "dev-1".to_owned(),
        device_name: "laptop".to_owned(),
        agent_name: "agent".to_owned(),
        class: FindingClass::Threat,
        finding_class_other: None,
        severity,
        lifecycle: FindingLifecycle::Open,
        rule_id: Some("rule.test".to_owned()),
        title: "Credential read".to_owned(),
        summary: "Read a credential store".to_owned(),
        target: "~/.aws/credentials".to_owned(),
        detected_at: Timestamp::now(),
    }
}

pub(super) fn pending_approval(id: &str) -> ApprovalRequest {
    ApprovalRequest {
        organisation: Some(FIXTURE_ID.to_owned()),
        requested_by: Some("agent-session".to_owned()),
        id: id.to_owned(),
        receipt_id: "rcpt-1".to_owned(),
        session_id: "sess-1".to_owned(),
        device_id: "dev-1".to_owned(),
        device_name: "laptop".to_owned(),
        agent_name: "agent".to_owned(),
        action_class: ActionClass::Exec,
        target: "rm -rf build".to_owned(),
        rule_id: "rule.ask".to_owned(),
        rule_title: "Delete build output".to_owned(),
        required_grade: ApprovalGrade::G1,
        reason: "Needs a person".to_owned(),
        requested_at: Timestamp::now(),
        state: ApprovalState::Pending {
            expires_at: Timestamp::now(),
        },
    }
}

pub(super) fn audit(id: &str) -> AuditEntry {
    AuditEntry {
        organisation: Some(FIXTURE_ID.to_owned()),
        id: id.to_owned(),
        timestamp: Timestamp::now(),
        kind: "policy.updated".to_owned(),
        actor: "admin".to_owned(),
        summary: "Updated a pack".to_owned(),
        target: "pack-1".to_owned(),
        policy_change: None,
    }
}

pub(super) fn denied_receipt(id: &str) -> DecisionReceipt {
    DecisionReceipt {
        receipt_id: id.to_owned(),
        attempt_id: "att-1".to_owned(),
        session_id: "sess-1".to_owned(),
        device_id: "dev-1".to_owned(),
        agent_name: "agent".to_owned(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Connector,
        target: "cat ~/.aws/credentials".to_owned(),
        verdict: Verdict::Deny,
        would_be: None,
        rule_id: Some("rule.test".to_owned()),
        pack_id: None,
        mode_applied: None,
        grant_id: None,
        reason: "Blocked".to_owned(),
        next_step: "Ask an admin".to_owned(),
        receipt_digest: "digest".to_owned(),
        decided_at: Timestamp::now(),
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    }
}

pub(super) fn quiet_off() -> QuietHoursPolicy {
    QuietHoursPolicy {
        enabled: false,
        start_hour_utc: 0,
        end_hour_utc: 0,
        bypass_for_tamper: false,
    }
}

pub(super) fn notify_preferences(quiet: QuietHoursPolicy) -> NotifyPreferences {
    NotifyPreferences {
        finding_path: "/findings/{id}".to_owned(),
        approval_path: "/approvals/{id}".to_owned(),
        buttons_enabled: false,
        quiet,
    }
}

pub(super) fn slack_destination(
    addr: SocketAddr,
    quiet: QuietHoursPolicy,
) -> OutboxDestinationSpec {
    destination(
        "chat",
        addr,
        OutboxSinkKind::Notification {
            channel: NotificationChannelKind::Slack,
            routing_key_secret: None,
            signing: None,
        },
        FeedSubscription {
            streams: BTreeSet::from([ExportStream::Finding, ExportStream::Approval]),
            min_severity: None,
            notify: Some(notify_preferences(quiet)),
            email: None,
        },
    )
}

pub(super) async fn started_state() -> (AppState, Arc<OutboxWorker>, OrgId) {
    let mut state = AppState::init(StorageBackend::Memory, false).expect("state");
    state.ephemeral_outbox = true;
    state
        .apply_egress_declaration(
            vec![(
                FIXTURE_ID,
                OrgEgressSettings {
                    allowed_internal_ranges: vec!["127.0.0.0/8".to_owned()],
                    ..OrgEgressSettings::default()
                },
            )],
            "test",
        )
        .await
        .expect("egress");
    state
        .feed
        .set_console_base_url(CONSOLE_URL)
        .expect("console url");
    state.start_event_feed().await.expect("feed");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = resolve_org_id(FIXTURE_ID).expect("org");
    (state, worker, org)
}

pub(super) fn device(id: &str, user_id: Option<&str>) -> grdr_model::Device {
    grdr_model::Device {
        id: id.to_owned(),
        hostname: format!("{id}.acme.example"),
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        install_profile: grdr_model::InstallProfile::Protected,
        daemon_version: "0.1.0".to_owned(),
        online: true,
        hook_effective: true,
        agents: Vec::new(),
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
        user_id: user_id.map(ToOwned::to_owned),
        user_display: None,
        last_seen: Timestamp::now(),
        public_key: None,
        last_refusal: None,
    }
}

pub(super) fn empty_envelopes() -> OutboxDispatchPayload {
    OutboxDispatchPayload::ExportEnvelopes {
        envelopes: Vec::new(),
    }
}

pub(super) fn webhook(
    addr: std::net::SocketAddr,
    streams: &[ExportStream],
) -> OutboxDestinationSpec {
    destination(
        "siem",
        addr,
        OutboxSinkKind::WebhookEd25519,
        subscription(streams),
    )
}

pub(super) fn limit_queue_to_one(worker: &OutboxWorker, org: &grdr_ports::OrgId) {
    let mut guard = worker.lock_engine().expect("engine");
    let org_state = guard.orgs.entry(org.clone()).or_default();
    ensure_dest_queue_with_limits(
        &mut org_state.queues,
        "siem",
        OutboxLimits {
            max_items: 1,
            max_cursors: 1,
            ..crate::store::outbox::tuning::tuning()
                .expect("tuning")
                .queue_limits()
        },
    )
    .expect("queue");
}
