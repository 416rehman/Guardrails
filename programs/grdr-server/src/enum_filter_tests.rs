// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Generated enum parity, AIP-160 filter validation, and no-hardcoding invariant tests (#539).

use std::collections::{BTreeMap, BTreeSet};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use jiff::Timestamp;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use grdr_core::policy;
use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, ApprovalRequest, ApprovalState, ArtifactEntry,
    HookProtection, ArtifactKind, ArtifactScope, AssuranceLevel, AssuranceRecord, ControlPoint, ControlStrength,
    Device, DiscoveredAgent, Finding, FindingClass, FindingLifecycle, FindingSeverity,
    InstallProfile, KillSwitchState, McpServerEntry, OnFailure, ProvenanceSource, SessionSummary,
    SpanKind, TamperGrade, Visibility,
};
use grdr_proto::common::{
    ACTION_CLASS_VALUES, APPROVAL_GRADE_VALUES, APPROVAL_STATUS_VALUES, ARTIFACT_KIND_VALUES,
    AGENT_PROTECTION_VALUES, ARTIFACT_SCOPE_VALUES, ASSURANCE_LEVEL_VALUES, FILTERABLE_ENUM_FIELDS, FINDING_CLASS_VALUES,
    FINDING_LIFECYCLE_VALUES, FINDING_SEVERITY_VALUES, INSTALL_PROFILE_VALUES, RISK_TIER_VALUES,
};
use grdr_proto::enum_table::EnumValueTable;

use crate::aip::collections::{
    AGENT_FILTERS, ARTIFACT_FILTERS, DEVICE_FILTERS, SESSION_FILTERS, USER_FILTERS,
};
use crate::aip::collections_ops::{APPROVAL_FILTERS, FINDING_FILTERS, INCIDENT_FILTERS};
use crate::aip::filter::{FilterFieldSpec, FilterFieldType};
use crate::aip::pagination::{OrderSpec, PageBounds, PageContext, paginate_keyset};
use crate::routes;
use crate::store::users::DirectoryUserRecord;
use crate::store::{AppState, StorageBackend};

const CONSOLE_TOK: &str = "Bearer test-console-token";

fn collection_filters(message: &str) -> Option<&'static [FilterFieldSpec]> {
    match message {
        "Device" => Some(DEVICE_FILTERS),
        "DiscoveredAgent" => Some(AGENT_FILTERS),
        "ArtifactEntry" => Some(ARTIFACT_FILTERS),
        "SessionSummary" => Some(SESSION_FILTERS),
        "UserProfile" => Some(USER_FILTERS),
        "ApprovalRequest" => Some(APPROVAL_FILTERS),
        "Finding" => Some(FINDING_FILTERS),
        "Incident" => Some(INCIDENT_FILTERS),
        _ => None,
    }
}

fn collection_tables() -> Vec<(&'static str, &'static [FilterFieldSpec])> {
    vec![
        ("Device", DEVICE_FILTERS),
        ("DiscoveredAgent", AGENT_FILTERS),
        ("ArtifactEntry", ARTIFACT_FILTERS),
        ("SessionSummary", SESSION_FILTERS),
        ("UserProfile", USER_FILTERS),
        ("ApprovalRequest", APPROVAL_FILTERS),
        ("Finding", FINDING_FILTERS),
        ("Incident", INCIDENT_FILTERS),
    ]
}

fn sample_assurance(level: AssuranceLevel) -> AssuranceRecord {
    match level {
        AssuranceLevel::Al0Inventoried => AssuranceRecord {
            visibility: Visibility::Claimed,
            control: ControlStrength::None,
            on_failure: OnFailure::Open,
            tamper: TamperGrade::User,
        },
        AssuranceLevel::Al1Observed => AssuranceRecord {
            visibility: Visibility::Observed,
            control: ControlStrength::None,
            on_failure: OnFailure::Open,
            tamper: TamperGrade::User,
        },
        AssuranceLevel::Al2Guided => AssuranceRecord {
            visibility: Visibility::Observed,
            control: ControlStrength::ScopedBoundary,
            on_failure: OnFailure::Open,
            tamper: TamperGrade::User,
        },
        AssuranceLevel::Al3Contained => AssuranceRecord {
            visibility: Visibility::Observed,
            control: ControlStrength::ScopedBoundary,
            on_failure: OnFailure::Closed,
            tamper: TamperGrade::Admin,
        },
        AssuranceLevel::Al4Enforced => AssuranceRecord {
            visibility: Visibility::CrossChecked,
            control: ControlStrength::MandatoryBoundary,
            on_failure: OnFailure::Closed,
            tamper: TamperGrade::Platform,
        },
    }
}

async fn post_rpc(app: &Router, path: &str, body: Value) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::AUTHORIZATION, CONSOLE_TOK)
                .header("x-grdr-confirm", "confirmed")
                .header(header::CONTENT_TYPE, "application/json")
                .header("connect-protocol-version", "1")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

async fn get_rest(app: &Router, path: &str) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(header::AUTHORIZATION, CONSOLE_TOK)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

struct CollectionEnumCase<'a> {
    rpc_path: &'a str,
    rows_key: &'a str,
    value_path: &'a [&'a str],
    id_path: &'a [&'a str],
    filter_field: &'a str,
    table: &'static EnumValueTable,
    require_every_variant: bool,
}

fn json_str_at<'a>(row: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter()
        .try_fold(row, |cur, key| cur.get(*key))?
        .as_str()
}

fn extract_ids_and_field_values(
    rows: &[Value],
    value_path: &[&str],
    id_path: &[&str],
) -> BTreeMap<String, BTreeSet<String>> {
    let mut by_value: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for row in rows {
        let val = json_str_at(row, value_path).expect("expected string enum field in list row");
        let id = json_str_at(row, id_path).expect("expected string id in list row");
        by_value
            .entry(val.to_owned())
            .or_default()
            .insert(id.to_owned());
    }
    by_value
}

async fn seed_exhaustive_state() -> AppState {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let now = Timestamp::now();
    let packs = vec![policy::essentials_pack()];

    let mut approvals = Vec::new();
    let action_classes = [
        ActionClass::Exec,
        ActionClass::FileRead,
        ActionClass::FileWrite,
        ActionClass::FileDelete,
        ActionClass::NetConnect,
        ActionClass::NetRequest,
        ActionClass::LlmRequest,
        ActionClass::McpConnect,
        ActionClass::McpCall,
        ActionClass::CredUse,
        ActionClass::AgentSpawn,
        ActionClass::ConfigChange,
        ActionClass::Elevate,
        ActionClass::UiAct,
        ActionClass::DataFlow,
    ];
    let grades = [
        ApprovalGrade::G0,
        ApprovalGrade::G1,
        ApprovalGrade::G2,
        ApprovalGrade::G3,
    ];
    for (idx, ac) in action_classes.iter().enumerate() {
        let state_variant = match idx % 4 {
            0 => ApprovalState::Pending {
                expires_at: grdr_model::eval::add_seconds(now, 3600),
            },
            1 => ApprovalState::Approved {
                grant_id: format!("grn-{idx}"),
                scope: grdr_model::GrantScope::Once,
                decided_at: now,
                note: "approved".into(),
            },
            2 => ApprovalState::Denied {
                decided_at: now,
                note: "denied".into(),
            },
            _ => ApprovalState::Expired {
                expired_at: grdr_model::eval::add_seconds(now, -60),
            },
        };
        approvals.push(ApprovalRequest {
            id: format!("apr-enum-{idx:02}"),
            receipt_id: format!("rcpt-enum-{idx:02}"),
            session_id: format!("sess-enum-{}", idx % 4),
            device_id: "dev-enum-01".into(),
            device_name: "enum-host-01".into(),
            agent_name: "claude-code".into(),
            action_class: *ac,
            target: format!("target-{idx}"),
            rule_id: "rule.enum".into(),
            rule_title: "Enum filter parity rule".into(),
            required_grade: grades[idx % grades.len()],
            reason: "test".into(),
            requested_at: now,
            state: state_variant,
        });
    }

    let finding_classes = [
        FindingClass::Threat,
        FindingClass::PolicyViolation,
        FindingClass::Overeager,
        FindingClass::Tamper,
        FindingClass::CoverageGap,
        FindingClass::Other,
    ];
    let severities = [
        FindingSeverity::Low,
        FindingSeverity::Medium,
        FindingSeverity::High,
        FindingSeverity::Critical,
    ];
    let lifecycles = [
        FindingLifecycle::Open,
        FindingLifecycle::Acknowledged,
        FindingLifecycle::Contained,
        FindingLifecycle::Resolved,
    ];
    let mut findings = Vec::new();
    for (idx, fc) in finding_classes.iter().enumerate() {
        let tier_idx = idx % 4;
        findings.push(Finding {
            id: format!("fnd-enum-{idx:02}"),
            session_id: format!("sess-enum-{tier_idx}"),
            device_id: "dev-enum-01".into(),
            device_name: "enum-host-01".into(),
            agent_name: format!("agent-enum-{tier_idx}"),
            class: *fc,
            finding_class_other: None,
            severity: severities[tier_idx],
            lifecycle: lifecycles[tier_idx],
            rule_id: Some("rule.enum".into()),
            title: format!("Finding {idx}"),
            summary: "test finding".into(),
            target: format!("path-{idx}"),
            detected_at: now,
        });
    }
    // Critical user gets two extra critical findings on a separate session to cross CRITICAL risk threshold
    // without overriding the Resolved incident on sess-enum-3.
    for extra in 0..2 {
        findings.push(Finding {
            id: format!("fnd-crit-extra-{extra}"),
            session_id: format!("sess-enum-crit-extra-{extra}"),
            device_id: "dev-enum-01".into(),
            device_name: "enum-host-01".into(),
            agent_name: format!("agent-crit-extra-{extra}"),
            class: FindingClass::Threat,
            finding_class_other: None,
            severity: FindingSeverity::Critical,
            lifecycle: FindingLifecycle::Open,
            rule_id: Some("rule.enum".into()),
            title: "Extra critical".into(),
            summary: "extra critical".into(),
            target: "extra".into(),
            detected_at: now,
        });
    }

    let assurances = [
        AssuranceLevel::Al0Inventoried,
        AssuranceLevel::Al1Observed,
        AssuranceLevel::Al2Guided,
        AssuranceLevel::Al3Contained,
        AssuranceLevel::Al4Enforced,
    ];
    let artifact_kinds = [
        ArtifactKind::Skill,
        ArtifactKind::Rule,
        ArtifactKind::Plugin,
        ArtifactKind::Command,
        ArtifactKind::Subagent,
        ArtifactKind::Other,
    ];
    let artifact_scopes = [
        ArtifactScope::User,
        ArtifactScope::Workspace,
        ArtifactScope::Managed,
    ];
    let protections = [
        HookProtection::Protected,
        HookProtection::NeedsRepair,
        HookProtection::NotProtected,
        HookProtection::NoHookFormat,
    ];
    let mut agents = Vec::new();
    for (idx, level) in assurances.iter().enumerate() {
        let rec = sample_assurance(*level);
        agents.push(DiscoveredAgent {
            id: format!("ag-enum-{idx}"),
            name: format!("Agent {idx}"),
            kind: "claude-code".into(),
            config_path: "~/.claude".into(),
            hook_installed: true,
            mcp_count: 1,
            assurance_level: *level,
            assurance: rec,
            sponsor: Some("Enum User 0".into()),
            detected_at: now,
            protection: protections[idx % protections.len()],
        });
    }
    let mut artifacts = Vec::new();
    for (idx, kind) in artifact_kinds.iter().enumerate() {
        artifacts.push(ArtifactEntry {
            id: format!("art-enum-{idx}"),
            name: format!("artifact-{idx}"),
            kind: *kind,
            kind_other: None,
            scope: artifact_scopes[idx % artifact_scopes.len()],
            source_agent: "Agent 0".into(),
            source_agents: vec!["Agent 0".into()],
            path: format!("/tmp/art-{idx}"),
            content_digest: "abc".into(),
            file_count: 1,
            total_bytes: 64,
            usage_count: 1,
            pinned: false,
            risk_signals: Vec::new(),
            device_id: "dev-enum-01".into(),
            device_name: "enum-host-01".into(),
            user_id: Some("usr-enum-0".into()),
            detected_at: now,
        });
    }

    let devices = vec![
        Device {
            id: "dev-enum-01".into(),
            hostname: "enum-host-01".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            install_profile: InstallProfile::Protected,
            daemon_version: "0.4.0".into(),
            online: true,
            hook_effective: true,
            user_id: Some("usr-enum-3".into()),
            user_display: Some("Critical User".into()),
            agents,
            mcp_servers: vec![McpServerEntry {
                name: "fs".into(),
                transport: "stdio".into(),
                command: "fs".into(),
                source_agent: "Agent 0".into(),
                source_agents: vec!["Agent 0".into()],
                config_path: "~/.mcp".into(),
                pinned: true,
            }],
            artifacts,
            last_seen: now,
            public_key: None,
            last_refusal: None,
        },
        Device {
            id: "dev-enum-02".into(),
            hostname: "enum-host-02".into(),
            os: "macos".into(),
            arch: "arm64".into(),
            install_profile: InstallProfile::User,
            daemon_version: "0.4.0".into(),
            online: false,
            hook_effective: false,
            user_id: Some("usr-enum-0".into()),
            user_display: Some("Low User".into()),
            agents: Vec::new(),
            mcp_servers: Vec::new(),
            artifacts: Vec::new(),
            last_seen: now,
            public_key: None,
            last_refusal: None,
        },
    ];

    let mut attempts = Vec::new();
    let mut receipts = Vec::new();
    let session_specs = [
        (
            "sess-enum-0",
            "usr-enum-0",
            ControlPoint::Hook,
            ProvenanceSource::Claimed,
        ),
        (
            "sess-enum-1",
            "usr-enum-1",
            ControlPoint::Hook,
            ProvenanceSource::Observed,
        ),
        (
            "sess-enum-2",
            "usr-enum-2",
            ControlPoint::Proxy,
            ProvenanceSource::Mediated,
        ),
        (
            "sess-enum-3",
            "usr-enum-3",
            ControlPoint::Sandbox,
            ProvenanceSource::Reconciled,
        ),
    ];
    for (idx, (sess_id, uid, cp, prov)) in session_specs.iter().enumerate() {
        let count = if matches!(idx, 1..=3) { 2 } else { 1 };
        for sub in 0..count {
            let attempt = ActionAttempt {
                id: format!("att-enum-{idx}-{sub}"),
                session_id: (*sess_id).into(),
                device_id: "dev-enum-01".into(),
                device_name: "enum-host-01".into(),
                agent_name: format!("agent-enum-{idx}"),
                action_class: ActionClass::Exec,
                control_point: *cp,
                target: "echo ok".into(),
                summary: "enum session test".into(),
                timestamp: now,
                user_id: Some((*uid).into()),
                user_display: Some((*uid).into()),
                turn_index: 1,
                span_id: None,
                parent_span_id: None,
                span_kind: SpanKind::ExecuteTool,
                duration_ms: 10,
                provenance: *prov,
                secondary_actions: Vec::new(),
                skill_used: None,
                compaction: false,
                workload: None,
                attributes: Default::default(),
            };
            let mut receipt =
                policy::evaluate(&attempt, &packs, &[], &KillSwitchState::Inactive, now);
            if matches!(idx, 1..=3) {
                receipt.verdict = grdr_model::Verdict::Deny;
            }
            attempts.push(attempt);
            receipts.push(receipt);
        }
    }

    let directory = vec![
        DirectoryUserRecord {
            id: "usr-enum-0".into(),
            display_name: "Low User".into(),
            email: "low@example.test".into(),
            department: "Eng".into(),
            idp_source: "Okta".into(),
            pseudonym_id: "prn_0".into(),
        },
        DirectoryUserRecord {
            id: "usr-enum-1".into(),
            display_name: "Elevated User".into(),
            email: "elevated@example.test".into(),
            department: "Eng".into(),
            idp_source: "Okta".into(),
            pseudonym_id: "prn_1".into(),
        },
        DirectoryUserRecord {
            id: "usr-enum-2".into(),
            display_name: "High User".into(),
            email: "high@example.test".into(),
            department: "Eng".into(),
            idp_source: "Okta".into(),
            pseudonym_id: "prn_2".into(),
        },
        DirectoryUserRecord {
            id: "usr-enum-3".into(),
            display_name: "Critical User".into(),
            email: "critical@example.test".into(),
            department: "Eng".into(),
            idp_source: "Okta".into(),
            pseudonym_id: "prn_3".into(),
        },
    ];

    state.seed_demo_credentials(&devices).unwrap();
    {
        let mut guard = state.inner.write().await;
        guard.user_directory = directory;
        guard.devices = devices;
        guard.attempts = attempts;
        guard.receipts = receipts;
        guard.approvals = approvals;
        guard.findings = findings;
    }
    state
}

#[test]
fn generated_descriptor_enum_fields_match_aip_collection_specs() {
    let tables = collection_tables();
    for field in FILTERABLE_ENUM_FIELDS {
        let Some(specs) = collection_filters(field.message) else {
            continue;
        };
        let spec = specs
            .iter()
            .find(|s| s.name == field.field)
            .unwrap_or_else(|| {
                panic!(
                    "collection {} missing filter spec for proto filterable enum field {}",
                    field.message, field.field
                )
            });
        match spec.ty {
            FilterFieldType::Enum(actual) => {
                assert!(
                    std::ptr::eq(actual, field.table),
                    "{}.{} uses wrong EnumValueTable ({} vs {})",
                    field.message,
                    field.field,
                    actual.enum_name,
                    field.table.enum_name
                );
            }
            other => panic!(
                "{}.{} must use FilterFieldType::Enum, found {:?}",
                field.message, field.field, other
            ),
        }
    }

    for (msg, specs) in tables {
        for spec in specs {
            if let FilterFieldType::Enum(table) = spec.ty {
                assert!(
                    FILTERABLE_ENUM_FIELDS.iter().any(|f| {
                        f.message == msg && f.field == spec.name && std::ptr::eq(f.table, table)
                    }),
                    "{msg}.{} is FilterFieldType::Enum but missing from proto FILTERABLE_ENUM_FIELDS",
                    spec.name
                );
            }
        }
    }
}

#[test]
fn no_hand_written_enum_value_strings_remain_in_aip_collections() {
    let sources = [
        ("collections_ops.rs", include_str!("aip/collections_ops.rs")),
        ("collections.rs", include_str!("aip/collections.rs")),
        (
            "collections_activity.rs",
            include_str!("aip/collections_activity.rs"),
        ),
    ];
    for (file, src) in sources {
        for forbidden_fn in [
            "action_class_str",
            "grade_str",
            "approval_status_str",
            "finding_class_str",
            "severity_str",
            "lifecycle_str",
            "install_profile_str",
            "assurance_str",
            "risk_tier_str",
        ] {
            assert!(
                !src.contains(forbidden_fn),
                "{file} still contains hand-written helper {forbidden_fn}"
            );
        }
        for field in FILTERABLE_ENUM_FIELDS {
            for entry in field.table.entries {
                let quoted_proto = format!("\"{}\"", entry.proto_name);
                let quoted_wire = format!("\"{}\"", entry.wire_name);
                assert!(
                    !src.contains(&quoted_proto),
                    "{file} contains hand-written proto string {quoted_proto}"
                );
                assert!(
                    !src.contains(&quoted_wire),
                    "{file} contains hand-written wire string {quoted_wire}"
                );
            }
        }
    }
}

async fn assert_collection_enum_roundtrip(app: &Router, case: &CollectionEnumCase<'_>) {
    let (status, full) = post_rpc(app, case.rpc_path, json!({ "pageSize": 200 })).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{} unfiltered failed: {full}",
        case.rpc_path
    );
    let rows = full[case.rows_key]
        .as_array()
        .unwrap_or_else(|| panic!("{} missing {} array", case.rpc_path, case.rows_key));
    assert!(!rows.is_empty(), "{} returned 0 rows", case.rpc_path);

    let by_proto = extract_ids_and_field_values(rows, case.value_path, case.id_path);
    if case.require_every_variant {
        for entry in case.table.entries {
            assert!(
                by_proto.contains_key(entry.proto_name),
                "{} seeded data missing variant {} for {}",
                case.rpc_path,
                entry.proto_name,
                case.filter_field
            );
        }
    }

    for (returned_value, expected_ids) in &by_proto {
        let entry = case
            .table
            .resolve_filter_value(returned_value)
            .unwrap_or_else(|| {
                panic!(
                    "{} returned {returned_value} for {}, missing from {}",
                    case.rpc_path, case.filter_field, case.table.enum_name
                )
            });
        assert_eq!(entry.proto_name, returned_value);

        for filter_expr in [
            format!("{} = {returned_value}", case.filter_field),
            format!("{} = \"{returned_value}\"", case.filter_field),
            format!("{} = {}", case.filter_field, entry.wire_name),
            format!("{} = \"{}\"", case.filter_field, entry.wire_name),
        ] {
            let (st, filtered) = post_rpc(
                app,
                case.rpc_path,
                json!({ "pageSize": 200, "filter": filter_expr }),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::OK,
                "{} failed for `{filter_expr}`: {filtered}",
                case.rpc_path
            );
            let f_rows = filtered[case.rows_key].as_array().unwrap();
            let got_ids: BTreeSet<String> = f_rows
                .iter()
                .map(|r| json_str_at(r, case.id_path).unwrap().to_owned())
                .collect();
            assert_eq!(
                &got_ids, expected_ids,
                "{} `{filter_expr}` returned {got_ids:?}, expected {expected_ids:?}",
                case.rpc_path
            );
        }
    }
}

#[tokio::test]
async fn list_filters_accept_every_returned_enum_value_and_short_form() {
    let state = seed_exhaustive_state().await;
    let app = routes::build_router(state, None);

    let cases = [
        CollectionEnumCase {
            rpc_path: "/grdr.api.response.v1alpha1.ResponseService/ListApprovals",
            rows_key: "approvals",
            value_path: &["actionClass"],
            id_path: &["id"],
            filter_field: "action_class",
            table: &ACTION_CLASS_VALUES,
            require_every_variant: true,
        },
        CollectionEnumCase {
            rpc_path: "/grdr.api.response.v1alpha1.ResponseService/ListApprovals",
            rows_key: "approvals",
            value_path: &["requiredGrade"],
            id_path: &["id"],
            filter_field: "required_grade",
            table: &APPROVAL_GRADE_VALUES,
            require_every_variant: true,
        },
        CollectionEnumCase {
            rpc_path: "/grdr.api.response.v1alpha1.ResponseService/ListApprovals",
            rows_key: "approvals",
            value_path: &["status"],
            id_path: &["id"],
            filter_field: "status",
            table: &APPROVAL_STATUS_VALUES,
            require_every_variant: true,
        },
        CollectionEnumCase {
            rpc_path: "/grdr.api.response.v1alpha1.ResponseService/ListFindings",
            rows_key: "findings",
            value_path: &["findingClass"],
            id_path: &["id"],
            filter_field: "finding_class",
            table: &FINDING_CLASS_VALUES,
            require_every_variant: true,
        },
        CollectionEnumCase {
            rpc_path: "/grdr.api.response.v1alpha1.ResponseService/ListFindings",
            rows_key: "findings",
            value_path: &["severity"],
            id_path: &["id"],
            filter_field: "severity",
            table: &FINDING_SEVERITY_VALUES,
            require_every_variant: true,
        },
        CollectionEnumCase {
            rpc_path: "/grdr.api.response.v1alpha1.ResponseService/ListFindings",
            rows_key: "findings",
            value_path: &["lifecycle"],
            id_path: &["id"],
            filter_field: "lifecycle",
            table: &FINDING_LIFECYCLE_VALUES,
            require_every_variant: true,
        },
        CollectionEnumCase {
            rpc_path: "/grdr.api.response.v1alpha1.ResponseService/ListIncidents",
            rows_key: "incidents",
            value_path: &["severity"],
            id_path: &["id"],
            filter_field: "severity",
            table: &FINDING_SEVERITY_VALUES,
            require_every_variant: true,
        },
        CollectionEnumCase {
            rpc_path: "/grdr.api.response.v1alpha1.ResponseService/ListIncidents",
            rows_key: "incidents",
            value_path: &["lifecycle"],
            id_path: &["id"],
            filter_field: "lifecycle",
            table: &FINDING_LIFECYCLE_VALUES,
            require_every_variant: true,
        },
        CollectionEnumCase {
            rpc_path: "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices",
            rows_key: "devices",
            value_path: &["installProfile"],
            id_path: &["id"],
            filter_field: "install_profile",
            table: &INSTALL_PROFILE_VALUES,
            require_every_variant: true,
        },
        CollectionEnumCase {
            rpc_path: "/grdr.api.inventory.v1alpha1.InventoryService/ListAgents",
            rows_key: "items",
            value_path: &["agent", "assuranceLevel"],
            id_path: &["agent", "id"],
            filter_field: "assurance_level",
            table: &ASSURANCE_LEVEL_VALUES,
            require_every_variant: true,
        },
        CollectionEnumCase {
            rpc_path: "/grdr.api.inventory.v1alpha1.InventoryService/ListAgents",
            rows_key: "items",
            value_path: &["agent", "protection"],
            id_path: &["agent", "id"],
            filter_field: "protection",
            table: &AGENT_PROTECTION_VALUES,
            require_every_variant: true,
        },
        CollectionEnumCase {
            rpc_path: "/grdr.api.inventory.v1alpha1.InventoryService/ListArtifacts",
            rows_key: "artifacts",
            value_path: &["kind"],
            id_path: &["id"],
            filter_field: "kind",
            table: &ARTIFACT_KIND_VALUES,
            require_every_variant: true,
        },
        CollectionEnumCase {
            rpc_path: "/grdr.api.inventory.v1alpha1.InventoryService/ListArtifacts",
            rows_key: "artifacts",
            value_path: &["scope"],
            id_path: &["id"],
            filter_field: "scope",
            table: &ARTIFACT_SCOPE_VALUES,
            require_every_variant: true,
        },
        CollectionEnumCase {
            rpc_path: "/grdr.api.activity.v1alpha1.SessionService/ListSessions",
            rows_key: "sessions",
            value_path: &["assuranceLevel"],
            id_path: &["id"],
            filter_field: "assurance_level",
            table: &ASSURANCE_LEVEL_VALUES,
            require_every_variant: false,
        },
        CollectionEnumCase {
            rpc_path: "/grdr.api.tenancy.v1alpha1.UserService/ListUsers",
            rows_key: "users",
            value_path: &["riskTier"],
            id_path: &["id"],
            filter_field: "risk_tier",
            table: &RISK_TIER_VALUES,
            require_every_variant: true,
        },
    ];
    for case in &cases {
        assert_collection_enum_roundtrip(&app, case).await;
    }

    // Also verify REST endpoint parity and SessionSummary across all 5 AssuranceLevels.
    let (rest_st, rest_val) = get_rest(
        &app,
        "/v1/approvals?filter=status%3DAPPROVAL_STATUS_PENDING",
    )
    .await;
    assert_eq!(rest_st, StatusCode::OK, "{rest_val}");
    assert!(!rest_val["approvals"].as_array().unwrap().is_empty());

    let session_items: Vec<SessionSummary> = ASSURANCE_LEVEL_VALUES
        .entries
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            let level = match entry.number {
                1 => AssuranceLevel::Al0Inventoried,
                2 => AssuranceLevel::Al1Observed,
                3 => AssuranceLevel::Al2Guided,
                4 => AssuranceLevel::Al3Contained,
                _ => AssuranceLevel::Al4Enforced,
            };
            SessionSummary {
                id: format!("s-{i}"),
                device_id: "d-1".into(),
                device_name: "host".into(),
                agent_name: "claude".into(),
                user_id: None,
                user_display: None,
                turn_count: 1,
                parent_session_id: None,
                started_at: Timestamp::now(),
                last_activity: Timestamp::now(),
                total_actions: 1,
                blocked_count: 0,
                step_up_count: 0,
                watch_hits: 0,
                assurance_level: level,
                labels: Vec::new(),
            }
        })
        .collect();
    let key = grdr_crypto::SigningKeypair::generate()
        .unwrap()
        .derive_aead_key("test-session-filter");
    let limits = grdr_schema::limits::load_embedded_limits().unwrap();
    let now = Timestamp::now();
    for entry in ASSURANCE_LEVEL_VALUES.entries {
        let p_filter = format!("assurance_level = {}", entry.proto_name);
        let w_filter = format!("assurance_level = {}", entry.wire_name);
        let bounds = PageBounds {
            default: 20,
            max: 50,
        };
        let p_ctx = PageContext {
            tenant: "org-test",
            principal: "op-test",
            method: "ListSessions",
            page_size: 20,
            page_bounds: bounds,
            page_token: "",
            filter: &p_filter,
            filter_limits: &limits.filter,
            order_by: "",
            binding: "",
            hwm: 1,
            now,
        };
        let p_page = paginate_keyset(
            session_items.clone(),
            &p_ctx,
            &key,
            SESSION_FILTERS,
            &["id"],
            OrderSpec {
                field: "id",
                desc: false,
            },
        )
        .unwrap();
        let w_ctx = PageContext {
            filter: &w_filter,
            ..p_ctx
        };
        let w_page = paginate_keyset(
            session_items.clone(),
            &w_ctx,
            &key,
            SESSION_FILTERS,
            &["id"],
            OrderSpec {
                field: "id",
                desc: false,
            },
        )
        .unwrap();
        assert_eq!(p_page.items.len(), 1);
        assert_eq!(p_page.items[0].id, w_page.items[0].id);
    }
}

#[tokio::test]
async fn unknown_enum_filter_values_return_http_400_with_accepted_values() {
    let state = seed_exhaustive_state().await;
    let app = routes::build_router(state, None);

    let cases: &[(&str, &str, &EnumValueTable, &str)] = &[
        (
            "/grdr.api.response.v1alpha1.ResponseService/ListApprovals",
            "status",
            &APPROVAL_STATUS_VALUES,
            "bogus_status",
        ),
        (
            "/grdr.api.response.v1alpha1.ResponseService/ListApprovals",
            "action_class",
            &ACTION_CLASS_VALUES,
            "file_read",
        ),
        (
            "/grdr.api.response.v1alpha1.ResponseService/ListApprovals",
            "required_grade",
            &APPROVAL_GRADE_VALUES,
            "g9",
        ),
        (
            "/grdr.api.response.v1alpha1.ResponseService/ListFindings",
            "finding_class",
            &FINDING_CLASS_VALUES,
            "unknown_class",
        ),
        (
            "/grdr.api.response.v1alpha1.ResponseService/ListFindings",
            "severity",
            &FINDING_SEVERITY_VALUES,
            "urgent",
        ),
        (
            "/grdr.api.response.v1alpha1.ResponseService/ListFindings",
            "lifecycle",
            &FINDING_LIFECYCLE_VALUES,
            "closed",
        ),
        (
            "/grdr.api.response.v1alpha1.ResponseService/ListIncidents",
            "severity",
            &FINDING_SEVERITY_VALUES,
            "urgent",
        ),
        (
            "/grdr.api.response.v1alpha1.ResponseService/ListIncidents",
            "lifecycle",
            &FINDING_LIFECYCLE_VALUES,
            "closed",
        ),
        (
            "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices",
            "install_profile",
            &INSTALL_PROFILE_VALUES,
            "admin",
        ),
        (
            "/grdr.api.inventory.v1alpha1.InventoryService/ListAgents",
            "assurance_level",
            &ASSURANCE_LEVEL_VALUES,
            "al9",
        ),
        (
            "/grdr.api.inventory.v1alpha1.InventoryService/ListArtifacts",
            "kind",
            &ARTIFACT_KIND_VALUES,
            "unknown_kind",
        ),
        (
            "/grdr.api.inventory.v1alpha1.InventoryService/ListArtifacts",
            "scope",
            &ARTIFACT_SCOPE_VALUES,
            "global",
        ),
        (
            "/grdr.api.activity.v1alpha1.SessionService/ListSessions",
            "assurance_level",
            &ASSURANCE_LEVEL_VALUES,
            "al9",
        ),
        (
            "/grdr.api.tenancy.v1alpha1.UserService/ListUsers",
            "risk_tier",
            &RISK_TIER_VALUES,
            "extreme",
        ),
    ];

    for (rpc_path, field, table, bad_value) in cases {
        for bad in [*bad_value, table.unspecified_name] {
            let filter_expr = format!("{field} = {bad}");
            let (status, err) = post_rpc(&app, rpc_path, json!({ "filter": filter_expr })).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "expected 400 for {rpc_path} `{filter_expr}`, got {status}: {err}"
            );
            assert_eq!(
                err["details"][0]["debug"]["reason"].as_str(),
                Some("INVALID_FILTER"),
                "{err}"
            );
            let msg = err["message"].as_str().unwrap_or("");
            for entry in table.entries {
                assert!(
                    msg.contains(entry.proto_name) && msg.contains(entry.wire_name),
                    "{rpc_path} `{filter_expr}` error `{msg}` missing {} ({})",
                    entry.proto_name,
                    entry.wire_name
                );
            }
        }
    }

    let (op_status, op_err) = post_rpc(
        &app,
        "/grdr.api.response.v1alpha1.ResponseService/ListApprovals",
        json!({ "filter": "status > pending" }),
    )
    .await;
    assert_eq!(op_status, StatusCode::BAD_REQUEST, "{op_err}");
    assert_eq!(
        op_err["details"][0]["debug"]["reason"].as_str(),
        Some("INVALID_FILTER")
    );
}
