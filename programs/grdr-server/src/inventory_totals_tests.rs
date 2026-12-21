// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Inventory totals and artifact filters stay correct past one page of devices (#326).

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use jiff::Timestamp;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use grdr_model::{
    ArtifactEntry, ArtifactKind, ArtifactRiskSignal, ArtifactScope, AssuranceLevel,
    AssuranceRecord, ControlStrength, Device, DiscoveredAgent, FindingSeverity, InstallProfile,
    McpServerEntry, OnFailure, TamperGrade, Visibility,
};
use grdr_proto::descriptor::{
    DescriptorSet, MessageDescriptor, load_embedded_descriptor_set, read_varint_option,
    resolve_options_extensions,
};

use crate::aip::collections::{AGENT_FILTERS, ARTIFACT_FILTERS, DEVICE_FILTERS, MCP_FILTERS};
use crate::aip::filter::FilterFieldSpec;
use crate::routes;
use crate::store::{AppState, StorageBackend};

const CONSOLE_TOKEN: &str = "Bearer test-console-token";
const SUMMARY_RPC: &str = "/grdr.api.inventory.v1alpha1.InventoryService/GetInventorySummary";
const ARTIFACTS_RPC: &str = "/grdr.api.inventory.v1alpha1.InventoryService/ListArtifacts";
const COMMON_PACKAGE: &str = "grdr.common.v1alpha1";

const DEVICE_TOTAL: usize = 500;
const ARTIFACTS_PER_DEVICE: usize = 3;
const PAGE: u64 = 25;

fn assurance(level: AssuranceLevel) -> AssuranceRecord {
    let contained = matches!(level, AssuranceLevel::Al3Contained);
    AssuranceRecord {
        visibility: Visibility::Observed,
        control: if contained {
            ControlStrength::ScopedBoundary
        } else {
            ControlStrength::None
        },
        on_failure: if contained {
            OnFailure::Closed
        } else {
            OnFailure::Open
        },
        tamper: TamperGrade::User,
    }
}

fn agent(
    device: usize,
    kind: &str,
    hook_installed: bool,
    level: AssuranceLevel,
) -> DiscoveredAgent {
    DiscoveredAgent {
        id: format!("agent-{device}-{kind}"),
        name: kind.to_owned(),
        kind: kind.to_owned(),
        config_path: format!("/home/u/.{kind}"),
        hook_installed,
        mcp_count: 1,
        assurance: assurance(level),
        assurance_level: level,
        sponsor: None,
        detected_at: Timestamp::UNIX_EPOCH,
    }
}

fn digest_of(device: usize, slot: usize) -> String {
    format!("{:064x}", device * ARTIFACTS_PER_DEVICE + slot)
}

fn artifact_signals(device: usize, slot: usize) -> Vec<ArtifactRiskSignal> {
    match slot {
        0 => vec![ArtifactRiskSignal {
            rule_id: "has-scripts".into(),
            severity: FindingSeverity::Medium,
            message: "Contains scripts.".into(),
        }],
        1 if device.is_multiple_of(10) => vec![ArtifactRiskSignal {
            rule_id: "bidi-obfuscation".into(),
            severity: FindingSeverity::High,
            message: "Contains bidirectional controls.".into(),
        }],
        _ => Vec::new(),
    }
}

fn artifact(device: usize, slot: usize) -> ArtifactEntry {
    ArtifactEntry {
        id: format!("art-{device}-{slot}"),
        name: format!("skill-{device}-{slot}"),
        kind: ArtifactKind::Skill,
        kind_other: None,
        scope: ArtifactScope::User,
        source_agent: "claude".into(),
        source_agents: vec!["claude".into()],
        path: format!("/home/u/.claude/skills/{slot}"),
        content_digest: digest_of(device, slot),
        file_count: 1,
        total_bytes: 64,
        usage_count: u32::try_from(device * ARTIFACTS_PER_DEVICE + slot).unwrap_or(u32::MAX),
        pinned: slot == 2,
        risk_signals: artifact_signals(device, slot),
        device_id: format!("dev-{device:04}"),
        device_name: format!("host-{device:04}"),
        user_id: None,
        parent_id: None,
        version: None,
        source_marketplace: None,
        enabled: None,
        link_target: None,
        scan_incomplete: false,
        detected_at: Timestamp::UNIX_EPOCH,
    }
}

fn device(index: usize) -> Device {
    let sandboxed = index.is_multiple_of(5);
    Device {
        id: format!("dev-{index:04}"),
        hostname: format!("host-{index:04}"),
        os: "linux".into(),
        arch: "x86_64".into(),
        install_profile: InstallProfile::User,
        daemon_version: "0.4.0".into(),
        online: !index.is_multiple_of(3),
        hook_effective: false,
        agents: vec![
            agent(
                index,
                "claude",
                index.is_multiple_of(2),
                AssuranceLevel::Al2Guided,
            ),
            agent(
                index,
                "cursor",
                false,
                if sandboxed {
                    AssuranceLevel::Al3Contained
                } else {
                    AssuranceLevel::Al1Observed
                },
            ),
        ],
        mcp_servers: vec![McpServerEntry {
            name: "fs".into(),
            transport: if index.is_multiple_of(2) {
                "stdio"
            } else {
                "http"
            }
            .into(),
            command: "fs".into(),
            source_agent: "claude".into(),
            source_agents: vec!["claude".into()],
            config_path: "~/.mcp".into(),
            pinned: index.is_multiple_of(4),
        }],
        artifacts: (0..ARTIFACTS_PER_DEVICE)
            .map(|slot| artifact(index, slot))
            .collect(),
        user_id: None,
        user_display: None,
        last_seen: Timestamp::UNIX_EPOCH,
        public_key: None,
        last_refusal: None,
    }
}

async fn fleet_app() -> Router {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let devices: Vec<Device> = (0..DEVICE_TOTAL).map(device).collect();
    state.seed_demo_credentials(&devices).unwrap();
    state.inner.write().await.devices = devices;
    routes::build_router(state, None)
}

async fn call(app: &Router, path: &str, body: Value, token: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1");
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, token);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn artifacts(app: &Router, filter: &str, order_by: &str) -> Value {
    let (status, body) = call(
        app,
        ARTIFACTS_RPC,
        json!({ "pageSize": PAGE, "filter": filter, "orderBy": order_by }),
        Some(CONSOLE_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filter}: {body}");
    body
}

fn number(value: &Value) -> u64 {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        .unwrap_or_default()
}

fn total_of(page: &Value) -> u64 {
    number(&page["pageInfo"]["totalSizeEstimate"])
}

fn rows_of(page: &Value) -> usize {
    page["artifacts"].as_array().map_or(0, Vec::len)
}

fn count_devices(predicate: impl Fn(usize) -> bool) -> u64 {
    (0..DEVICE_TOTAL).filter(|index| predicate(*index)).count() as u64
}

#[tokio::test]
async fn summary_totals_cover_every_device_not_one_page() {
    let app = fleet_app().await;
    let (status, summary) = call(&app, SUMMARY_RPC, json!({}), Some(CONSOLE_TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{summary}");

    let devices = DEVICE_TOTAL as u64;
    let sandboxed = count_devices(|i| i.is_multiple_of(5));
    let hooked = count_devices(|i| i.is_multiple_of(2));
    let flagged = devices + count_devices(|i| i.is_multiple_of(10));
    let expected = [
        ("deviceCount", devices),
        ("onlineDeviceCount", count_devices(|i| !i.is_multiple_of(3))),
        ("agentCount", devices * 2),
        ("agentSandboxedCount", sandboxed),
        ("agentHookCount", hooked),
        ("agentDiscoveryOnlyCount", devices * 2 - sandboxed - hooked),
        ("mcpServerCount", devices),
        ("mcpPinnedCount", count_devices(|i| i.is_multiple_of(4))),
        ("mcpStdioCount", hooked),
        ("artifactCount", devices * ARTIFACTS_PER_DEVICE as u64),
        ("artifactFlaggedCount", flagged),
        ("artifactPinnedCount", devices),
    ];
    for (field, want) in expected {
        assert_eq!(number(&summary[field]), want, "{field}");
    }
    let kinds: Vec<(String, u64)> = summary["agentKinds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| (k["kind"].as_str().unwrap().to_owned(), number(&k["count"])))
        .collect();
    assert_eq!(
        kinds,
        vec![("claude".into(), devices), ("cursor".into(), devices)]
    );
}

#[tokio::test]
async fn summary_refuses_a_caller_with_no_credentials() {
    let app = fleet_app().await;
    let (status, _) = call(&app, SUMMARY_RPC, json!({}), None).await;
    assert!(
        matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
        "{status}"
    );
}

#[tokio::test]
async fn flagged_filter_fills_pages_and_reports_the_matching_total() {
    let app = fleet_app().await;
    let devices = DEVICE_TOTAL as u64;
    let flagged = devices + count_devices(|i| i.is_multiple_of(10));
    let clean = devices * ARTIFACTS_PER_DEVICE as u64 - flagged;

    let flagged_page = artifacts(&app, "risk_signals:*", "").await;
    assert_eq!(total_of(&flagged_page), flagged);
    assert_eq!(rows_of(&flagged_page) as u64, PAGE);
    let first = &flagged_page["artifacts"][0];
    assert!(!first["riskSignals"].as_array().unwrap().is_empty());

    let clean_page = artifacts(&app, "NOT risk_signals:*", "").await;
    assert_eq!(total_of(&clean_page), clean);
    assert_eq!(rows_of(&clean_page) as u64, PAGE);
    assert!(
        clean_page["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["riskSignals"].as_array().is_none_or(Vec::is_empty))
    );
}

#[tokio::test]
async fn risk_signal_filter_matches_one_rule_across_the_fleet() {
    let app = fleet_app().await;
    let scripts = artifacts(&app, "risk_signals:has-scripts", "").await;
    assert_eq!(total_of(&scripts), DEVICE_TOTAL as u64);
    let bidi = artifacts(&app, "risk_signals:bidi-obfuscation", "").await;
    assert_eq!(total_of(&bidi), count_devices(|i| i.is_multiple_of(10)));
    let neither = artifacts(&app, "NOT risk_signals:has-scripts AND risk_signals:*", "").await;
    assert_eq!(total_of(&neither), count_devices(|i| i.is_multiple_of(10)));
}

#[tokio::test]
async fn content_digest_filter_finds_exactly_one_artifact() {
    let app = fleet_app().await;
    let digest = digest_of(321, 1);
    let page = artifacts(&app, &format!("content_digest = \"{digest}\""), "").await;
    assert_eq!(total_of(&page), 1);
    assert_eq!(page["artifacts"][0]["id"], "art-321-1");
    let missing = artifacts(
        &app,
        &format!("content_digest = \"{}\"", "f".repeat(64)),
        "",
    )
    .await;
    assert_eq!(rows_of(&missing), 0);
}

#[tokio::test]
async fn usage_count_filters_and_sorts_on_the_server() {
    let app = fleet_app().await;
    let threshold = DEVICE_TOTAL * ARTIFACTS_PER_DEVICE - 10;
    let busy = artifacts(
        &app,
        &format!("usage_count >= {threshold}"),
        "usage_count desc",
    )
    .await;
    assert_eq!(total_of(&busy), 10);
    let usage: Vec<u64> = busy["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| number(&row["usageCount"]))
        .collect();
    let mut sorted = usage.clone();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    assert_eq!(usage, sorted);
    assert_eq!(usage.first().copied(), Some(threshold as u64 + 9));
}

#[tokio::test]
async fn unknown_artifact_filters_are_still_refused() {
    let app = fleet_app().await;
    for filter in ["risk_flag:*", "risk_flags:*", "risk_signals > has-scripts"] {
        let (status, _) = call(
            &app,
            ARTIFACTS_RPC,
            json!({ "pageSize": PAGE, "filter": filter }),
            Some(CONSOLE_TOKEN),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{filter}");
    }
}

fn find_message<'a>(set: &'a DescriptorSet, name: &str) -> &'a MessageDescriptor {
    set.files
        .iter()
        .flat_map(|file| file.messages.iter())
        .find(|message| message.name == name)
        .unwrap_or_else(|| panic!("message {name} is not in the descriptor set"))
}

fn proto_filterable_fields(set: &DescriptorSet, messages: &[&str]) -> Vec<String> {
    let options_file = set
        .files
        .iter()
        .find(|file| file.package == COMMON_PACKAGE && !file.extensions.is_empty())
        .unwrap();
    let tag = resolve_options_extensions(options_file)
        .unwrap()
        .field_filterable_tag;
    let mut names: Vec<String> = messages
        .iter()
        .flat_map(|name| find_message(set, name).fields.iter())
        .filter(|field| {
            read_varint_option(&field.raw_options, tag)
                .unwrap()
                .is_some_and(|flag| flag != 0)
        })
        .map(|field| field.name.clone())
        .collect();
    names.sort();
    names
}

fn spec_names(specs: &[FilterFieldSpec]) -> Vec<String> {
    let mut names: Vec<String> = specs.iter().map(|spec| spec.name.to_owned()).collect();
    names.sort();
    names
}

#[test]
fn inventory_filter_specs_match_the_proto_filterable_fields() {
    let set = load_embedded_descriptor_set().unwrap();
    let collections: [(&[FilterFieldSpec], &[&str]); 4] = [
        (DEVICE_FILTERS, &["Device"]),
        (AGENT_FILTERS, &["DiscoveredAgent", "AgentInventoryItem"]),
        (MCP_FILTERS, &["McpServerEntry", "McpInventoryItem"]),
        (ARTIFACT_FILTERS, &["ArtifactEntry"]),
    ];
    for (specs, messages) in collections {
        assert_eq!(
            spec_names(specs),
            proto_filterable_fields(&set, messages),
            "filter specs for {messages:?} drifted from the proto (filterable) options"
        );
    }
}
