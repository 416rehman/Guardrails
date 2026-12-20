// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The engine enforces the MCP server allow-list from the pack its policy bundle lists.

use grdr_core::policy::compile_cedar_pack_from_sources;
use grdr_model::{
    ActionAttempt, ApprovalGrade, InstallProfile, McpAttemptFacts, McpTransport, Mode, PolicyPack,
};
use grdr_wire::messages::{
    BundleLoadFrame, EngineForwardFrame, WireActionClass, WireControlPoint, WireProvenanceSource,
    WireVerdict,
};
use jiff::Timestamp;

use crate::pipeline::StatelessEngine;

const MCP_PACK_TOML: &str = include_str!("../../../packs/mcp/pack.toml");
const MCP_RULES: &str = include_str!("../../../packs/mcp/rules/mcp.cedar");
const ALLOW_LIST_RULE: &str = "mcp.server-allow-list";
const SHIPPED_MODE: &str = "@mode(\"Watch\")";

fn now() -> Timestamp {
    Timestamp::from_second(1_760_000_000).expect("timestamp")
}

/// The shipped pack with the allow-list at `mode`, as an organisation's policy layer would set
/// it. `mcp.unextracted-args` is left out: nothing extracts arguments yet, so it asks on every call.
fn mcp_pack_with_allow_list_at(mode: Mode) -> PolicyPack {
    let rules = MCP_RULES.replace(SHIPPED_MODE, &format!("@mode(\"{mode:?}\")"));
    let mut pack =
        compile_cedar_pack_from_sources(MCP_PACK_TOML, &rules).expect("mcp pack compiles");
    pack.rules.retain(|rule| rule.id != "mcp.unextracted-args");
    for rule in &mut pack.rules {
        if rule.id == ALLOW_LIST_RULE {
            rule.mode = mode;
        }
    }
    pack
}

fn engine() -> StatelessEngine {
    StatelessEngine::new(
        "dev-mcp".to_owned(),
        8,
        100,
        now(),
        InstallProfile::Protected,
        Mode::Block,
        None,
    )
    .expect("engine boots")
}

fn load_bundle(engine: &mut StatelessEngine, packs: &[PolicyPack]) {
    let pack_blobs = packs
        .iter()
        .map(|pack| serde_json::to_vec(pack).expect("encode pack"))
        .collect();
    engine
        .apply_bundle(
            &BundleLoadFrame {
                epoch: 2,
                pack_blobs,
                grant_blobs: Vec::new(),
                kill_switch_active: false,
                kill_switch_reason: String::new(),
                device_max_grade: ApprovalGrade::G2 as i32,
            },
            now(),
        )
        .expect("bundle applies");
}

fn mcp_call(
    engine: &StatelessEngine,
    id: &str,
    server: &str,
    server_approved: bool,
) -> EngineForwardFrame {
    let mut stamped = ActionAttempt::default();
    McpAttemptFacts {
        server_id: server.into(),
        transport: McpTransport::Stdio,
        server_approved,
        tool_approved: server_approved,
    }
    .stamp(&mut stamped);
    EngineForwardFrame {
        request_id: id.into(),
        attempt_id: id.into(),
        agent: "claude-code".into(),
        control_point: WireControlPoint::McpBroker as i32,
        action_class: WireActionClass::McpCall as i32,
        session_id: "sess-mcp".into(),
        target: format!("{server}/read_file:README.md"),
        summary: "tools/call".into(),
        epoch: engine.epoch,
        device_id: "dev-mcp".into(),
        provenance: WireProvenanceSource::Mediated as i32,
        attributes: stamped.attributes,
        ..EngineForwardFrame::default()
    }
}

#[test]
fn a_bundle_that_lists_the_mcp_pack_makes_the_engine_decide_by_server_approval() {
    let mut engine = engine();
    let before = engine
        .evaluate_forward(&mcp_call(&engine, "before", "rogue", false), now())
        .expect("evaluates");
    assert_eq!(before.verdict, WireVerdict::Allow as i32);
    assert!(before.rule_id.is_empty(), "no MCP rule is loaded at boot");

    load_bundle(&mut engine, &[mcp_pack_with_allow_list_at(Mode::Block)]);
    let denied = engine
        .evaluate_forward(&mcp_call(&engine, "rogue", "rogue", false), now())
        .expect("evaluates");
    assert_eq!(
        denied.verdict,
        WireVerdict::Block as i32,
        "rule `{}`: {}",
        denied.rule_id,
        denied.reason
    );
    assert_eq!(denied.rule_id, ALLOW_LIST_RULE);
    let allowed = engine
        .evaluate_forward(&mcp_call(&engine, "github", "github", true), now())
        .expect("evaluates");
    assert_eq!(allowed.verdict, WireVerdict::Allow as i32);
    assert!(allowed.rule_id.is_empty());
}

#[test]
fn the_shipped_mcp_pack_only_watches() {
    let mut engine = engine();
    load_bundle(&mut engine, &[mcp_pack_with_allow_list_at(Mode::Watch)]);
    let watched = engine
        .evaluate_forward(&mcp_call(&engine, "rogue", "rogue", false), now())
        .expect("evaluates");
    assert_eq!(
        watched.verdict,
        WireVerdict::Allow as i32,
        "rule `{}`: {}",
        watched.rule_id,
        watched.reason
    );
}
