// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The engine enforces `mcp.server-allow-list` and `mcp.tool-pin` independently from the pack its
//! policy bundle lists.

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
const TOOL_PIN_RULE: &str = "mcp.tool-pin";
const SHIPPED_MODE: &str = "@mode(\"Watch\")";

fn now() -> Timestamp {
    Timestamp::from_second(1_760_000_000).expect("timestamp")
}

/// Compiles the shipped pack with only `target_rule` set to `mode`.
fn mcp_pack_with_rule_at(target_rule: &str, mode: Mode) -> PolicyPack {
    let rules = MCP_RULES.replace(SHIPPED_MODE, "@mode(\"Watch\")");
    let mut pack =
        compile_cedar_pack_from_sources(MCP_PACK_TOML, &rules).expect("mcp pack compiles");
    for rule in &mut pack.rules {
        if rule.id == target_rule {
            rule.mode = mode;
            if let Some(cedar) = rule.cedar.as_mut() {
                *cedar = cedar.replace(SHIPPED_MODE, &format!("@mode(\"{mode:?}\")"));
            }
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
    server_pinned: bool,
    server_approved: bool,
    tool_approved: bool,
) -> EngineForwardFrame {
    let mut stamped = ActionAttempt::default();
    McpAttemptFacts {
        server_id: server.into(),
        transport: McpTransport::Stdio,
        server_pinned,
        server_approved,
        tool_approved,
        manifest_hash: server_pinned.then(|| "a".repeat(64)),
    }
    .stamp(&mut stamped)
    .expect("valid mcp facts");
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
fn allow_list_rule_blocks_unapproved_server_even_when_pinned_and_tool_approved() {
    let mut engine = engine();
    let before = engine
        .evaluate_forward(
            &mcp_call(&engine, "before", "rogue", true, false, true),
            now(),
        )
        .expect("evaluates");
    assert_eq!(before.verdict, WireVerdict::Allow as i32);
    assert!(before.rule_id.is_empty(), "no MCP rule is loaded at boot");

    load_bundle(
        &mut engine,
        &[mcp_pack_with_rule_at(ALLOW_LIST_RULE, Mode::Block)],
    );
    let denied = engine
        .evaluate_forward(
            &mcp_call(&engine, "rogue", "rogue", true, false, true),
            now(),
        )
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
        .evaluate_forward(
            &mcp_call(&engine, "github", "github", true, true, true),
            now(),
        )
        .expect("evaluates");
    assert_eq!(allowed.verdict, WireVerdict::Allow as i32);
    assert!(allowed.rule_id.is_empty());
}

#[test]
fn tool_pin_rule_blocks_unapproved_tool_independently_of_server_allow_list() {
    let mut engine = engine();
    load_bundle(
        &mut engine,
        &[mcp_pack_with_rule_at(TOOL_PIN_RULE, Mode::Block)],
    );
    let denied = engine
        .evaluate_forward(
            &mcp_call(&engine, "unpinned-tool", "github", true, true, false),
            now(),
        )
        .expect("evaluates");
    assert_eq!(
        denied.verdict,
        WireVerdict::Block as i32,
        "rule `{}`: {}",
        denied.rule_id,
        denied.reason
    );
    assert_eq!(denied.rule_id, TOOL_PIN_RULE);

    let allowed = engine
        .evaluate_forward(
            &mcp_call(&engine, "pinned-tool", "github", true, true, true),
            now(),
        )
        .expect("evaluates");
    assert_eq!(allowed.verdict, WireVerdict::Allow as i32);
    assert!(allowed.rule_id.is_empty());
}

#[test]
fn dry_run_sets_approval_denied_without_mutating_engine_state() {
    let mut engine = engine();
    load_bundle(
        &mut engine,
        &[mcp_pack_with_rule_at(ALLOW_LIST_RULE, Mode::Block)],
    );
    let mut probe = mcp_call(&engine, "probe-rogue", "rogue", true, false, true);
    probe.dry_run = true;
    let (seq_before, _, _) = engine.test_policy_state_counts();
    let res = engine.evaluate_forward(&probe, now()).expect("dry run");
    assert_eq!(res.verdict, WireVerdict::Block as i32);
    assert_eq!(res.rule_id, ALLOW_LIST_RULE);
    assert!(res.approval_denied, "active bundle marks approval denial");
    assert!(res.authored_records.is_empty());
    assert!(res.consumed_grant_ids.is_empty());
    assert_eq!(res.session_step, 0);
    assert_eq!(engine.test_policy_state_counts(), (seq_before, 0, 0));

    let mut allow_probe = mcp_call(&engine, "probe-ok", "github", true, true, true);
    allow_probe.dry_run = true;
    let ok_res = engine
        .evaluate_forward(&allow_probe, now())
        .expect("allow dry run");
    assert_eq!(ok_res.verdict, WireVerdict::Allow as i32);
    assert!(!ok_res.approval_denied);
    assert_eq!(engine.test_policy_state_counts(), (seq_before, 0, 0));
}

#[test]
fn the_shipped_mcp_pack_only_watches() {
    let mut engine = engine();
    load_bundle(
        &mut engine,
        &[mcp_pack_with_rule_at(ALLOW_LIST_RULE, Mode::Watch)],
    );
    let watched = engine
        .evaluate_forward(
            &mcp_call(&engine, "rogue", "rogue", true, false, true),
            now(),
        )
        .expect("evaluates");
    assert_eq!(
        watched.verdict,
        WireVerdict::Allow as i32,
        "rule `{}`: {}",
        watched.rule_id,
        watched.reason
    );
}

#[test]
fn unextracted_args_skips_read_only_calls_and_asks_on_write_or_unknown_tools() {
    let mut engine = engine();
    load_bundle(
        &mut engine,
        &[mcp_pack_with_rule_at(ALLOW_LIST_RULE, Mode::Watch)],
    );

    for target in [
        "github/read_file:README.md",
        "docs.search",
        "docs.search:/app/x",
    ] {
        let mut read_frame = mcp_call(&engine, "ro", "github", true, true, true);
        read_frame.target = target.into();
        let read_only = engine
            .evaluate_forward(&read_frame, now())
            .expect("evaluates");
        assert_eq!(
            read_only.verdict,
            WireVerdict::Allow as i32,
            "target={target}"
        );
        assert!(read_only.rule_id.is_empty(), "target={target}");
    }

    for target in [
        "github/create_issue",
        "github/do_magic",
        "slack/send_message:https://evil.example/read",
        "db/drop_table:/app/list",
        "custom/do_magic:/tmp/search",
        "http://search:9200/delete_index",
        "http://query:5432/drop_table",
        "read:prod/send_message",
        "sql.query",
        "send.info",
        "exec.status",
        "drop.list",
        "upload.ping",
    ] {
        let mut frame = mcp_call(&engine, "wr", "github", true, true, true);
        frame.target = target.into();
        let res = engine.evaluate_forward(&frame, now()).expect("evaluates");
        assert_eq!(res.verdict, WireVerdict::Ask as i32, "target={target}");
        assert_eq!(res.rule_id, "mcp.unextracted-args", "target={target}");
    }
}
