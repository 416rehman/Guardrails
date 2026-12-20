// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The MCP server's identity and approval reach policy, and the shipped allow-list decides by them.

use std::collections::BTreeSet;
use std::path::Path;

use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, ControlPoint, IdentityMode, InstallProfile,
    LayerKind, LayerLock, McpAttemptFacts, McpTransport, Mode, PolicyPack, Verdict,
};
use jiff::Timestamp;

use crate::policy::{
    ContextField, DeterministicEntropy, Engine, EngineInput, EngineOutput, LayerRuleEntry,
    McpRequestHints, PolicyLayerSpec, RequestBuildOptions, VerifiedBundle,
    build_cedar_request_with_options, compile_cedar_pack_from_sources,
};

const SNAP_KEY: [u8; 32] = [9u8; 32];
const ALLOW_LIST_RULE: &str = "mcp.server-allow-list";
const TOOL_PIN_RULE: &str = "mcp.tool-pin";

fn now() -> Timestamp {
    Timestamp::from_second(1_700_000_000).unwrap_or(Timestamp::UNIX_EPOCH)
}

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
}

fn read_repo(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).expect("repo file")
}

fn repo_pack(dir: &str, cedar: &str) -> PolicyPack {
    compile_cedar_pack_from_sources(
        &read_repo(&format!("packs/{dir}/pack.toml")),
        &read_repo(&format!("packs/{dir}/rules/{cedar}.cedar")),
    )
    .expect("shipped pack compiles with its declared reads")
}

fn facts(server: &str, server_approved: bool, tool_approved: bool) -> McpAttemptFacts {
    McpAttemptFacts {
        server_id: server.into(),
        transport: McpTransport::Stdio,
        server_approved,
        tool_approved,
    }
}

fn broker_attempt(
    id: &str,
    class: ActionClass,
    target: &str,
    facts: &McpAttemptFacts,
) -> ActionAttempt {
    let mut attempt = ActionAttempt {
        id: id.into(),
        session_id: "sess-mcp".into(),
        device_id: "dev-mcp".into(),
        device_name: "host-mcp".into(),
        agent_name: "claude-code".into(),
        action_class: class,
        control_point: ControlPoint::McpBroker,
        target: target.into(),
        summary: target.into(),
        timestamp: now(),
        user_id: Some("alice".into()),
        ..Default::default()
    };
    facts.stamp(&mut attempt);
    attempt
}

fn server_uid(id: &str) -> cedar_policy::EntityUid {
    crate::policy::entities::entity_uid("Grdr::McpServer", id).expect("server uid")
}

fn build(attempt: &ActionAttempt, opts: &RequestBuildOptions) -> crate::policy::CedarRequest {
    build_cedar_request_with_options(attempt, &[], &[], &[], None, opts, now()).expect("request")
}

fn bundle(layers: Vec<PolicyPack>, org_layers: Vec<PolicyLayerSpec>) -> VerifiedBundle {
    let mut packs = vec![repo_pack("base", "base")];
    packs.extend(layers);
    let hash = VerifiedBundle::compute_bundle_hash(
        &packs,
        &org_layers,
        IdentityMode::Named,
        InstallProfile::Protected,
        true,
        ApprovalGrade::G2,
    );
    VerifiedBundle::new_verified(
        "bundle-mcp".into(),
        hash,
        "1.0.0".into(),
        packs,
        org_layers,
        IdentityMode::Named,
        InstallProfile::Protected,
        true,
        ApprovalGrade::G2,
        Vec::new(),
    )
    .expect("verified bundle")
}

fn org_mode(rule_id: &str, mode: Mode) -> Vec<PolicyLayerSpec> {
    vec![PolicyLayerSpec {
        layer: LayerKind::Org,
        entries: vec![LayerRuleEntry {
            rule_id: rule_id.into(),
            mode,
            lock: LayerLock::Default,
            protect_list: BTreeSet::new(),
            allow_list: BTreeSet::new(),
            timelock_seconds: None,
        }],
    }]
}

fn decide(engine: &mut Engine, attempt: ActionAttempt) -> grdr_model::DecisionReceipt {
    let mut entropy = DeterministicEntropy::from_seed_bytes(attempt.id.as_bytes());
    let output = engine
        .step(
            EngineInput::Evaluate {
                attempt,
                options: Box::new(RequestBuildOptions {
                    mcp_hints: McpRequestHints {
                        args_extracted: true,
                        read_only_hint: Some(true),
                        ..McpRequestHints::default()
                    },
                    ..RequestBuildOptions::default()
                }),
                host_deadline_ms: Some(5000),
            },
            &mut entropy,
            now(),
        )
        .expect("evaluates");
    match output {
        EngineOutput::Evaluated { receipt, .. } => *receipt,
        other => panic!("expected an evaluated decision, got {other:?}"),
    }
}

#[test]
fn two_servers_produce_two_server_entities() {
    for (class, target) in [
        (ActionClass::McpConnect, "{}/initialize"),
        (ActionClass::McpCall, "{}/docs.search"),
    ] {
        let opts = RequestBuildOptions::default();
        let alpha = build(
            &broker_attempt(
                "att-a",
                class,
                &target.replace("{}", "alpha"),
                &facts("alpha", true, true),
            ),
            &opts,
        );
        let beta = build(
            &broker_attempt(
                "att-b",
                class,
                &target.replace("{}", "beta"),
                &facts("beta", false, false),
            ),
            &opts,
        );
        assert!(
            alpha.entities.get(&server_uid("alpha")).is_some(),
            "{class:?}"
        );
        assert!(
            alpha.entities.get(&server_uid("beta")).is_none(),
            "{class:?}"
        );
        assert!(
            beta.entities.get(&server_uid("beta")).is_some(),
            "{class:?}"
        );
        assert!(
            beta.entities.get(&server_uid("alpha")).is_none(),
            "{class:?}"
        );
    }
}

#[test]
fn an_attempt_not_mediated_by_the_broker_cannot_assert_approval() {
    let mut forged = broker_attempt(
        "att-forged",
        ActionClass::McpCall,
        "evil/docs.search",
        &facts("evil", true, true),
    );
    forged.provenance = grdr_model::ProvenanceSource::Claimed;
    let built = build(&forged, &RequestBuildOptions::default());
    assert!(built.entities.get(&server_uid("evil")).is_none());
    assert!(built.pending.contains(&ContextField::McpServerPin));
    assert!(built.pending.contains(&ContextField::McpToolPin));

    let mut from_hook = forged.clone();
    from_hook.provenance = grdr_model::ProvenanceSource::Mediated;
    from_hook.control_point = ControlPoint::Hook;
    let built = build(&from_hook, &RequestBuildOptions::default());
    assert!(built.pending.contains(&ContextField::McpServerPin));
}

#[test]
fn the_allow_list_ships_in_watch_and_blocks_only_when_the_organisation_lifts_it() {
    let pack = repo_pack("mcp", "mcp");
    let unapproved = broker_attempt(
        "att-un",
        ActionClass::McpCall,
        "rogue/docs.search",
        &facts("rogue", false, true),
    );
    let approved = broker_attempt(
        "att-ok",
        ActionClass::McpCall,
        "github/docs.search",
        &facts("github", true, true),
    );

    let mut watch = Engine::load(bundle(vec![pack.clone()], Vec::new()), SNAP_KEY, now()).unwrap();
    let receipt = decide(&mut watch, unapproved.clone());
    assert_eq!(receipt.verdict, Verdict::Allow, "Watch never blocks");
    assert!(
        receipt.would_be.is_some(),
        "Watch records what it would stop"
    );
    assert_eq!(receipt.rule_id.as_deref(), Some(ALLOW_LIST_RULE));

    let layers = org_mode(ALLOW_LIST_RULE, Mode::Block);
    let mut block = Engine::load(bundle(vec![pack], layers), SNAP_KEY, now()).unwrap();
    let denied = decide(&mut block, unapproved);
    assert_eq!(denied.verdict, Verdict::Deny);
    assert_eq!(denied.rule_id.as_deref(), Some(ALLOW_LIST_RULE));
    let allowed = decide(&mut block, approved);
    assert_eq!(allowed.verdict, Verdict::Allow);
    assert_eq!(allowed.rule_id, None);
}

#[test]
fn the_tool_pin_denies_a_tool_outside_the_approved_manifest_at_block() {
    let pack = repo_pack("mcp", "mcp");
    let layers = org_mode(TOOL_PIN_RULE, Mode::Block);
    let mut engine = Engine::load(bundle(vec![pack], layers), SNAP_KEY, now()).unwrap();
    let outside = broker_attempt(
        "att-tool-out",
        ActionClass::McpCall,
        "github/docs.search",
        &facts("github", true, false),
    );
    let inside = broker_attempt(
        "att-tool-in",
        ActionClass::McpCall,
        "github/docs.search",
        &facts("github", true, true),
    );
    let denied = decide(&mut engine, outside);
    assert_eq!(denied.verdict, Verdict::Deny);
    assert_eq!(denied.rule_id.as_deref(), Some(TOOL_PIN_RULE));
    assert_eq!(decide(&mut engine, inside).verdict, Verdict::Allow);
}

#[test]
fn a_pack_whose_rules_read_an_undeclared_attribute_fails_to_load() {
    let pack_toml = read_repo("packs/mcp/pack.toml").replace("\r\n", "\n");
    let cedar = read_repo("packs/mcp/rules/mcp.cedar");
    assert!(compile_cedar_pack_from_sources(&pack_toml, &cedar).is_ok());

    for read in [
        "resource.identity_pinned",
        "resource.manifest_pinned",
        "resource.write_capable",
        "context.args",
        "resource.classes",
    ] {
        let without = pack_toml.replace(
            &format!("[[reads]]\npath = \"{read}\"\ndata_class = \"structural\"\n"),
            "",
        );
        assert_ne!(without, pack_toml, "pack.toml no longer declares {read}");
        let err = compile_cedar_pack_from_sources(&without, &cedar)
            .expect_err("an undeclared read must fail the load");
        assert!(
            err.to_string().contains(read),
            "the error names the undeclared read {read}: {err}"
        );
    }
}
