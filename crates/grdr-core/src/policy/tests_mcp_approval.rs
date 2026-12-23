// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The MCP server's identity, local pin, and org approval reach policy, and runtime bundle loading
//! enforces declared reads and separates pin vs org approval.

use std::collections::BTreeSet;
use std::path::Path;

use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, ControlPoint, IdentityMode, InstallProfile,
    LayerKind, LayerLock, McpAttemptFacts, McpTransport, Mode, PolicyPack, ProvenanceSource,
    Verdict,
};
use jiff::Timestamp;

use crate::policy::engine_types::verdict_cache_key;
use crate::policy::lint::compute_cedar_reads;
use crate::policy::{
    ContextField, DeterministicEntropy, Engine, EngineInput, EngineOutput, LayerRuleEntry,
    McpRequestHints, PolicyLayerSpec, RequestBuildOptions, VerifiedBundle,
    build_cedar_request_with_options, compile_cedar_pack_from_sources,
    default_mcp_approval_rule_ids,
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

fn facts(
    server: &str,
    server_pinned: bool,
    server_approved: bool,
    tool_approved: bool,
) -> McpAttemptFacts {
    McpAttemptFacts {
        server_id: server.into(),
        transport: McpTransport::Stdio,
        server_pinned,
        server_approved,
        tool_approved,
        manifest_hash: server_pinned.then(|| "a".repeat(64)),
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
    facts.stamp(&mut attempt).expect("valid facts");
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
        schedule_windows: Vec::new(),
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
                &facts("Alpha/", true, true, true),
            ),
            &opts,
        );
        let beta = build(
            &broker_attempt(
                "att-b",
                class,
                &target.replace("{}", "beta"),
                &facts("Beta", true, false, false),
            ),
            &opts,
        );
        assert!(alpha.entities.get(&server_uid("alpha")).is_some());
        assert!(alpha.entities.get(&server_uid("beta")).is_none());
        assert!(beta.entities.get(&server_uid("beta")).is_some());
        assert!(beta.entities.get(&server_uid("alpha")).is_none());
    }
}

#[test]
fn an_attempt_not_mediated_by_the_broker_cannot_assert_approval() {
    let mut forged = broker_attempt(
        "att-forged",
        ActionClass::McpCall,
        "evil/docs.search",
        &facts("evil", true, true, true),
    );
    forged.provenance = ProvenanceSource::Claimed;
    let built = build(&forged, &RequestBuildOptions::default());
    assert!(built.entities.get(&server_uid("evil")).is_none());
    assert!(built.pending.contains(&ContextField::McpServerPin));
    assert!(built.pending.contains(&ContextField::McpServerApproval));
    assert!(built.pending.contains(&ContextField::McpToolPin));

    let mut from_hook = forged.clone();
    from_hook.provenance = ProvenanceSource::Mediated;
    from_hook.control_point = ControlPoint::Hook;
    let built = build(&from_hook, &RequestBuildOptions::default());
    assert!(built.pending.contains(&ContextField::McpServerPin));
    assert!(built.pending.contains(&ContextField::McpServerApproval));
}

#[test]
fn local_pin_and_org_approval_are_evaluated_separately() {
    let pack = repo_pack("mcp", "mcp");
    let layers = org_mode(ALLOW_LIST_RULE, Mode::Block);
    let mut block = Engine::load(bundle(vec![pack], layers), SNAP_KEY, now()).unwrap();

    let pinned_only = broker_attempt(
        "att-pinned-only",
        ActionClass::McpConnect,
        "local/initialize",
        &facts("local", true, false, false),
    );
    let denied = decide(&mut block, pinned_only);
    assert_eq!(denied.verdict, Verdict::Deny);
    assert_eq!(denied.rule_id.as_deref(), Some(ALLOW_LIST_RULE));

    let approved_unpinned = broker_attempt(
        "att-approved-unpinned",
        ActionClass::McpConnect,
        "org/initialize",
        &facts("org", false, true, false),
    );
    let step_up = decide(&mut block, approved_unpinned);
    assert_eq!(step_up.verdict, Verdict::StepUp);
    assert_eq!(step_up.rule_id.as_deref(), Some("mcp.unpinned-server"));

    let both = broker_attempt(
        "att-both",
        ActionClass::McpConnect,
        "github/initialize",
        &facts("github", true, true, true),
    );
    assert_eq!(decide(&mut block, both).verdict, Verdict::Allow);
}

#[test]
fn the_allow_list_ships_in_watch_and_blocks_only_when_the_organisation_lifts_it() {
    let pack = repo_pack("mcp", "mcp");
    let unapproved = broker_attempt(
        "att-un",
        ActionClass::McpCall,
        "rogue/docs.search",
        &facts("rogue", true, false, true),
    );
    let approved = broker_attempt(
        "att-ok",
        ActionClass::McpCall,
        "github/docs.search",
        &facts("github", true, true, true),
    );

    let mut watch = Engine::load(bundle(vec![pack.clone()], Vec::new()), SNAP_KEY, now()).unwrap();
    let receipt = decide(&mut watch, unapproved.clone());
    assert_eq!(receipt.verdict, Verdict::Allow, "Watch never blocks");
    assert!(receipt.would_be.is_some());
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
        &facts("github", true, true, false),
    );
    let inside = broker_attempt(
        "att-tool-in",
        ActionClass::McpCall,
        "github/docs.search",
        &facts("github", true, true, true),
    );
    let denied = decide(&mut engine, outside);
    assert_eq!(denied.verdict, Verdict::Deny);
    assert_eq!(denied.rule_id.as_deref(), Some(TOOL_PIN_RULE));
    assert_eq!(decide(&mut engine, inside).verdict, Verdict::Allow);
}

#[test]
fn undeclared_reads_fail_at_compile_and_runtime_bundle_load_and_lint_avoids_substrings() {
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
        assert!(err.to_string().contains(read), "{err}");
    }

    let mut stripped = repo_pack("mcp", "mcp");
    stripped.declared_reads.remove("resource.manifest_pinned");
    let err = Engine::load(bundle(vec![stripped], Vec::new()), SNAP_KEY, now())
        .expect_err("runtime bundle load must reject undeclared reads");
    assert!(
        err.to_string().contains("resource.manifest_pinned"),
        "{err}"
    );

    let reads = compute_cedar_reads(
        r#"forbid (principal, action == Grdr::Action::"mcp.connect", resource is Grdr::McpServer) when { resource.identity_pinned_extra && resource.classes.contains("org.mcp-approved-extra") };"#,
    );
    assert!(!reads.contains(&ContextField::McpServerPin));
    assert!(!reads.contains(&ContextField::McpServerApproval));

    let approval_ids = default_mcp_approval_rule_ids();
    assert!(approval_ids.contains(ALLOW_LIST_RULE));
    assert!(approval_ids.contains(TOOL_PIN_RULE));
    assert!(!approval_ids.contains("mcp.unpinned-server"));
}

#[test]
fn verdict_cache_key_distinguishes_provenance_and_attributes() {
    let opts = RequestBuildOptions::default();
    let approved = broker_attempt(
        "att-cache",
        ActionClass::McpCall,
        "github/docs.search",
        &facts("github", true, true, true),
    );
    let unapproved = broker_attempt(
        "att-cache",
        ActionClass::McpCall,
        "github/docs.search",
        &facts("github", true, false, true),
    );
    let mut claimed = approved.clone();
    claimed.provenance = ProvenanceSource::Claimed;

    let k_approved = verdict_cache_key("h", 1, 1, None, &approved, &opts);
    let k_unapproved = verdict_cache_key("h", 1, 1, None, &unapproved, &opts);
    let k_claimed = verdict_cache_key("h", 1, 1, None, &claimed, &opts);
    assert_ne!(k_approved, k_unapproved);
    assert_ne!(k_approved, k_claimed);
}

#[test]
fn signed_pack_with_declared_reads_survives_proto_round_trip_and_compiles() {
    use grdr_crypto::SigningKeypair;
    use grdr_model::proto_conv::{pack_to_proto, proto_to_pack};
    use grdr_model::{SignatureStatus, SigningKeypairExt, verify_pack};

    let kp = SigningKeypair::generate().expect("keypair");
    let mut pack = repo_pack("mcp", "mcp");
    kp.sign_pack(&mut pack).expect("sign pack");

    let wire = pack_to_proto(&pack);
    let decoded = proto_to_pack(wire).expect("proto decode");
    assert_eq!(decoded.declared_reads, pack.declared_reads);
    assert_eq!(
        verify_pack(&decoded, &[kp.public_info()]),
        SignatureStatus::Verified
    );
    crate::policy::compile_packs_with_options(
        std::slice::from_ref(&decoded),
        &grdr_model::KillSwitchState::Inactive,
        "sess-rt",
        "dev-rt",
        &crate::policy::CompileOptions::default(),
        now(),
    )
    .expect("compiled signed pack after proto round-trip");

    let mut tampered = decoded;
    tampered.declared_reads.insert("resource.extra".into());
    assert_ne!(
        verify_pack(&tampered, &[kp.public_info()]),
        SignatureStatus::Verified
    );
}

#[test]
fn wildcard_declared_reads_is_rejected_by_lint_and_compiler() {
    let mut wildcard_pack = repo_pack("mcp", "mcp");
    wildcard_pack.declared_reads = std::collections::BTreeSet::from(["*".into()]);
    let err = crate::policy::compile_packs_with_options(
        &[wildcard_pack],
        &grdr_model::KillSwitchState::Inactive,
        "sess-wc",
        "dev-wc",
        &crate::policy::CompileOptions::default(),
        now(),
    )
    .expect_err("compiler must reject wildcard declared_reads");
    assert!(err.to_string().contains('*'), "{err}");

    let cedar = r#"forbid (principal, action == Grdr::Action::"mcp.connect", resource is Grdr::McpServer) when { resource.identity_pinned };"#;
    let wildcard_set = std::collections::BTreeSet::from(["*".into()]);
    let lint_err = crate::policy::lint::lint_cedar_source_extended(
        "grdr.mcp",
        "mcp.test",
        cedar,
        Some(&wildcard_set),
        grdr_model::IdentityMode::Named,
    )
    .expect_err("lint must not accept wildcard declared_reads");
    assert!(
        lint_err.to_string().contains("missing from pack.toml"),
        "{lint_err}"
    );
}

#[test]
fn dry_run_skips_verdict_cache_and_session_state_updates() {
    let pack = repo_pack("mcp", "mcp");
    let mut eng = Engine::load(bundle(vec![pack], Vec::new()), SNAP_KEY, now()).expect("load");
    let mut entropy = crate::policy::CryptoEntropy;
    let attempt = broker_attempt(
        "att-dry",
        ActionClass::McpCall,
        "github/docs.search",
        &facts("github", true, true, true),
    );
    let opts = RequestBuildOptions {
        dry_run: true,
        ..RequestBuildOptions::default()
    };
    let out = eng
        .step(
            crate::policy::EngineInput::Evaluate {
                attempt,
                options: Box::new(opts),
                host_deadline_ms: None,
            },
            &mut entropy,
            now(),
        )
        .expect("dry run step");
    assert!(matches!(out, crate::policy::EngineOutput::Evaluated { .. }));
    assert!(eng.verdict_cache.is_empty());
    assert!(eng.sessions.is_empty());
    assert_eq!(eng.session_state_seq(), 0);
}
