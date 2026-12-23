// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(clippy::expect_used, clippy::panic)]

//! The kit mapping data: every kit event class maps to its OCSF class in both shipped OCSF
//! versions, identity and privacy hold, no verdict is written, and a manifest that breaks a rule
//! does not load. Golden outputs are checked against the OCSF schemas in `grdr-export`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use grdr_schema::brand;
use grdr_schema::mapping::{
    MappingError, MappingManifest, embedded_manifests, find_manifest, kit_payload_arms,
    map_kit_event,
};
use serde_json::{Value, json};

const VERSIONS: [&str; 2] = ["1.9.0", "1.3.0"];

/// A fixture and where each shipped OCSF version writes it: (class_uid, activity_id).
struct Expected {
    fixture: &'static str,
    ocsf_19: (u64, u64),
    ocsf_13: (u64, u64),
}

const EXPECTED: [Expected; 21] = [
    Expected {
        fixture: "agent_detected",
        ocsf_19: (5020, 1),
        ocsf_13: (5020, 1),
    },
    Expected {
        fixture: "agent_removed",
        ocsf_19: (5020, 99),
        ocsf_13: (6003, 99),
    },
    Expected {
        fixture: "session_started",
        ocsf_19: (990_001, 1),
        ocsf_13: (6003, 99),
    },
    Expected {
        fixture: "session_ended",
        ocsf_19: (990_001, 2),
        ocsf_13: (6003, 99),
    },
    Expected {
        fixture: "prompt_submitted",
        ocsf_19: (6003, 99),
        ocsf_13: (6003, 99),
    },
    Expected {
        fixture: "prompt_submitted_leaky",
        ocsf_19: (6003, 99),
        ocsf_13: (6003, 99),
    },
    Expected {
        fixture: "prompt_submitted_redacted_content",
        ocsf_19: (6003, 99),
        ocsf_13: (6003, 99),
    },
    Expected {
        fixture: "tool_call",
        ocsf_19: (6003, 99),
        ocsf_13: (6003, 99),
    },
    Expected {
        fixture: "tool_call_exec",
        ocsf_19: (1007, 1),
        ocsf_13: (1007, 1),
    },
    Expected {
        fixture: "tool_call_leaky",
        ocsf_19: (1007, 1),
        ocsf_13: (1007, 1),
    },
    Expected {
        fixture: "tool_call_redacted_arguments",
        ocsf_19: (1007, 1),
        ocsf_13: (1007, 1),
    },
    Expected {
        fixture: "mcp_call",
        ocsf_19: (6003, 99),
        ocsf_13: (6003, 99),
    },
    Expected {
        fixture: "file_access_read",
        ocsf_19: (1001, 2),
        ocsf_13: (1001, 2),
    },
    Expected {
        fixture: "file_access_write_full_content",
        ocsf_19: (1001, 3),
        ocsf_13: (1001, 3),
    },
    Expected {
        fixture: "file_access_rename",
        ocsf_19: (1001, 5),
        ocsf_13: (1001, 5),
    },
    Expected {
        fixture: "secret_access",
        ocsf_19: (1001, 2),
        ocsf_13: (1001, 2),
    },
    Expected {
        fixture: "network_egress_connect",
        ocsf_19: (4001, 1),
        ocsf_13: (4001, 1),
    },
    Expected {
        fixture: "network_egress_http",
        ocsf_19: (4002, 99),
        ocsf_13: (4001, 99),
    },
    Expected {
        fixture: "network_egress_llm_api_full_content",
        ocsf_19: (4002, 99),
        ocsf_13: (4001, 99),
    },
    Expected {
        fixture: "network_egress_dns",
        ocsf_19: (4001, 99),
        ocsf_13: (4001, 99),
    },
    Expected {
        fixture: "kit_health_overflow",
        ocsf_19: (990_004, 4),
        ocsf_13: (6003, 99),
    },
];

/// Attributes and objects that carry a verdict; the kit writes none of them.
const VERDICT_KEYS: [&str; 6] = [
    "security_control",
    "disposition",
    "disposition_id",
    "action",
    "action_id",
    "policy",
];

fn tests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/kit")
}

fn read_json(path: PathBuf) -> Value {
    let text = std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{path:?}: {err}"));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("{path:?}: {err}"))
}

fn fixture(name: &str) -> Value {
    read_json(tests_dir().join("events").join(format!("{name}.json")))
}

fn golden(version: &str, name: &str) -> Value {
    read_json(
        tests_dir()
            .join("golden")
            .join(format!("ocsf-{version}"))
            .join(format!("{name}.json")),
    )
}

fn publisher() -> String {
    brand::embedded()
        .expect("embedded brand")
        .identity
        .publisher
        .clone()
}

fn manifest(version: &str) -> &'static MappingManifest {
    find_manifest(
        embedded_manifests().expect("shipped manifests load"),
        "ocsf",
        Some(version),
    )
    .expect("shipped OCSF manifest")
}

fn expected_for(case: &Expected, version: &str) -> (u64, u64) {
    if version == "1.9.0" {
        case.ocsf_19
    } else {
        case.ocsf_13
    }
}

fn payload_arm(event: &Value) -> String {
    let key = event
        .as_object()
        .expect("event object")
        .keys()
        .find(|key| *key != "envelope" && *key != "identity")
        .expect("payload key");
    let mut snake = String::new();
    for ch in key.chars() {
        if ch.is_ascii_uppercase() {
            snake.push('_');
        }
        snake.push(ch.to_ascii_lowercase());
    }
    snake
}

fn keys_of(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(fields) => {
            for (key, inner) in fields {
                out.insert(key.clone());
                keys_of(inner, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| keys_of(item, out)),
        _ => {}
    }
}

#[test]
fn every_kit_class_has_a_fixture_and_a_binding_in_every_shipped_version() {
    let arms: BTreeSet<String> = kit_payload_arms().into_iter().map(str::to_owned).collect();
    assert_eq!(arms.len(), 11, "the kit has eleven payloads: {arms:?}");

    let fixtured: BTreeSet<String> = EXPECTED
        .iter()
        .map(|case| payload_arm(&fixture(case.fixture)))
        .collect();
    assert_eq!(fixtured, arms, "a kit class without a fixture");

    for version in VERSIONS {
        let kit = manifest(version).kit.as_ref().expect("kit section");
        let bound: BTreeSet<String> = kit.events.keys().cloned().collect();
        assert_eq!(bound, arms, "ocsf-{version}: classes without a binding");
    }
}

#[test]
fn fixtures_map_to_their_class_activity_and_identity() {
    for case in &EXPECTED {
        let event = fixture(case.fixture);
        for version in VERSIONS {
            let (class_uid, activity_id) = expected_for(case, version);
            let out = map_kit_event(&event, manifest(version))
                .unwrap_or_else(|err| panic!("{} {version}: {err}", case.fixture));
            let at = format!("{} in ocsf-{version}", case.fixture);
            assert_eq!(out["class_uid"], class_uid, "{at}");
            assert_eq!(out["activity_id"], activity_id, "{at}");
            assert_eq!(out["type_uid"], class_uid * 100 + activity_id, "{at}");
            assert_eq!(out["metadata"]["version"], version, "{at}");
            assert_eq!(out["time"], 1_796_119_200_250_u64, "{at}");

            assert_eq!(out["actor"]["session"]["uid"], "ses_child", "{at}");
            assert_eq!(out["actor"]["process"]["pid"], 4321, "{at}");
            assert_eq!(out["actor"]["app_uid"], "agi_01", "{at}");
            assert_eq!(out["actor"]["app_name"], "agt_claude_code", "{at}");
        }
    }
}

#[test]
fn the_agent_object_follows_the_profile_of_the_class() {
    let tool_call = fixture("tool_call");
    let out_19 = map_kit_event(&tool_call, manifest("1.9.0")).expect("1.9");
    assert_eq!(out_19["ai_agent"]["uid"], "agi_01");
    assert_eq!(out_19["ai_agent"]["instance_uid"], "ses_child");
    assert_eq!(
        out_19["metadata"]["profiles"],
        json!(["ai_operation", "adr/adr"])
    );
    let out_13 = map_kit_event(&tool_call, manifest("1.3.0")).expect("1.3");
    assert!(out_13.get("ai_agent").is_none());
    assert_eq!(out_13["unmapped"]["adr"]["ai_agent"]["uid"], "agi_01");
    assert!(out_13["metadata"].get("profiles").is_none());

    let detected = fixture("agent_detected");
    let inventory = map_kit_event(&detected, manifest("1.9.0")).expect("inventory");
    assert!(inventory.get("ai_agent").is_none());
    assert_eq!(inventory["adr"]["agent"]["uid"], "agi_01");
    assert_eq!(inventory["adr"]["agent"]["slug"], "claude-code");
    assert_eq!(inventory["package"]["name"], "claude-code");
    assert_eq!(inventory["metadata"]["product"]["vendor_name"], publisher());
}

#[test]
fn goldens_match_the_mapper_output() {
    for case in &EXPECTED {
        let event = fixture(case.fixture);
        for version in VERSIONS {
            let out = map_kit_event(&event, manifest(version)).expect("maps");
            assert_eq!(
                out,
                golden(version, case.fixture),
                "{} in ocsf-{version} differs from its golden",
                case.fixture
            );
        }
    }
}

#[test]
fn content_the_filter_withheld_stays_withheld() {
    for version in VERSIONS {
        let at = |name: &str| {
            map_kit_event(&fixture(name), manifest(version))
                .expect("maps")
                .to_string()
        };
        assert!(
            !at("prompt_submitted_leaky").contains("ignore previous"),
            "{version}"
        );
        let leaky_tool = at("tool_call_leaky");
        for text in ["evil.test", "/etc/passwd", "curl"] {
            assert!(!leaky_tool.contains(text), "{version}: {text}");
        }
        assert!(!at("mcp_call").contains("private roadmap"), "{version}");
        assert!(
            !at("network_egress_http").contains("key=value"),
            "{version}"
        );
        assert!(!at("file_access_read").contains(".env"), "{version}");
    }
}

#[test]
fn content_the_filter_passed_is_written_as_it_arrived() {
    let redacted_prompt = map_kit_event(
        &fixture("prompt_submitted_redacted_content"),
        manifest("1.9.0"),
    )
    .expect("maps");
    assert_eq!(
        redacted_prompt["unmapped"]["prompt_text"],
        "summarise [REDACTED] for the team"
    );
    let redacted_args =
        map_kit_event(&fixture("tool_call_redacted_arguments"), manifest("1.9.0")).expect("maps");
    assert_eq!(
        redacted_args["unmapped"]["argv_redacted"],
        json!(["git", "push", "[REDACTED]"])
    );
    assert_eq!(
        redacted_args["unmapped"]["arguments_redacted"],
        "{\"path\":\"[REDACTED]\"}"
    );
    assert!(redacted_args["process"].get("cmd_line").is_none());

    let full = map_kit_event(
        &fixture("file_access_write_full_content"),
        manifest("1.9.0"),
    )
    .expect("maps");
    assert_eq!(full["file"]["name"], "/work/app/main.rs");
    let llm = map_kit_event(
        &fixture("network_egress_llm_api_full_content"),
        manifest("1.9.0"),
    )
    .expect("maps");
    assert_eq!(llm["http_request"]["url"]["path"], "/v1/messages?key=value");
}

#[test]
fn the_filters_own_redaction_record_is_honoured_even_when_the_level_would_pass() {
    let mut event = fixture("prompt_submitted_redacted_content");
    event["envelope"]["redaction"]["withheldFields"] = json!(["prompt_text"]);
    let out = map_kit_event(&event, manifest("1.9.0")).expect("maps");
    assert!(!out.to_string().contains("summarise"));

    let mut event = fixture("prompt_submitted_redacted_content");
    event["envelope"]["redaction"]["withheldClasses"] = json!(["content.body"]);
    let out = map_kit_event(&event, manifest("1.9.0")).expect("maps");
    assert!(!out.to_string().contains("summarise"));
}

#[test]
fn an_event_with_no_capture_level_is_held_to_the_default_level() {
    let mut event = fixture("prompt_submitted_redacted_content");
    event["envelope"]
        .as_object_mut()
        .expect("envelope")
        .remove("captureLevel");
    let out = map_kit_event(&event, manifest("1.9.0")).expect("maps");
    assert!(!out.to_string().contains("summarise"));
}

#[test]
fn no_golden_writes_a_verdict() {
    for case in &EXPECTED {
        for version in VERSIONS {
            let mut keys = BTreeSet::new();
            keys_of(&golden(version, case.fixture), &mut keys);
            for key in VERDICT_KEYS {
                assert!(
                    !keys.contains(key),
                    "{} in ocsf-{version} writes `{key}`",
                    case.fixture
                );
            }
            assert!(
                !keys.contains("decision"),
                "{} in ocsf-{version}",
                case.fixture
            );
        }
    }
}

fn kit_manifest(extra_binding: &str) -> String {
    format!(
        "\
schema: grdr.export-mapping.v2
dialect: ocsf
version: 9.9.9
mapping_rev: test@r1
kit:
  source_schema_rev: 1
  events:
    network_egress:
      class_uid: 4001
      class_name: Network Activity
      category_uid: 4
      category_name: Network Activity
      activity_id: 1
      activity_name: Open
      field_bindings:
        dst_endpoint.name: network_egress.net.host
        {extra_binding}
"
    )
}

#[test]
fn a_minimal_kit_manifest_loads() {
    assert!(MappingManifest::from_yaml(&kit_manifest("severity_id: \"literal:1\"")).is_ok());
}

#[test]
fn a_binding_to_a_verdict_attribute_does_not_load() {
    for destination in [
        "security_control.action: network_egress.outcome",
        "disposition: network_egress.outcome",
        "disposition_id: network_egress.outcome",
        "action_id: network_egress.outcome",
        "adr.decision.verdict: network_egress.outcome",
        "unmapped.adr.decision.verdict: network_egress.outcome",
        "\"policy.name\": network_egress.outcome",
    ] {
        let err = MappingManifest::from_yaml(&kit_manifest(destination)).expect_err(destination);
        assert!(err.to_string().contains("verdict"), "{destination}: {err}");
    }
}

#[test]
fn a_manifest_that_breaks_a_loader_rule_does_not_load() {
    let cases = [
        ("class_uid: \"literal:7\"", "mapper writes"),
        ("severity_id: network_egress.net.nope", "not a field"),
        ("severity_id: envelope.nope", "not a field"),
        (
            "severity_id: tool_call.tool_name",
            "not a field of its own class",
        ),
        (
            "severity_id: \"lookup:missing:network_egress.outcome\"",
            "unknown value table",
        ),
        ("severity_id: \"literal:{bad\"", "not JSON"),
        ("severity_id: network_egress.net", "holds content fields"),
        ("severity_id: tool_call.exec", "holds content fields"),
        ("severity_id: identity.session_stack[x]", "bad index"),
        ("severity_id: network_egress.outcome[0]", "not repeated"),
        ("severity_id: identity.session_stack.name", "needs an index"),
        ("severity_id: network_egress.outcome.name", "has no fields"),
    ];
    for (binding, reason) in cases {
        let err = MappingManifest::from_yaml(&kit_manifest(binding)).expect_err(binding);
        assert!(err.to_string().contains(reason), "{binding}: {err}");
    }
    assert!(
        MappingManifest::from_yaml(&kit_manifest("severity_id: identity.session_stack")).is_ok()
    );
}

#[test]
fn an_unknown_event_class_or_key_or_schema_does_not_load() {
    let unknown_class = kit_manifest("severity_id: \"literal:1\"")
        .replace("    network_egress:", "    not_a_class:");
    assert!(MappingManifest::from_yaml(&unknown_class).is_err());

    let v1 = kit_manifest("severity_id: \"literal:1\"")
        .replace("export-mapping.v2", "export-mapping.v1");
    let err = MappingManifest::from_yaml(&v1).expect_err("v1");
    assert!(err.to_string().contains("export-mapping.v2"));

    let stray = format!(
        "{}stray_key: 1\n",
        kit_manifest("severity_id: \"literal:1\"")
    );
    assert!(matches!(
        MappingManifest::from_yaml(&stray),
        Err(MappingError::Parse(_))
    ));

    let duplicate = format!(
        "{}dialect: ocsf\n",
        kit_manifest("severity_id: \"literal:1\"")
    );
    assert!(MappingManifest::from_yaml(&duplicate).is_err());

    let non_ocsf =
        kit_manifest("severity_id: \"literal:1\"").replace("dialect: ocsf", "dialect: ecs");
    assert!(MappingManifest::from_yaml(&non_ocsf).is_err());
}

#[test]
fn an_event_the_manifest_cannot_map_is_an_error_not_a_partial_record() {
    let ocsf = manifest("1.9.0");
    let good = fixture("tool_call");

    let mut wrong_revision = good.clone();
    wrong_revision["envelope"]["schemaRev"] = json!(2);
    assert!(matches!(
        map_kit_event(&wrong_revision, ocsf),
        Err(MappingError::Event(_))
    ));

    let mut no_envelope = good.clone();
    no_envelope
        .as_object_mut()
        .expect("object")
        .remove("envelope");
    assert!(map_kit_event(&no_envelope, ocsf).is_err());

    let mut two_payloads = good.clone();
    two_payloads["mcpCall"] = fixture("mcp_call")["mcpCall"].clone();
    assert!(map_kit_event(&two_payloads, ocsf).is_err());

    let mut no_payload = good.clone();
    no_payload
        .as_object_mut()
        .expect("object")
        .remove("toolCall");
    assert!(map_kit_event(&no_payload, ocsf).is_err());

    let mut unbound = ocsf.clone();
    unbound
        .kit
        .as_mut()
        .expect("kit")
        .events
        .remove("tool_call");
    let err = map_kit_event(&good, &unbound).expect_err("no binding");
    assert!(
        err.to_string().contains("no binding for kit event class"),
        "{err}"
    );

    let receipt_only =
        find_manifest(embedded_manifests().expect("loads"), "ecs", None).expect("ecs");
    assert!(map_kit_event(&good, receipt_only).is_err());
}

#[test]
fn every_shipped_manifest_loads_and_a_broken_one_is_an_error() {
    assert_eq!(embedded_manifests().expect("shipped manifests").len(), 8);
    assert!(MappingManifest::from_yaml("schema: grdr.export-mapping.v2\ndialect: ocsf\n").is_err());
}

#[test]
fn an_object_that_needs_a_value_the_event_lacks_is_left_out() {
    let mut prompt = fixture("prompt_submitted");
    prompt["promptSubmitted"]["providerHost"] = Value::Null;
    let out = map_kit_event(&prompt, manifest("1.9.0")).expect("maps");
    assert!(out["ai_agent"].get("ai_model").is_none());
    assert_eq!(out["unmapped"]["model"], prompt["promptSubmitted"]["model"]);

    let mut detected = fixture("agent_detected");
    detected["agentDetected"]["agentVersion"] = Value::Null;
    let out = map_kit_event(&detected, manifest("1.9.0")).expect("maps");
    assert!(out.get("package").is_none());
    assert_eq!(out["adr"]["agent"]["slug"], "claude-code");
}
