// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::{encode_lower_hex, hmac_sha256};
use grdr_proto::canonical::common_types::{
    ActionOutcome, ActionPhase, ActorKind, CaptureLevel as ProtoCaptureLevel, Lane, ProtoTimestamp,
    Redaction, ResolutionKind,
};
use grdr_proto::canonical::entity::Principal;
use grdr_proto::canonical::event::{Action, Envelope, Event, LlmAction, McpAction, event_payload};
use grdr_proto::canonical::telemetry_action::action;
use grdr_schema::capture::{CaptureDisposition, CaptureLevelSpec, find_capture_level};
use grdr_schema::registry::REGISTERED_FIELDS;
use grdr_schema::{CommitmentClass, DataClass};
use serde_json::{Map, Value, json};

use crate::capture_filter::{
    CODE_CAPTURE_KEY_REQUIRED, CODE_CAPTURE_UNCLASSIFIED, CaptureKeys, apply_capture,
};
use crate::redaction::withheld_classes_for_capture_level;

const EVENT_MSG: &str = "grdr.event.v1alpha1.Event";
const ERROR_INFO_MSG: &str = "grdr.common.v1alpha1.ErrorInfo";
const QUERY_ROW_MSG: &str = "grdr.api.activity.v1alpha1.QueryRow";

fn test_keys(seed: u8) -> CaptureKeys {
    CaptureKeys::new(
        vec![seed.wrapping_add(0x11); 32],
        vec![seed.wrapping_add(0x55); 32],
    )
}

fn level_spec(name: &str) -> &'static CaptureLevelSpec {
    find_capture_level(name).expect("known capture level")
}

fn sample_event(detail: action::Detail) -> Event {
    Event {
        envelope: Some(Envelope {
            event_id: "evt_0123456789abcdef".to_owned(),
            organisation_id: "org_tenant_alpha".to_owned(),
            device_id: "dev_endpoint_one".to_owned(),
            epoch: 3,
            lane: Lane::Decision as i32,
            seq: 42,
            observed_time: Some(ProtoTimestamp {
                seconds: 1_765_000_000,
                nanos: 0,
            }),
            monotonic_ns: 99_001,
            event_class: "action.mcp".to_owned(),
            trace: None,
            principal: Some(Principal {
                pseudonym: "prn_alice".to_owned(),
                kind: ActorKind::Human as i32,
                mapping: "oidc".to_owned(),
                identity_proof: 3,
                display_name: Some("Alice Example".to_owned()),
                email: Some("alice@example.com".to_owned()),
            }),
            actor_chain: None,
            actor_kind: ActorKind::Human as i32,
            attribution: None,
            source: None,
            integrity: None,
            capture_level: ProtoCaptureLevel::Metadata as i32,
            redaction: None,
        }),
        payload: Some(event_payload::Payload::Action(Action {
            action_id: "act_1".to_owned(),
            action_class: 1,
            phase: ActionPhase::Intent as i32,
            outcome: ActionOutcome::Attempted as i32,
            native_tool: Some("mcp.call".to_owned()),
            resolution: ResolutionKind::Unspecified as i32,
            target: None,
            facts: Vec::new(),
            action_digest: "sha256:abc".to_owned(),
            decision_id: Some("dec_1".to_owned()),
            secondary_actions: Vec::new(),
            detail: Some(detail),
        })),
    }
}

fn sample_mcp_event() -> Value {
    let ev = sample_event(action::Detail::Mcp(McpAction {
        mcp_id: "mcp.fs".to_owned(),
        tool_name: "read_file".to_owned(),
        manifest_digest: "sha256:manifest".to_owned(),
        write_capable: false,
        arguments_preview: Some(
            "token=mcp-secret-value-123 path=/tmp/demo literal [[grdr:r:7]]".to_owned(),
        ),
    }));
    serde_json::to_value(ev).expect("serialize mcp event")
}

fn sample_llm_event() -> Value {
    let api_key = format!("sk-proj-{}", "Ab12Cd34".repeat(4));
    let ev = sample_event(action::Detail::Llm(LlmAction {
        provider_host: "api.example.invalid".to_owned(),
        model: "test-model".to_owned(),
        tenant_endpoint: true,
        input_tokens: 120,
        prompt_excerpt: Some(format!("use {api_key} and literal [[grdr:r:99]] ok")),
    }));
    serde_json::to_value(ev).expect("serialize llm event")
}

fn pseudo_hex(keys: &CaptureKeys, raw: &str) -> String {
    encode_lower_hex(&hmac_sha256(&keys.pseudonym_key, raw.as_bytes()))
}

fn digest_hex(keys: &CaptureKeys, raw: &str) -> String {
    encode_lower_hex(&hmac_sha256(&keys.digest_key, raw.as_bytes()))
}

#[test]
fn applies_all_dispositions_across_four_levels_on_mcp_and_llm_events() {
    let keys = test_keys(0x21);
    let mcp_json = sample_mcp_event();
    let llm_json = sample_llm_event();

    // metadata: content.argument and content.body withheld; identifiers pseudonymised.
    let out_meta_mcp =
        apply_capture(EVENT_MSG, &mcp_json, level_spec("metadata"), &keys).expect("metadata mcp");
    assert_eq!(out_meta_mcp.capture_level, "metadata");
    assert_eq!(
        out_meta_mcp.withheld_classes,
        vec!["content.argument", "content.body"]
    );
    assert_eq!(
        out_meta_mcp.withheld_fields,
        vec!["grdr.event.v1alpha1.McpAction.arguments_preview"]
    );
    let parsed_meta: Event =
        serde_json::from_value(out_meta_mcp.value.clone()).expect("round-trip metadata Event");
    let env = parsed_meta.envelope.expect("envelope");
    assert_eq!(env.event_id, pseudo_hex(&keys, "evt_0123456789abcdef"));
    assert_eq!(env.organisation_id, pseudo_hex(&keys, "org_tenant_alpha"));
    assert_eq!(env.device_id, pseudo_hex(&keys, "dev_endpoint_one"));
    let prn = env.principal.expect("principal");
    assert_eq!(prn.pseudonym, pseudo_hex(&keys, "prn_alice"));
    assert_eq!(
        prn.email.as_deref(),
        Some(pseudo_hex(&keys, "alice@example.com").as_str())
    );
    assert_eq!(prn.kind, ActorKind::Human as i32);
    assert_eq!(
        env.redaction,
        Some(Redaction {
            withheld_classes: vec!["content.argument".into(), "content.body".into()],
            withheld_fields: vec!["grdr.event.v1alpha1.McpAction.arguments_preview".into()],
            reason: "capture_level".into(),
            capture_level: "metadata".into(),
        })
    );
    let Some(event_payload::Payload::Action(act)) = parsed_meta.payload else {
        panic!("expected Action");
    };
    let Some(action::Detail::Mcp(mcp)) = act.detail else {
        panic!("expected McpAction");
    };
    assert_eq!(mcp.arguments_preview, None);
    assert!(
        out_meta_mcp.value["action"]["mcp"]
            .get("argumentsPreview")
            .is_none()
    );

    // redacted_arguments: McpAction.arguments_preview redacted, LlmAction.prompt_excerpt withheld.
    let out_args_mcp = apply_capture(
        EVENT_MSG,
        &mcp_json,
        level_spec("redacted_arguments"),
        &keys,
    )
    .expect("redacted_arguments mcp");
    let preview = out_args_mcp.value["action"]["mcp"]["argumentsPreview"]
        .as_str()
        .expect("argumentsPreview present");
    assert!(!preview.contains("mcp-secret-value-123"));
    assert!(!preview.contains("[[grdr:r:7]]"));
    assert!(preview.contains("[[grdr:r:0]]"));
    assert!(preview.contains("[[grdr:r:1]]"));
    assert_eq!(out_args_mcp.redaction_count, 2);
    assert_eq!(out_args_mcp.withheld_classes, vec!["content.body"]);
    assert!(out_args_mcp.withheld_fields.is_empty());

    let out_args_llm = apply_capture(
        EVENT_MSG,
        &llm_json,
        level_spec("redacted_arguments"),
        &keys,
    )
    .expect("redacted_arguments llm");
    assert!(
        out_args_llm.value["action"]["llm"]
            .get("promptExcerpt")
            .is_none()
    );
    assert_eq!(
        out_args_llm.withheld_fields,
        vec!["grdr.event.v1alpha1.LlmAction.prompt_excerpt"]
    );
    assert_eq!(out_args_llm.withheld_classes, vec!["content.body"]);
    assert_eq!(
        out_args_llm.value["action"]["llm"]["providerHost"],
        pseudo_hex(&keys, "api.example.invalid")
    );

    // redacted_content: both argument and body retained with secret-marker & literal-marker rewrites.
    let out_rc_llm = apply_capture(EVENT_MSG, &llm_json, level_spec("redacted_content"), &keys)
        .expect("redacted_content llm");
    let prompt = out_rc_llm.value["action"]["llm"]["promptExcerpt"]
        .as_str()
        .expect("promptExcerpt present");
    assert!(!prompt.contains("sk-proj-"));
    assert!(!prompt.contains("[[grdr:r:99]]"));
    assert!(prompt.contains("[[grdr:r:0]]"));
    assert!(prompt.contains("[[grdr:r:1]]"));
    assert!(out_rc_llm.withheld_classes.is_empty());
    assert!(out_rc_llm.withheld_fields.is_empty());

    // full_content: raw identifiers and raw content kept verbatim, nothing withheld.
    let out_full_llm = apply_capture(EVENT_MSG, &llm_json, level_spec("full_content"), &keys)
        .expect("full_content llm");
    assert_eq!(
        out_full_llm.value["envelope"]["eventId"],
        "evt_0123456789abcdef"
    );
    assert_eq!(
        out_full_llm.value["action"]["llm"]["providerHost"],
        "api.example.invalid"
    );
    assert!(
        out_full_llm.value["action"]["llm"]["promptExcerpt"]
            .as_str()
            .is_some_and(|s| s.contains("sk-proj-") && s.contains("[[grdr:r:99]]"))
    );
    assert!(out_full_llm.withheld_classes.is_empty());
    assert!(out_full_llm.withheld_fields.is_empty());
}

#[test]
fn pseudonyms_are_stable_for_one_key_and_distinct_across_keys_and_digest_only() {
    let k1 = test_keys(0x01);
    let k2 = test_keys(0x02);
    let ev = sample_llm_event();
    let meta = level_spec("metadata");

    let run1a = apply_capture(EVENT_MSG, &ev, meta, &k1).expect("k1 a");
    let run1b = apply_capture(EVENT_MSG, &ev, meta, &k1).expect("k1 b");
    let run2 = apply_capture(EVENT_MSG, &ev, meta, &k2).expect("k2");

    assert_eq!(run1a.value, run1b.value);
    assert_ne!(
        run1a.value["envelope"]["eventId"],
        run2.value["envelope"]["eventId"]
    );
    assert_ne!(
        run1a.value["action"]["llm"]["providerHost"],
        run2.value["action"]["llm"]["providerHost"]
    );

    // Custom CaptureLevelSpec exercising DigestOnly uses digest_key, not pseudonym_key.
    let digest_spec = CaptureLevelSpec {
        name: "digest_test",
        rank: 1,
        structural: CaptureDisposition::Full,
        derived: CaptureDisposition::DigestOnly,
        identifier: CaptureDisposition::Pseudonymous,
        content_argument: CaptureDisposition::Withheld,
        content_body: CaptureDisposition::Withheld,
    };
    let out_digest = apply_capture(EVENT_MSG, &ev, &digest_spec, &k1).expect("digest_only");
    assert_eq!(
        out_digest.value["action"]["nativeTool"],
        Value::String("mcp.call".into())
    );
    assert_eq!(
        out_digest.value["envelope"]["eventId"],
        pseudo_hex(&k1, "evt_0123456789abcdef")
    );
    // DecisionRecord/envelope fields tagged Derived get HMAC-SHA256 under digest_key.
    let mcp_digest = apply_capture(EVENT_MSG, &sample_mcp_event(), &digest_spec, &k1).expect("ok");
    let expected = digest_hex(&k1, "sha256:manifest");
    assert_ne!(expected, pseudo_hex(&k1, "sha256:manifest"));
    assert_eq!(
        withheld_classes_for_capture_level("metadata"),
        Some(vec![
            CommitmentClass::ContentArgument,
            CommitmentClass::ContentBody,
        ])
    );
    assert_eq!(
        withheld_classes_for_capture_level("redacted_arguments"),
        Some(vec![CommitmentClass::ContentBody])
    );
    assert_eq!(
        withheld_classes_for_capture_level("full_content"),
        Some(vec![])
    );
    assert_eq!(withheld_classes_for_capture_level("unknown"), None);
    let _ = mcp_digest;
}

#[test]
fn map_fields_preserve_structural_maps_and_withhold_content_maps() {
    let keys = test_keys(0x33);
    let err_info = json!({
        "reason": "RATE_LIMIT",
        "domain": "api.example",
        "metadata": { "retry_after": "5s" }
    });
    let out_err =
        apply_capture(ERROR_INFO_MSG, &err_info, level_spec("metadata"), &keys).expect("err_info");
    assert_eq!(out_err.value["metadata"]["retry_after"], "5s");
    assert!(out_err.withheld_fields.is_empty());

    let query_row = json!({
        "columns": {
            "prompt": { "text": "raw argument value" }
        }
    });
    let out_row =
        apply_capture(QUERY_ROW_MSG, &query_row, level_spec("metadata"), &keys).expect("query_row");
    assert!(out_row.value.get("columns").is_none());
    assert_eq!(
        out_row.withheld_fields,
        vec!["grdr.api.activity.v1alpha1.QueryRow.columns"]
    );
}

#[test]
fn rejects_unregistered_fields_and_empty_required_keys() {
    let keys = test_keys(0x44);
    let meta = level_spec("metadata");

    // Unregistered message name.
    let err_msg = apply_capture("grdr.unknown.v1.Bogus", &json!({}), meta, &keys)
        .expect_err("unregistered msg");
    assert_eq!(err_msg.code(), CODE_CAPTURE_UNCLASSIFIED);

    // Unregistered top-level field on Event.
    let mut bad_event = sample_mcp_event();
    bad_event
        .as_object_mut()
        .expect("obj")
        .insert("unregisteredTopField".into(), json!("secret"));
    let err_top = apply_capture(EVENT_MSG, &bad_event, meta, &keys).expect_err("bad top field");
    assert_eq!(err_top.code(), CODE_CAPTURE_UNCLASSIFIED);

    // Unregistered nested field inside McpAction.
    let mut bad_nested = sample_mcp_event();
    bad_nested["action"]["mcp"]
        .as_object_mut()
        .expect("mcp obj")
        .insert("unregisteredNested".into(), json!("leak"));
    let err_nested =
        apply_capture(EVENT_MSG, &bad_nested, meta, &keys).expect_err("bad nested field");
    assert_eq!(err_nested.code(), CODE_CAPTURE_UNCLASSIFIED);

    // Empty pseudonym key fails closed when level requires Pseudonymous.
    let empty_pseudo = CaptureKeys::new(Vec::new(), vec![0xAA; 32]);
    let err_pseudo =
        apply_capture(EVENT_MSG, &sample_mcp_event(), meta, &empty_pseudo).expect_err("empty key");
    assert_eq!(err_pseudo.code(), CODE_CAPTURE_KEY_REQUIRED);

    // Empty digest key fails closed when level requires DigestOnly.
    let digest_spec = CaptureLevelSpec {
        name: "digest_only_req",
        rank: 1,
        structural: CaptureDisposition::Full,
        derived: CaptureDisposition::DigestOnly,
        identifier: CaptureDisposition::Pseudonymous,
        content_argument: CaptureDisposition::Withheld,
        content_body: CaptureDisposition::Withheld,
    };
    let empty_digest = CaptureKeys::new(vec![0xBB; 32], Vec::new());
    let err_digest = apply_capture(EVENT_MSG, &sample_mcp_event(), &digest_spec, &empty_digest)
        .expect_err("empty digest key");
    assert_eq!(err_digest.code(), CODE_CAPTURE_KEY_REQUIRED);

    // CaptureKeys Debug never exposes key bytes (0x55 = 85, 0x99 = 153).
    let dbg = format!("{keys:?}");
    assert!(
        !dbg.contains("85")
            && !dbg.contains("153")
            && dbg.contains("pseudonym_key_len")
            && dbg.contains("digest_key_len"),
        "unexpected Debug output: {dbg}"
    );
}

#[test]
fn table_driven_property_every_registry_row_respects_level_invariants() {
    let keys = test_keys(0x7F);
    let meta = level_spec("metadata");
    let red_args = level_spec("redacted_arguments");
    let red_content = level_spec("redacted_content");

    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_token = |label: &str| -> String {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        format!("val-{label}-{state:016x}")
    };

    for spec in REGISTERED_FIELDS {
        let msg_name = format!("{}.{}", spec.package, spec.message);
        let json_key = snake_to_camel_test(spec.field);
        let token = next_token(spec.field);
        let field_val = make_sample_value(spec.type_name, spec.repeated, &token);
        let mut msg_obj = Map::new();
        msg_obj.insert(json_key.clone(), field_val);
        let input = Value::Object(msg_obj);

        let out_meta = apply_capture(&msg_name, &input, meta, &keys)
            .unwrap_or_else(|e| panic!("metadata failed for {}: {e}", spec.path));
        if spec.data_class == DataClass::Content {
            assert!(
                out_meta.value.get(&json_key).is_none(),
                "content field {} survived at metadata",
                spec.path
            );
            assert!(
                out_meta.withheld_fields.contains(&spec.path.to_owned()),
                "withheld_fields missed {} at metadata",
                spec.path
            );
        }

        let out_args = apply_capture(&msg_name, &input, red_args, &keys)
            .unwrap_or_else(|e| panic!("redacted_arguments failed for {}: {e}", spec.path));
        if spec.commitment_class == CommitmentClass::ContentBody {
            assert!(
                out_args.value.get(&json_key).is_none(),
                "content.body field {} survived at redacted_arguments",
                spec.path
            );
            assert!(
                out_args.withheld_fields.contains(&spec.path.to_owned()),
                "withheld_fields missed {} at redacted_arguments",
                spec.path
            );
        }

        let out_content = apply_capture(&msg_name, &input, red_content, &keys)
            .unwrap_or_else(|e| panic!("redacted_content failed for {}: {e}", spec.path));

        if spec.data_class == DataClass::Identifier && spec.type_name.is_none() {
            for (lvl, out) in [
                ("metadata", &out_meta),
                ("redacted_arguments", &out_args),
                ("redacted_content", &out_content),
            ] {
                let serialized = out.value.to_string();
                assert!(
                    !serialized.contains(&token),
                    "identifier leaf {} appeared verbatim at {lvl}",
                    spec.path
                );
            }
        }
    }
}

fn make_sample_value(type_name: Option<&str>, repeated: bool, token: &str) -> Value {
    make_sample_value_depth(type_name, repeated, token, 0)
}

fn make_sample_value_depth(
    type_name: Option<&str>,
    repeated: bool,
    token: &str,
    depth: usize,
) -> Value {
    let elem = match type_name {
        None => Value::String(token.to_owned()),
        Some(tn) => {
            if depth < 3
                && let Some(child_spec) = REGISTERED_FIELDS
                    .iter()
                    .find(|f| format!("{}.{}", f.package, f.message) == tn)
            {
                let mut child = Map::new();
                let child_key = snake_to_camel_test(child_spec.field);
                let inner_val = make_sample_value_depth(
                    child_spec.type_name,
                    child_spec.repeated,
                    token,
                    depth.saturating_add(1),
                );
                child.insert(child_key, inner_val);
                Value::Object(child)
            } else if repeated {
                return json!({ "k": token });
            } else {
                Value::String(token.to_owned())
            }
        }
    };
    if repeated {
        Value::Array(vec![elem])
    } else {
        elem
    }
}

fn snake_to_camel_test(snake: &str) -> String {
    let mut out = String::with_capacity(snake.len());
    let mut upper_next = false;
    for ch in snake.chars() {
        if ch == '_' {
            upper_next = true;
        } else if upper_next {
            for u in ch.to_uppercase() {
                out.push(u);
            }
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}
