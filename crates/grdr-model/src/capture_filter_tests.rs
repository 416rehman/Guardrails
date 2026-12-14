// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use grdr_crypto::{encode_lower_hex, hmac_sha256};
use grdr_proto::api::activity::{QueryCellValue, QueryRow, StringList, query_cell_value};
use grdr_proto::canonical::common_types::{
    ActionOutcome, ActionPhase, ActorKind, CaptureLevel as ProtoCaptureLevel, Lane, ProtoTimestamp,
    Redaction, ResolutionKind,
};
use grdr_proto::canonical::entity::Principal;
use grdr_proto::canonical::event::{
    Action, Attribution, DeterministicFact, Envelope, Event, LlmAction, McpAction,
    deterministic_fact, event_payload,
};
use grdr_proto::canonical::telemetry_action::action;
use grdr_schema::capture::{
    CaptureDisposition, CaptureLevelSpec, PendingReclassificationHold, ReclassHoldKind,
    find_capture_level,
};
use grdr_schema::registry::{
    REGISTERED_EMPTY_MESSAGES, REGISTERED_FIELDS, RegistryFieldSpec, RegistryMapSpec,
};
use grdr_schema::{CommitmentClass, DataClass};
use serde_json::{Map, Value, json};

use crate::capture_filter::{
    CODE_CAPTURE_KEY_REQUIRED, CODE_CAPTURE_UNCLASSIFIED, CaptureKeys, apply_capture,
    apply_capture_with_holds,
};
use crate::capture_filter_index::{FieldRoute, registry_index, resolve_route};
use crate::redaction::withheld_classes_for_capture_level;

const EVENT_MSG: &str = "grdr.event.v1alpha1.Event";
const ERROR_INFO_MSG: &str = "grdr.common.v1alpha1.ErrorInfo";
const QUERY_ROW_MSG: &str = "grdr.api.activity.v1alpha1.QueryRow";

fn sample_event_id() -> String {
    format!("evt_{}", "0123456789abcdef")
}

fn sample_mcp_secret() -> String {
    format!("mcp-{}-value-123", "secret")
}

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
            event_id: sample_event_id(),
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
        arguments_preview: Some(format!(
            "token={} path=/tmp/demo literal [[grdr:r:7]]",
            sample_mcp_secret()
        )),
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
    let event_id = sample_event_id();
    assert_eq!(env.event_id, pseudo_hex(&keys, &event_id));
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
    assert!(!preview.contains(&sample_mcp_secret()));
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
    assert_eq!(out_full_llm.value["envelope"]["eventId"], sample_event_id());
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
    let event_id = sample_event_id();
    assert_eq!(
        out_digest.value["envelope"]["eventId"],
        pseudo_hex(&k1, &event_id)
    );
    // DecisionRecord/envelope/action fields tagged Derived get HMAC-SHA256 under digest_key.
    let mut derived_event = sample_mcp_event();
    derived_event["action"]
        .as_object_mut()
        .expect("action obj")
        .insert(
            "facts".into(),
            serde_json::to_value(vec![DeterministicFact {
                key: "sha256:manifest".to_owned(),
                origin: 1,
                analyser: "test".to_owned(),
                value: Some(deterministic_fact::Value::Tag("derived-tag".to_owned())),
            }])
            .expect("serialize facts"),
        );
    derived_event["envelope"]
        .as_object_mut()
        .expect("envelope obj")
        .insert(
            "attribution".into(),
            serde_json::to_value(Attribution {
                evidence: Vec::new(),
                evidence_other: Some("derived-evidence".to_owned()),
                grade: 1,
                score: 1,
            })
            .expect("serialize attribution"),
        );
    let mcp_digest = apply_capture(EVENT_MSG, &derived_event, &digest_spec, &k1).expect("ok");
    let expected = digest_hex(&k1, "sha256:manifest");
    assert_ne!(expected, pseudo_hex(&k1, "sha256:manifest"));
    assert_eq!(mcp_digest.value["action"]["facts"][0]["key"], expected);
    assert_eq!(
        mcp_digest.value["action"]["facts"][0]["tag"],
        digest_hex(&k1, "derived-tag")
    );
    assert_eq!(
        mcp_digest.value["envelope"]["attribution"]["evidenceOther"],
        digest_hex(&k1, "derived-evidence")
    );
    assert_eq!(
        mcp_digest.value["envelope"]["redaction"]["reason"],
        digest_hex(&k1, "capture_level")
    );
    assert_eq!(
        mcp_digest.withheld_classes,
        vec!["content.argument", "content.body"]
    );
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

    let mut cols = std::collections::HashMap::default();
    cols.insert(
        "prompt".to_owned(),
        QueryCellValue {
            kind: Some(query_cell_value::Kind::Text(format!(
                "sk-proj-{}",
                "A1b2C3d4".repeat(4)
            ))),
            ..Default::default()
        },
    );
    cols.insert(
        "okFlag".to_owned(),
        QueryCellValue {
            kind: Some(query_cell_value::Kind::Boolean(true)),
            ..Default::default()
        },
    );
    cols.insert(
        "count".to_owned(),
        QueryCellValue {
            kind: Some(query_cell_value::Kind::Number(42)),
            ..Default::default()
        },
    );
    cols.insert(
        "items".to_owned(),
        QueryCellValue {
            kind: Some(query_cell_value::Kind::from(StringList {
                values: vec![format!("sk-proj-{}", "Z9y8X7w6".repeat(4))],
                ..Default::default()
            })),
            ..Default::default()
        },
    );
    let proto_row = QueryRow {
        columns: cols,
        ..Default::default()
    };
    let serialized_row = serde_json::to_value(&proto_row).expect("serialize QueryRow");
    assert_eq!(
        serialized_row["columns"]["okFlag"],
        json!({ "boolean": true })
    );
    let round_tripped: QueryRow =
        serde_json::from_value(serialized_row.clone()).expect("deserialize QueryRow");
    assert_eq!(round_tripped, proto_row);

    let out_row_meta = apply_capture(
        QUERY_ROW_MSG,
        &serialized_row,
        level_spec("metadata"),
        &keys,
    )
    .expect("query_row metadata");
    assert!(out_row_meta.value.get("columns").is_none());
    assert_eq!(out_row_meta.redaction_count, 0);
    assert_eq!(
        out_row_meta.withheld_fields,
        vec!["grdr.api.activity.v1alpha1.QueryRow.columns"]
    );

    let out_row_args = apply_capture(
        QUERY_ROW_MSG,
        &serialized_row,
        level_spec("redacted_arguments"),
        &keys,
    )
    .expect("query_row redacted_arguments");
    assert_eq!(
        out_row_args.value["columns"]["items"]["list"]["values"][0],
        "[[grdr:r:0]]"
    );
    assert_eq!(
        out_row_args.value["columns"]["prompt"]["text"],
        "[[grdr:r:1]]"
    );
    assert_eq!(out_row_args.value["columns"]["okFlag"]["boolean"], true);
    assert_eq!(out_row_args.value["columns"]["count"]["number"], "42");
    assert_eq!(out_row_args.redaction_count, 2);

    // Stage 2 descends into registered map-value messages when a hold withholds a child field.
    let cell_text_hold = [PendingReclassificationHold {
        kind: ReclassHoldKind::Field,
        rfc: "0099",
        target: "grdr.api.activity.v1alpha1.QueryCellValue.text",
        successor: None,
        from_disposition: "content.body",
        to_disposition: "content.argument",
        from_sealable: None,
    }];
    let out_row_held = apply_capture_with_holds(
        QUERY_ROW_MSG,
        &serialized_row,
        level_spec("redacted_arguments"),
        &keys,
        None,
        &cell_text_hold,
    )
    .expect("held QueryCellValue.text");
    assert!(
        out_row_held.value["columns"]["prompt"]
            .get("text")
            .is_none()
    );
    assert_eq!(out_row_held.value["columns"]["okFlag"]["boolean"], true);
    assert!(
        out_row_held
            .withheld_fields
            .contains(&"grdr.api.activity.v1alpha1.QueryCellValue.text".to_owned())
    );
    assert_eq!(
        out_row_held.value["columns"]["items"]["list"]["values"][0],
        "[[grdr:r:0]]"
    );
    assert_eq!(out_row_held.redaction_count, 1);

    // Holding earlier column ("items") to Withheld leaves surviving column ("prompt") at [[grdr:r:0]].
    let list_values_hold = [PendingReclassificationHold {
        kind: ReclassHoldKind::Field,
        rfc: "0099",
        target: "grdr.api.activity.v1alpha1.StringList.values",
        successor: None,
        from_disposition: "content.body",
        to_disposition: "content.argument",
        from_sealable: None,
    }];
    let out_list_held = apply_capture_with_holds(
        QUERY_ROW_MSG,
        &serialized_row,
        level_spec("redacted_arguments"),
        &keys,
        None,
        &list_values_hold,
    )
    .expect("held StringList.values");
    assert_eq!(
        out_list_held.value["columns"]["prompt"]["text"],
        "[[grdr:r:0]]"
    );
    assert_eq!(out_list_held.redaction_count, 1);

    // Fail closed on malformed map values and unregistered map value keys (even when columns withheld).
    for bad_err in [
        json!({ "reason": "X", "metadata": { "k": { "nested": "bad" } } }),
        json!({ "reason": "X", "metadata": { "k": ["arr"] } }),
        json!({ "reason": "X", "metadata": { "k": 123 } }),
        json!({ "reason": "X", "metadata": { "k": null } }),
    ] {
        let err = apply_capture(ERROR_INFO_MSG, &bad_err, level_spec("full_content"), &keys)
            .expect_err("malformed ErrorInfo.metadata must fail closed");
        assert_eq!(err.code(), CODE_CAPTURE_UNCLASSIFIED);
    }
    for bad_row in [
        json!({ "columns": { "col": { "bogus": "val" } } }),
        json!({ "columns": { "col": "raw string" } }),
        json!({ "columns": { "col": null } }),
    ] {
        for lvl in ["metadata", "redacted_arguments"] {
            let err = apply_capture(QUERY_ROW_MSG, &bad_row, level_spec(lvl), &keys)
                .expect_err("invalid QueryCellValue must fail closed");
            assert_eq!(err.code(), CODE_CAPTURE_UNCLASSIFIED);
        }
    }

    // resolve_route fails closed on repeated field with unregistered type_name and no map_entry.
    let index = registry_index().expect("registry index");
    static FAKE_UNREGISTERED_REPEATED: RegistryFieldSpec = RegistryFieldSpec {
        path: "grdr.event.v1alpha1.Event.fake_repeated",
        package: "grdr.event.v1alpha1",
        message: "Event",
        field: "fake_repeated",
        number: 99,
        data_class: DataClass::Structural,
        content_kind: None,
        commitment_class: CommitmentClass::Structural,
        policy_readable: false,
        sealable: false,
        type_name: Some("grdr.unknown.v1.Unregistered"),
        scalar_type: None,
        repeated: true,
        map_entry: None,
    };
    let route_err = resolve_route(EVENT_MSG, &FAKE_UNREGISTERED_REPEATED, index)
        .expect_err("unregistered repeated type_name must fail closed");
    assert_eq!(route_err.code(), CODE_CAPTURE_UNCLASSIFIED);
    let _fake_map_type_check = |m: RegistryMapSpec| FieldRoute::MapEntry(m);
    let _ = _fake_map_type_check;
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
        let field_val = make_sample_value(spec, &token);
        let mut msg_obj = Map::new();
        msg_obj.insert(json_key.clone(), field_val);
        let input = Value::Object(msg_obj);

        let Ok(out_meta) = apply_capture(&msg_name, &input, meta, &keys) else {
            panic!("metadata failed for {}", spec.path);
        };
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

        let Ok(out_args) = apply_capture(&msg_name, &input, red_args, &keys) else {
            panic!("redacted_arguments failed for {}", spec.path);
        };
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

        let Ok(out_content) = apply_capture(&msg_name, &input, red_content, &keys) else {
            panic!("redacted_content failed for {}", spec.path);
        };
        assert!(
            out_content.withheld_fields.is_empty(),
            "redacted_content unexpectedly withheld fields for {}: {:?}",
            spec.path,
            out_content.withheld_fields
        );
        assert!(
            out_content.value.get(&json_key).is_some(),
            "redacted_content dropped {} completely",
            spec.path
        );
        if spec.data_class == DataClass::Content && spec.type_name.is_none() {
            assert!(
                out_content.value[&json_key].to_string().contains(&token),
                "non-secret content field {} was altered at redacted_content",
                spec.path
            );
        }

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

    // Nested messages with multiple sibling identifier/content leaves populate and filter every sibling.
    let target_ref_spec = REGISTERED_FIELDS
        .iter()
        .find(|f| f.path == "grdr.event.v1alpha1.Action.target")
        .expect("Action.target");
    let full_action = json!({
        "target": make_sample_value(target_ref_spec, "tok-target"),
    });
    let filtered_target = apply_capture(
        "grdr.event.v1alpha1.Action",
        &full_action,
        red_content,
        &keys,
    )
    .expect("TargetRef siblings filtered");
    assert_eq!(
        filtered_target.value["target"]["targetDigest"],
        pseudo_hex(&keys, "tok-target")
    );
    assert_eq!(
        filtered_target.value["target"]["classification"],
        "tok-target"
    );
    assert_eq!(filtered_target.value["target"]["value"], "tok-target");

    let exec_ref_spec = REGISTERED_FIELDS
        .iter()
        .find(|f| f.path == "grdr.event.v1alpha1.ExecAction.executable")
        .expect("ExecAction.executable");
    let exec_action = json!({
        "executable": make_sample_value(exec_ref_spec, "tok-exec"),
    });
    let filtered_exec = apply_capture("grdr.event.v1alpha1.ExecAction", &exec_action, meta, &keys)
        .expect("ExecutableRef siblings filtered at metadata");
    assert!(
        filtered_exec.value["executable"]
            .get("executablePath")
            .is_none()
    );
    for k in ["name", "identity", "signer"] {
        assert_eq!(filtered_exec.value["executable"][k], "tok-exec");
    }

    let principal_spec = REGISTERED_FIELDS
        .iter()
        .find(|f| f.path == "grdr.event.v1alpha1.Envelope.principal")
        .expect("Envelope.principal");
    let principal_input = json!({
        "principal": make_sample_value(principal_spec, "tok-prn"),
    });
    let filtered_principal = apply_capture(
        "grdr.event.v1alpha1.Envelope",
        &principal_input,
        red_content,
        &keys,
    )
    .expect("Principal siblings filtered");
    for k in ["pseudonym", "displayName", "email"] {
        assert_eq!(
            filtered_principal.value["principal"][k],
            pseudo_hex(&keys, "tok-prn"),
            "Principal sibling {k} must be pseudonymised"
        );
    }
    assert_eq!(filtered_principal.value["principal"]["mapping"], "tok-prn");
}

#[test]
fn encoded_secrets_and_withheld_subtrees_and_holds_are_enforced() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let keys = test_keys(0x61);
    let secret = format!("sk-proj-{}", "M1n2O3p4".repeat(4));
    let b64_secret = STANDARD.encode(secret.as_bytes());
    let b64_4_secret = (0..4).fold(secret.clone(), |acc, _| STANDARD.encode(acc.as_bytes()));
    let hex_secret: String = secret.bytes().map(|b| format!("{b:02x}")).collect();
    let pct_secret = secret.replace('-', "%2D");
    let gz = crate::secret_markers_tests::gzip_stored(secret.as_bytes());
    let hex_gz: String = gz.iter().map(|b| format!("{b:02x}")).collect();
    let b64_hex_gz = STANDARD.encode(hex_gz.as_bytes());
    let pct_b64_hex_gz: String = b64_hex_gz.bytes().map(|b| format!("%{b:02x}")).collect();

    for (label, encoded) in [
        ("base64", b64_secret),
        ("hex", hex_secret),
        ("url_percent", pct_secret),
        ("base64_4layer", b64_4_secret),
        ("url_b64_hex_gzip_4layer", pct_b64_hex_gz),
    ] {
        let mut mcp_ev = sample_mcp_event();
        mcp_ev["action"]["mcp"]["argumentsPreview"] = Value::String(encoded);
        let out = apply_capture(EVENT_MSG, &mcp_ev, level_spec("redacted_arguments"), &keys)
            .expect("redacted_arguments");
        assert_eq!(
            out.value["action"]["mcp"]["argumentsPreview"], "[[grdr:r:0]]",
            "{label} credential escaped capture_filter"
        );
        assert_eq!(out.redaction_count, 1);
    }

    let benign_3 = (0..3).fold("hello ordinary workspace text".to_owned(), |acc, _| {
        STANDARD.encode(acc.as_bytes())
    });
    let mut benign_ev = sample_mcp_event();
    benign_ev["action"]["mcp"]["argumentsPreview"] = Value::String(benign_3.clone());
    let benign_out = apply_capture(
        EVENT_MSG,
        &benign_ev,
        level_spec("redacted_arguments"),
        &keys,
    )
    .expect("benign 3-layer payload");
    assert_eq!(
        benign_out.value["action"]["mcp"]["argumentsPreview"],
        benign_3
    );
    assert_eq!(benign_out.redaction_count, 0);

    // Withheld subtree containing Redacted children ("mcp" < "target") must NOT increment redaction_count or shift indices.
    let mut subtree_ev = sample_mcp_event();
    subtree_ev["action"]
        .as_object_mut()
        .expect("action obj")
        .insert(
            "target".into(),
            json!({
                "targetDigest": "td_1",
                "classification": "path",
                "value": format!("token={} literal [[grdr:r:7]]", sample_mcp_secret()),
            }),
        );
    let mcp_hold = [PendingReclassificationHold {
        kind: ReclassHoldKind::Field,
        rfc: "0099",
        target: "grdr.event.v1alpha1.Action.mcp",
        successor: None,
        from_disposition: "content.body",
        to_disposition: "structural",
        from_sealable: None,
    }];
    let out_subtree = apply_capture_with_holds(
        EVENT_MSG,
        &subtree_ev,
        level_spec("redacted_arguments"),
        &keys,
        None,
        &mcp_hold,
    )
    .expect("withheld subtree");
    assert!(out_subtree.value["action"].get("mcp").is_none());
    assert_eq!(out_subtree.redaction_count, 2);
    assert_eq!(
        out_subtree.value["action"]["target"]["value"],
        "token=[[grdr:r:0]] literal [[grdr:r:1]]r:7]]"
    );

    // Custom CaptureLevelSpec restricting Derived and Structural on Redaction containers.
    let derived_withheld = CaptureLevelSpec {
        name: "derived_withheld",
        rank: 1,
        structural: CaptureDisposition::Full,
        derived: CaptureDisposition::Withheld,
        identifier: CaptureDisposition::Pseudonymous,
        content_argument: CaptureDisposition::Withheld,
        content_body: CaptureDisposition::Withheld,
    };
    let out_dw = apply_capture(EVENT_MSG, &sample_mcp_event(), &derived_withheld, &keys)
        .expect("derived withheld");
    assert!(
        out_dw.value["envelope"]["redaction"]
            .get("reason")
            .is_none()
    );
    assert!(out_dw.withheld_classes.contains(&"derived".to_owned()));
    assert!(
        out_dw
            .withheld_classes
            .contains(&"content.argument".to_owned())
    );
    assert!(out_dw.withheld_classes.contains(&"content.body".to_owned()));

    let structural_withheld = CaptureLevelSpec {
        name: "structural_withheld",
        rank: 1,
        structural: CaptureDisposition::Withheld,
        derived: CaptureDisposition::Full,
        identifier: CaptureDisposition::Pseudonymous,
        content_argument: CaptureDisposition::Full,
        content_body: CaptureDisposition::Full,
    };
    let out_sw = apply_capture(EVENT_MSG, &sample_mcp_event(), &structural_withheld, &keys)
        .expect("structural withheld");
    assert!(out_sw.value["envelope"].get("redaction").is_none());

    // PendingReclassificationHold matching <level>:<class> requires pseudonym_key and enforces held disposition.
    let level_hold = [PendingReclassificationHold {
        kind: ReclassHoldKind::Level,
        rfc: "0099",
        target: "full_content:identifier",
        successor: None,
        from_disposition: "pseudonymous",
        to_disposition: "full",
        from_sealable: None,
    }];
    let empty_pseudo = CaptureKeys::new(Vec::new(), vec![0xAA; 32]);
    let hold_key_err = apply_capture_with_holds(
        EVENT_MSG,
        &sample_mcp_event(),
        level_spec("full_content"),
        &empty_pseudo,
        None,
        &level_hold,
    )
    .expect_err("held identifier requires pseudonym_key");
    assert_eq!(hold_key_err.code(), CODE_CAPTURE_KEY_REQUIRED);

    let out_held_full = apply_capture_with_holds(
        EVENT_MSG,
        &sample_mcp_event(),
        level_spec("full_content"),
        &keys,
        None,
        &level_hold,
    )
    .expect("held identifier at full_content");
    let event_id = sample_event_id();
    assert_eq!(
        out_held_full.value["envelope"]["eventId"],
        pseudo_hex(&keys, &event_id)
    );

    // [[field]] hold on Derived predecessor successor chain.
    let successor_hold = [PendingReclassificationHold {
        kind: ReclassHoldKind::Field,
        rfc: "0099",
        target: "grdr.event.v1alpha1.Envelope.legacy_id",
        successor: Some("grdr.event.v1alpha1.Envelope.event_id"),
        from_disposition: "content.body",
        to_disposition: "removed",
        from_sealable: None,
    }];
    let err_succ = apply_capture_with_holds(
        EVENT_MSG,
        &sample_mcp_event(),
        level_spec("metadata"),
        &keys,
        None,
        &successor_hold,
    );
    let out_succ = err_succ.expect("successor hold");
    assert!(out_succ.value["envelope"].get("eventId").is_none());
    assert!(
        out_succ
            .withheld_fields
            .contains(&"grdr.event.v1alpha1.Envelope.event_id".to_owned())
    );

    // Empty registered messages (`OrganisationScope`, `CoverageComplete`) pass as `{}` and fail closed on unknown keys or non-objects.
    let scope_in = json!({ "organisation": {} });
    let scope_out = apply_capture(
        "grdr.api.activity.v1alpha1.ActivityScope",
        &scope_in,
        level_spec("metadata"),
        &keys,
    )
    .expect("empty OrganisationScope passes");
    assert_eq!(scope_out.value, scope_in);

    let cov_in = json!({ "complete": {} });
    let cov_out = apply_capture(
        "grdr.common.v1alpha1.Coverage",
        &cov_in,
        level_spec("metadata"),
        &keys,
    )
    .expect("empty CoverageComplete passes");
    assert_eq!(cov_out.value, cov_in);

    let bad_empty_field = apply_capture(
        "grdr.api.activity.v1alpha1.ActivityScope",
        &json!({ "organisation": { "bogus": "leak" } }),
        level_spec("metadata"),
        &keys,
    )
    .expect_err("unknown field inside empty message must fail closed");
    assert_eq!(bad_empty_field.code(), CODE_CAPTURE_UNCLASSIFIED);

    let bad_empty_shape = apply_capture(
        "grdr.api.activity.v1alpha1.ActivityScope",
        &json!({ "organisation": "not-an-object" }),
        level_spec("metadata"),
        &keys,
    )
    .expect_err("non-object empty message must fail closed");
    assert_eq!(bad_empty_shape.code(), CODE_CAPTURE_UNCLASSIFIED);
}

fn make_sample_value(spec: &RegistryFieldSpec, token: &str) -> Value {
    let mut visited = BTreeSet::new();
    let parent_msg = format!("{}.{}", spec.package, spec.message);
    make_sample_field_value(spec, &parent_msg, token, 0, &mut visited)
}

fn make_sample_field_value(
    spec: &RegistryFieldSpec,
    parent_msg: &str,
    token: &str,
    depth: usize,
    visited: &mut BTreeSet<String>,
) -> Value {
    if let Some(map_spec) = spec.map_entry {
        let mut map = Map::new();
        let entry_val = make_map_entry_sample(map_spec, token, depth, visited);
        map.insert("sample_key".to_owned(), entry_val);
        return Value::Object(map);
    }
    let elem = match spec.type_name {
        None => sample_scalar_value(spec.scalar_type, token),
        Some(tn) => {
            let flat_msg = format!("{parent_msg}.{}", spec.field);
            let target_msg = if REGISTERED_EMPTY_MESSAGES.contains(&tn)
                || REGISTERED_FIELDS
                    .iter()
                    .any(|f| format!("{}.{}", f.package, f.message) == tn)
            {
                tn.to_owned()
            } else {
                flat_msg
            };
            if depth < 3 && !visited.contains(&target_msg) {
                visited.insert(target_msg.clone());
                let mut child = Map::new();
                for child_spec in REGISTERED_FIELDS
                    .iter()
                    .filter(|f| format!("{}.{}", f.package, f.message) == target_msg)
                {
                    if let Some(child_tn) = child_spec.type_name
                        && (visited.contains(child_tn) || depth >= 2)
                    {
                        if child_spec.repeated && child_spec.map_entry.is_none() {
                            child.insert(
                                snake_to_camel_test(child_spec.field),
                                Value::Array(vec![]),
                            );
                        }
                        continue;
                    }
                    let child_key = snake_to_camel_test(child_spec.field);
                    let inner_val = make_sample_field_value(
                        child_spec,
                        &target_msg,
                        token,
                        depth.saturating_add(1),
                        visited,
                    );
                    child.insert(child_key, inner_val);
                }
                visited.remove(&target_msg);
                Value::Object(child)
            } else if spec.repeated {
                return Value::Array(vec![]);
            } else {
                Value::Object(Map::new())
            }
        }
    };
    if spec.repeated {
        Value::Array(vec![elem])
    } else {
        elem
    }
}

fn make_map_entry_sample(
    map_spec: RegistryMapSpec,
    token: &str,
    depth: usize,
    visited: &mut BTreeSet<String>,
) -> Value {
    if map_spec.value_type == "message"
        && let Some(val_tn) = map_spec.value_type_name
    {
        if val_tn == "grdr.api.activity.v1alpha1.QueryCellValue" {
            return json!({ "text": token });
        }
        let mut child = Map::new();
        if depth < 3 && !visited.contains(val_tn) {
            visited.insert(val_tn.to_owned());
            for child_spec in REGISTERED_FIELDS
                .iter()
                .filter(|f| format!("{}.{}", f.package, f.message) == val_tn)
            {
                let child_key = snake_to_camel_test(child_spec.field);
                let inner_val = make_sample_field_value(
                    child_spec,
                    val_tn,
                    token,
                    depth.saturating_add(1),
                    visited,
                );
                child.insert(child_key, inner_val);
            }
            visited.remove(val_tn);
        }
        return Value::Object(child);
    }
    sample_scalar_value(Some(map_spec.value_type), token)
}

fn sample_scalar_value(scalar_type: Option<&str>, token: &str) -> Value {
    match scalar_type {
        Some("bool") => Value::Bool(true),
        Some(
            "int32" | "sint32" | "sfixed32" | "int64" | "sint64" | "sfixed64" | "uint32"
            | "fixed32" | "uint64" | "fixed64",
        ) => json!(1),
        Some("float" | "double") => json!(1.0),
        _ => Value::String(token.to_owned()),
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

#[test]
fn r17b_lattice_meet_converges_incompatible_dispositions_to_withheld() {
    let keys = test_keys(0x71);

    // Level hold: Pseudonymous (metadata:identifier) meet Redacted -> Withheld
    let id_redacted_hold = [PendingReclassificationHold {
        kind: ReclassHoldKind::Level,
        rfc: "0100",
        target: "metadata:identifier",
        successor: None,
        from_disposition: "redacted",
        to_disposition: "pseudonymous",
        from_sealable: None,
    }];
    let out_id_red = apply_capture_with_holds(
        EVENT_MSG,
        &sample_mcp_event(),
        level_spec("metadata"),
        &keys,
        None,
        &id_redacted_hold,
    )
    .expect("metadata:identifier + redacted hold");
    assert!(
        out_id_red
            .withheld_classes
            .contains(&"identifier".to_owned())
    );
    assert!(out_id_red.value["envelope"].get("eventId").is_none());

    // Level hold: Redacted (redacted_arguments:content.argument) meet DigestOnly / Pseudonymous -> Withheld
    for held in ["digest_only", "pseudonymous"] {
        let arg_hold = [PendingReclassificationHold {
            kind: ReclassHoldKind::Level,
            rfc: "0101",
            target: "redacted_arguments:content.argument",
            successor: None,
            from_disposition: held,
            to_disposition: "redacted",
            from_sealable: None,
        }];
        let out_arg = apply_capture_with_holds(
            EVENT_MSG,
            &sample_mcp_event(),
            level_spec("redacted_arguments"),
            &keys,
            None,
            &arg_hold,
        )
        .expect("redacted_arguments:content.argument hold");
        assert!(
            out_arg
                .withheld_classes
                .contains(&"content.argument".to_owned()),
            "expected content.argument Withheld when meeting Redacted with {held}"
        );
        assert!(
            out_arg.value["action"]["mcp"]
                .get("argumentsPreview")
                .is_none(),
            "expected argumentsPreview omitted when meeting Redacted with {held}"
        );
    }

    // Level hold: Pseudonymous (metadata:identifier) meet DigestOnly -> Withheld
    let id_digest_hold = [PendingReclassificationHold {
        kind: ReclassHoldKind::Level,
        rfc: "0102",
        target: "metadata:identifier",
        successor: None,
        from_disposition: "digest_only",
        to_disposition: "pseudonymous",
        from_sealable: None,
    }];
    let out_id_dig = apply_capture_with_holds(
        EVENT_MSG,
        &sample_mcp_event(),
        level_spec("metadata"),
        &keys,
        None,
        &id_digest_hold,
    )
    .expect("metadata:identifier + digest_only hold");
    assert!(
        out_id_dig
            .withheld_classes
            .contains(&"identifier".to_owned())
    );
    assert!(out_id_dig.value["envelope"].get("eventId").is_none());

    // Field holds combining incompatible dispositions also converge to Withheld.
    for from_disp in ["redacted", "digest_only"] {
        let field_id_hold = [PendingReclassificationHold {
            kind: ReclassHoldKind::Field,
            rfc: "0103",
            target: "grdr.event.v1alpha1.Envelope.event_id",
            successor: None,
            from_disposition: from_disp,
            to_disposition: "pseudonymous",
            from_sealable: None,
        }];
        let out = apply_capture_with_holds(
            EVENT_MSG,
            &sample_mcp_event(),
            level_spec("metadata"),
            &keys,
            None,
            &field_id_hold,
        )
        .expect("field hold on event_id");
        assert!(
            out.value["envelope"].get("eventId").is_none(),
            "eventId must be withheld when combining Pseudonymous with {from_disp}"
        );
        assert!(
            out.withheld_fields
                .contains(&"grdr.event.v1alpha1.Envelope.event_id".to_owned())
        );
    }

    for from_disp in ["digest_only", "pseudonymous"] {
        let field_arg_hold = [PendingReclassificationHold {
            kind: ReclassHoldKind::Field,
            rfc: "0104",
            target: "grdr.event.v1alpha1.McpAction.arguments_preview",
            successor: None,
            from_disposition: from_disp,
            to_disposition: "redacted",
            from_sealable: None,
        }];
        let out = apply_capture_with_holds(
            EVENT_MSG,
            &sample_mcp_event(),
            level_spec("redacted_arguments"),
            &keys,
            None,
            &field_arg_hold,
        )
        .expect("field hold on arguments_preview");
        assert!(
            out.value["action"]["mcp"].get("argumentsPreview").is_none(),
            "argumentsPreview must be withheld when combining Redacted with {from_disp}"
        );
        assert!(
            out.withheld_fields
                .contains(&"grdr.event.v1alpha1.McpAction.arguments_preview".to_owned())
        );
    }

    // Dual level holds on Full (full_content:identifier) combining Redacted + Pseudonymous -> Withheld
    let dual_holds = [
        PendingReclassificationHold {
            kind: ReclassHoldKind::Level,
            rfc: "0105",
            target: "full_content:identifier",
            successor: None,
            from_disposition: "pseudonymous",
            to_disposition: "full",
            from_sealable: None,
        },
        PendingReclassificationHold {
            kind: ReclassHoldKind::Level,
            rfc: "0106",
            target: "full_content:identifier",
            successor: None,
            from_disposition: "redacted",
            to_disposition: "full",
            from_sealable: None,
        },
    ];
    let out_dual = apply_capture_with_holds(
        EVENT_MSG,
        &sample_mcp_event(),
        level_spec("full_content"),
        &keys,
        None,
        &dual_holds,
    )
    .expect("dual conflicting holds at full_content");
    assert!(out_dual.withheld_classes.contains(&"identifier".to_owned()));
    assert!(out_dual.value["envelope"].get("eventId").is_none());
}

#[test]
fn non_string_json_primitives_fail_closed_on_string_identifier_and_content_fields() {
    let keys = test_keys(0x72);

    let mut bad_event_id = sample_mcp_event();
    bad_event_id["envelope"]["eventId"] = json!(12345);
    let err = apply_capture(EVENT_MSG, &bad_event_id, level_spec("metadata"), &keys)
        .expect_err("numeric eventId must fail closed");
    assert_eq!(err.code(), CODE_CAPTURE_UNCLASSIFIED);

    let mut bad_email = sample_mcp_event();
    bad_email["envelope"]["principal"]["email"] = json!(true);
    let err = apply_capture(EVENT_MSG, &bad_email, level_spec("metadata"), &keys)
        .expect_err("boolean principal.email must fail closed");
    assert_eq!(err.code(), CODE_CAPTURE_UNCLASSIFIED);

    let mut bad_arg_num = sample_mcp_event();
    bad_arg_num["action"]["mcp"]["argumentsPreview"] = json!(9876);
    let err = apply_capture(
        EVENT_MSG,
        &bad_arg_num,
        level_spec("redacted_arguments"),
        &keys,
    )
    .expect_err("numeric argumentsPreview must fail closed");
    assert_eq!(err.code(), CODE_CAPTURE_UNCLASSIFIED);

    let mut bad_arg_bool = sample_mcp_event();
    bad_arg_bool["action"]["mcp"]["argumentsPreview"] = json!(false);
    let err = apply_capture(EVENT_MSG, &bad_arg_bool, level_spec("full_content"), &keys)
        .expect_err("bool argumentsPreview must fail closed at full_content too");
    assert_eq!(err.code(), CODE_CAPTURE_UNCLASSIFIED);

    // TargetRef.classification is proto string (structural)
    let mut bad_target_cls = sample_mcp_event();
    bad_target_cls["action"]["target"] = json!({
        "targetDigest": "td_1",
        "classification": 1,
        "value": "safe-value",
    });
    for lvl in ["metadata", "redacted_arguments"] {
        let err = apply_capture(EVENT_MSG, &bad_target_cls, level_spec(lvl), &keys)
            .expect_err("numeric TargetRef.classification must fail closed");
        assert_eq!(err.code(), CODE_CAPTURE_UNCLASSIFIED);
    }

    // Bytes identifier field (FiveWayCommitments.salt_identifier)
    let bad_commitments = json!({
        "dIdentifier": "d1",
        "dStructural": "d2",
        "dDerived": "d3",
        "dArgument": "d4",
        "dBody": "d5",
        "saltIdentifier": 42
    });
    let err = apply_capture(
        "grdr.event.v1alpha1.FiveWayCommitments",
        &bad_commitments,
        level_spec("metadata"),
        &keys,
    )
    .expect_err("numeric bytes saltIdentifier must fail closed");
    assert_eq!(err.code(), CODE_CAPTURE_UNCLASSIFIED);

    // Repeated string content.argument field (ExecAction.argv_redacted)
    for bad_argv in [json!([123]), json!(["ls", null])] {
        let bad_exec = json!({
            "executable": { "name": "sh", "identity": "id", "signer": "sig" },
            "argvCount": 1,
            "argvDigest": "sha256:argv",
            "argvRedacted": bad_argv,
        });
        let err = apply_capture(
            "grdr.event.v1alpha1.ExecAction",
            &bad_exec,
            level_spec("redacted_arguments"),
            &keys,
        )
        .expect_err("non-string element in repeated string argvRedacted must fail closed");
        assert_eq!(err.code(), CODE_CAPTURE_UNCLASSIFIED);
    }

    // Foreign google.protobuf.Timestamp accepts string or object, never raw number
    let mut bad_ts = sample_mcp_event();
    bad_ts["envelope"]["observedTime"] = json!(1_765_000_000);
    let err = apply_capture(EVENT_MSG, &bad_ts, level_spec("metadata"), &keys)
        .expect_err("numeric Timestamp must fail closed");
    assert_eq!(err.code(), CODE_CAPTURE_UNCLASSIFIED);

    // Typed numeric scalars validate strictly: bad type fails closed, valid ProtoJSON passes.
    let mut bad_bool = sample_mcp_event();
    bad_bool["action"]["mcp"]["writeCapable"] = json!("true");
    let err = apply_capture(EVENT_MSG, &bad_bool, level_spec("metadata"), &keys)
        .expect_err("stringified bool must fail closed");
    assert_eq!(err.code(), CODE_CAPTURE_UNCLASSIFIED);

    let mut bad_int = sample_mcp_event();
    bad_int["envelope"]["seq"] = json!("not-an-integer");
    let err = apply_capture(EVENT_MSG, &bad_int, level_spec("metadata"), &keys)
        .expect_err("non-numeric uint64 string must fail closed");
    assert_eq!(err.code(), CODE_CAPTURE_UNCLASSIFIED);

    let mut valid_protojson_i64 = sample_mcp_event();
    valid_protojson_i64["envelope"]["seq"] = json!("42");
    let ok_i64 = apply_capture(
        EVENT_MSG,
        &valid_protojson_i64,
        level_spec("metadata"),
        &keys,
    )
    .expect("ProtoJSON decimal string uint64 passes");
    assert_eq!(ok_i64.value["envelope"]["seq"], json!("42"));

    let mut bad_u32 = sample_mcp_event();
    bad_u32["envelope"]["attribution"] = json!({
        "evidence": [],
        "grade": -1,
        "score": 1
    });
    let err = apply_capture(EVENT_MSG, &bad_u32, level_spec("metadata"), &keys)
        .expect_err("negative uint32 must fail closed");
    assert_eq!(err.code(), CODE_CAPTURE_UNCLASSIFIED);
}
