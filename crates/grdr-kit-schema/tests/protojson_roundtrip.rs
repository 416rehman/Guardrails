// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! ProtoJSON (`wire_name` enums, RFC 3339 timestamps) and protobuf binary round-trip tests
//! covering all 11 `grdr.kit.v1alpha1.KitEvent` payload variants.

use grdr_kit_schema::{
    ActionOutcome, ActionPhase, AgentDetected, AgentDiscoveryKind, AgentRemovalReason,
    AgentRemoved, ChannelKind, ControlPoint, CredAction, CredentialClass, ExecAction,
    ExecutableRef, FileAccess, FileAccessOperation, FileAction, GapReason, KIT_SCHEMA_REV,
    KitEnvelope, KitEvent, KitHealth, KitHealthKind, KitIdentity, KitSchemaError,
    KitSourceDegradationReason, KitSourceGap, KitSourceStatus, McpAction, McpCall, McpMethod,
    NetAction, NetworkEgress, NetworkEgressKind, PathClass, PathRef, PromptSubmitted,
    ProtoTimestamp, ProvenanceKind, Redaction, SecretAccess, SecretStoreKind, SessionEndReason,
    SessionEnded, SessionStartReason, SessionStarted, Source, ToolCall, kit_event,
};
use serde_json::Value;

const CAPTURE_UNSPECIFIED: i32 = 0;
const CAPTURE_METADATA: i32 = 1;
const CAPTURE_REDACTED_ARGUMENTS: i32 = 2;

fn sample_envelope() -> KitEnvelope {
    KitEnvelope {
        event_id: "evt_01JXYZ0000000000000000001".into(),
        schema_rev: KIT_SCHEMA_REV,
        kit_version: "0.1.0".into(),
        host_pseudonym: "hst_hmac_deadbeef".into(),
        observed_time: Some(ProtoTimestamp {
            seconds: 1_765_122_245,
            nanos: 123_456_789,
        }),
        monotonic_ns: 98_765_432_100,
        seq: 42,
        source: Some(Source {
            control_point: ControlPoint::Hook as i32,
            channel: ChannelKind::HookCallback as i32,
            channel_other: None,
            provenance: ProvenanceKind::Observed as i32,
            component: "grdr-kit-hook".into(),
            adapter: Some("claude-code".into()),
            agent_version: Some("2.1.0".into()),
        }),
        capture_level: CAPTURE_METADATA,
        redaction: Some(Redaction {
            withheld_classes: vec!["content.argument".into(), "content.body".into()],
            withheld_fields: vec!["prompt_text".into()],
            reason: "default_metadata_ceiling".into(),
            capture_level: "metadata".into(),
        }),
    }
}

fn sample_identity() -> KitIdentity {
    KitIdentity {
        agent_type_id: "agt_claude_code".into(),
        agent_instance_id: "agi_01".into(),
        session_stack: vec!["ses_root".into(), "ses_child".into()],
        tool_call_id: Some("tc_09".into()),
        pid: Some(4321),
        parent_pid: Some(1200),
        executable: Some(ExecutableRef {
            name: "claude".into(),
            identity: "exe_sha256:0123456789abcdef".into(),
            signer: Some("Anthropic PBC".into()),
            executable_path: None,
        }),
        user_pseudonym: Some("usr_hmac_cafe".into()),
    }
}

fn ensure(cond: bool, msg: impl Into<String>) -> Result<(), String> {
    if cond { Ok(()) } else { Err(msg.into()) }
}

fn check_ptr(val: &Value, pointer: &str, expected: &str, context: &str) -> Result<(), String> {
    let actual = val
        .pointer(pointer)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string at {pointer} in {context}"))?;
    ensure(
        actual == expected,
        format!(
            "JSON pointer {pointer} mismatch in {context}: got {actual:?}, expected {expected:?}"
        ),
    )
}

fn assert_roundtrip(
    payload_key: &str,
    payload: kit_event::Payload,
    expected_wire_pairs: &[(&str, &str)],
) -> Result<(), String> {
    let evt = KitEvent {
        envelope: Some(sample_envelope()),
        identity: Some(sample_identity()),
        payload: Some(payload),
    };

    let wire = evt.encode_proto();
    let decoded_wire = KitEvent::decode_proto(&wire).map_err(|e| e.to_string())?;
    ensure(
        decoded_wire == evt,
        format!("binary prost round-trip mismatch for {payload_key}"),
    )?;

    let json_text = evt.to_proto_json().map_err(|e| e.to_string())?;
    let val: Value = serde_json::from_str(&json_text).map_err(|e| e.to_string())?;

    check_ptr(
        &val,
        "/envelope/eventId",
        "evt_01JXYZ0000000000000000001",
        payload_key,
    )?;
    check_ptr(
        &val,
        "/envelope/hostPseudonym",
        "hst_hmac_deadbeef",
        payload_key,
    )?;
    check_ptr(
        &val,
        "/envelope/observedTime",
        "2025-12-07T15:44:05.123456789Z",
        payload_key,
    )?;
    check_ptr(&val, "/envelope/captureLevel", "metadata", payload_key)?;
    check_ptr(&val, "/envelope/source/controlPoint", "hook", payload_key)?;
    check_ptr(
        &val,
        "/envelope/source/channel",
        "hook_callback",
        payload_key,
    )?;
    check_ptr(&val, "/envelope/source/provenance", "observed", payload_key)?;
    ensure(
        val.get(payload_key).is_some(),
        format!("missing camelCase payload key {payload_key} in {json_text}"),
    )?;

    for (pointer, expected) in expected_wire_pairs {
        check_ptr(&val, pointer, expected, payload_key)?;
    }

    let decoded_json = KitEvent::from_proto_json(&json_text).map_err(|e| e.to_string())?;
    ensure(
        decoded_json == evt,
        format!("ProtoJSON round-trip mismatch for {payload_key}"),
    )
}

#[test]
fn protojson_and_proto_binary_roundtrip_all_eleven_payloads() -> Result<(), String> {
    let ts_window = ProtoTimestamp {
        seconds: 1_765_122_200,
        nanos: 500_000_000,
    };

    assert_roundtrip(
        "agentDetected",
        kit_event::Payload::AgentDetected(AgentDetected {
            agent_slug: "claude-code".into(),
            agent_version: Some("2.1.0".into()),
            discovery_kind: AgentDiscoveryKind::VendorDeclared as i32,
            vendor_declared: true,
            install_path: Some(PathRef {
                path_class: PathClass::Home as i32,
                prefix_template: "$HOME/.local/bin".into(),
                path_digest: "hmac_sha256:aaaa".into(),
                display_path: None,
            }),
        }),
        &[
            ("/agentDetected/discoveryKind", "vendor_declared"),
            ("/agentDetected/installPath/pathClass", "home"),
        ],
    )?;

    assert_roundtrip(
        "agentRemoved",
        kit_event::Payload::AgentRemoved(AgentRemoved {
            agent_slug: "claude-code".into(),
            reason: AgentRemovalReason::Exited as i32,
            exit_code: Some(0),
        }),
        &[("/agentRemoved/reason", "exited")],
    )?;

    assert_roundtrip(
        "sessionStarted",
        kit_event::Payload::SessionStarted(SessionStarted {
            session_id: "ses_child".into(),
            parent_session_id: Some("ses_root".into()),
            reason: SessionStartReason::Subagent as i32,
            workspace: Some(PathRef {
                path_class: PathClass::Workspace as i32,
                prefix_template: "$WORKSPACE".into(),
                path_digest: "hmac_sha256:bbbb".into(),
                display_path: None,
            }),
            model: Some("claude-sonnet-4".into()),
        }),
        &[
            ("/sessionStarted/reason", "subagent"),
            ("/sessionStarted/workspace/pathClass", "workspace"),
        ],
    )?;

    assert_roundtrip(
        "sessionEnded",
        kit_event::Payload::SessionEnded(SessionEnded {
            session_id: "ses_child".into(),
            reason: SessionEndReason::Completed as i32,
            duration_ms: 15_400,
            exit_code: Some(0),
        }),
        &[("/sessionEnded/reason", "completed")],
    )?;

    assert_roundtrip(
        "promptSubmitted",
        kit_event::Payload::PromptSubmitted(PromptSubmitted {
            prompt_digest: "hmac_sha256:cccc".into(),
            byte_size: 2048,
            model: "claude-sonnet-4".into(),
            provider_host: Some("api.anthropic.com".into()),
            input_tokens: Some(412),
            output_tokens: Some(0),
            prompt_text: None,
        }),
        &[
            ("/promptSubmitted/promptDigest", "hmac_sha256:cccc"),
            ("/promptSubmitted/model", "claude-sonnet-4"),
        ],
    )?;

    assert_roundtrip(
        "toolCall",
        kit_event::Payload::ToolCall(ToolCall {
            phase: ActionPhase::Outcome as i32,
            outcome: ActionOutcome::Completed as i32,
            tool_name: "Bash".into(),
            duration_ms: Some(38),
            exec: Some(ExecAction {
                executable: Some(ExecutableRef {
                    name: "git".into(),
                    identity: "exe_sha256:dddd".into(),
                    signer: None,
                    executable_path: None,
                }),
                command_classes: vec!["vcs_status".into()],
                argv_count: 2,
                argv_digest: "hmac_sha256:eeee".into(),
                cwd: Some(PathRef {
                    path_class: PathClass::Workspace as i32,
                    prefix_template: "$WORKSPACE".into(),
                    path_digest: "hmac_sha256:bbbb".into(),
                    display_path: None,
                }),
                exit_code: Some(0),
                argv_redacted: vec![],
                command_line: None,
            }),
            arguments_redacted: None,
        }),
        &[
            ("/toolCall/phase", "outcome"),
            ("/toolCall/outcome", "completed"),
            ("/toolCall/exec/cwd/pathClass", "workspace"),
        ],
    )?;

    assert_roundtrip(
        "mcpCall",
        kit_event::Payload::McpCall(McpCall {
            phase: ActionPhase::Intent as i32,
            outcome: ActionOutcome::Attempted as i32,
            method: McpMethod::ToolsCall as i32,
            observed_by: ControlPoint::McpBroker as i32,
            manifest_seen: true,
            canonical_tool_digest: "sha256:ffff".into(),
            argument_count: 2,
            argument_keys: vec!["owner".into(), "repo".into()],
            mcp: Some(McpAction {
                mcp_id: "mcp_github".into(),
                tool_name: "get_issue".into(),
                manifest_digest: "sha256:9999".into(),
                write_capable: false,
                arguments_preview: None,
            }),
        }),
        &[
            ("/mcpCall/phase", "intent"),
            ("/mcpCall/outcome", "attempted"),
            ("/mcpCall/method", "tools.call"),
            ("/mcpCall/observedBy", "mcp-broker"),
        ],
    )?;

    assert_roundtrip(
        "fileAccess",
        kit_event::Payload::FileAccess(FileAccess {
            phase: ActionPhase::Outcome as i32,
            outcome: ActionOutcome::Completed as i32,
            operation: FileAccessOperation::Write as i32,
            file: Some(FileAction {
                path: Some(PathRef {
                    path_class: PathClass::Workspace as i32,
                    prefix_template: "$WORKSPACE".into(),
                    path_digest: "hmac_sha256:bbbb".into(),
                    display_path: None,
                }),
                byte_count: Some(128),
                content_digest: Some("sha256:1234".into()),
                protected_category: None,
            }),
        }),
        &[
            ("/fileAccess/phase", "outcome"),
            ("/fileAccess/outcome", "completed"),
            ("/fileAccess/operation", "write"),
        ],
    )?;

    assert_roundtrip(
        "secretAccess",
        kit_event::Payload::SecretAccess(SecretAccess {
            phase: ActionPhase::Intent as i32,
            outcome: ActionOutcome::Attempted as i32,
            locator_id: "loc_ssh_id_ed25519".into(),
            credential_class: CredentialClass::Ssh as i32,
            store_kind: SecretStoreKind::PrivateKeyFile as i32,
            cred: Some(CredAction {
                credential_ref: "crd_hmac_1234".into(),
                credential_class: "ssh".into(),
                lease_id: String::new(),
                peer_verified: true,
                scope_classes: vec!["git_ssh".into()],
            }),
        }),
        &[
            ("/secretAccess/phase", "intent"),
            ("/secretAccess/credentialClass", "ssh"),
            ("/secretAccess/storeKind", "private_key_file"),
        ],
    )?;

    assert_roundtrip(
        "networkEgress",
        kit_event::Payload::NetworkEgress(NetworkEgress {
            phase: ActionPhase::Outcome as i32,
            outcome: ActionOutcome::Completed as i32,
            kind: NetworkEgressKind::LlmApi as i32,
            net: Some(NetAction {
                host: "api.anthropic.com".into(),
                port: 443,
                protocol: "https".into(),
                method: Some("POST".into()),
                destination_class: Some("model_endpoint".into()),
                request_target: None,
            }),
            bytes_sent: Some(1024),
            bytes_received: Some(4096),
        }),
        &[
            ("/networkEgress/phase", "outcome"),
            ("/networkEgress/outcome", "completed"),
            ("/networkEgress/kind", "llm_api"),
        ],
    )?;

    assert_roundtrip(
        "kitHealth",
        kit_event::Payload::KitHealth(KitHealth {
            kind: KitHealthKind::QueueOverflow as i32,
            total_drop_count: 5,
            first_dropped_seq: Some(11),
            last_dropped_seq: Some(15),
            window_start: Some(ts_window),
            window_end: Some(ProtoTimestamp {
                seconds: 1_765_122_245,
                nanos: 0,
            }),
            source_gaps: vec![KitSourceGap {
                control_point: ControlPoint::Sensor as i32,
                channel: ChannelKind::SensorExec as i32,
                channel_other: None,
                status: KitSourceStatus::Degraded as i32,
                status_reason: KitSourceDegradationReason::MissingEntitlement as i32,
                gap_reason: GapReason::SpoolShedding as i32,
                gap_reason_other: None,
                drop_count: 5,
                first_dropped_seq: Some(11),
                last_dropped_seq: Some(15),
                window_start: Some(ts_window),
                window_end: Some(ProtoTimestamp {
                    seconds: 1_765_122_245,
                    nanos: 0,
                }),
            }],
        }),
        &[
            ("/kitHealth/kind", "queue_overflow"),
            ("/kitHealth/windowStart", "2025-12-07T15:43:20.5Z"),
            ("/kitHealth/sourceGaps/0/controlPoint", "sensor"),
            ("/kitHealth/sourceGaps/0/channel", "sensor_exec"),
            ("/kitHealth/sourceGaps/0/status", "degraded"),
            (
                "/kitHealth/sourceGaps/0/statusReason",
                "missing_entitlement",
            ),
            ("/kitHealth/sourceGaps/0/gapReason", "spool_shedding"),
        ],
    )?;

    Ok(())
}

#[test]
fn protojson_accepts_canonical_proto_names_and_rejects_invalid_inputs() -> Result<(), String> {
    let canonical_json = r#"{
        "envelope": {
            "eventId": "evt_2",
            "schemaRev": 1,
            "kitVersion": "0.1.0",
            "hostPseudonym": "hst_1",
            "observedTime": "2026-01-02T03:04:05+00:00",
            "captureLevel": "CAPTURE_LEVEL_REDACTED_ARGUMENTS"
        },
        "agentRemoved": {
            "agentSlug": "codex",
            "reason": "AGENT_REMOVAL_REASON_IDLE_TIMEOUT"
        }
    }"#;
    let parsed = KitEvent::from_proto_json(canonical_json).map_err(|e| e.to_string())?;
    ensure(
        parsed.envelope.as_ref().map(|e| e.capture_level) == Some(CAPTURE_REDACTED_ARGUMENTS),
        "expected RedactedArguments from canonical proto name",
    )?;
    match parsed.payload {
        Some(kit_event::Payload::AgentRemoved(r)) => {
            ensure(
                r.reason == AgentRemovalReason::IdleTimeout as i32,
                "expected IdleTimeout from canonical proto name",
            )?;
        }
        other => return Err(format!("expected AgentRemoved payload, got {other:?}")),
    }

    let bad_enum = r#"{"agentRemoved":{"agentSlug":"codex","reason":"not_a_real_reason"}}"#;
    let res_bad_enum = KitEvent::from_proto_json(bad_enum);
    ensure(
        matches!(res_bad_enum, Err(KitSchemaError::ProtoJson(_))),
        format!("expected ProtoJson error for bad_enum, got {res_bad_enum:?}"),
    )?;

    let bad_ts = r#"{"envelope":{"observedTime":"0000-01-01T00:00:00Z"}}"#;
    let res_bad_ts = KitEvent::from_proto_json(bad_ts);
    ensure(
        matches!(res_bad_ts, Err(KitSchemaError::ProtoJson(_))),
        format!("expected ProtoJson error for bad_ts, got {res_bad_ts:?}"),
    )?;

    let dup_oneof = r#"{
        "agentDetected": {"agentSlug": "codex"},
        "agentRemoved": {"agentSlug": "codex", "reason": "exited"}
    }"#;
    let res_dup = KitEvent::from_proto_json(dup_oneof);
    ensure(
        matches!(res_dup, Err(KitSchemaError::ProtoJson(_))),
        format!("expected ProtoJson error for duplicate oneof arms, got {res_dup:?}"),
    )?;

    for (label, bad_json) in [
        (
            "unknown oneof arm",
            r#"{"unknownArm":{"agentSlug":"codex"}}"#,
        ),
        (
            "unknown top-level key with envelope",
            r#"{"envelope":{"eventId":"evt_1"},"unknownArm":{}}"#,
        ),
        (
            "duplicate envelope field",
            r#"{"envelope":{"eventId":"evt_1"},"envelope":{"eventId":"evt_2"}}"#,
        ),
    ] {
        let res = KitEvent::from_proto_json(bad_json);
        ensure(
            matches!(res, Err(KitSchemaError::ProtoJson(_))),
            format!("expected ProtoJson error for {label}, got {res:?}"),
        )?;
    }

    let res_bad_proto = KitEvent::decode_proto(&[0xff, 0xff, 0xff]);
    ensure(
        matches!(res_bad_proto, Err(KitSchemaError::DecodeProto(_))),
        format!("expected DecodeProto error, got {res_bad_proto:?}"),
    )?;
    Ok(())
}

#[test]
fn protojson_rejects_unknown_snake_case_and_duplicate_fields_in_nested_structs()
-> Result<(), String> {
    let cases = [
        ("envelope unknown", r#"{"envelope":{"extra":1}}"#),
        (
            "envelope snake_case",
            r#"{"envelope":{"event_id":"evt_1"}}"#,
        ),
        (
            "envelope duplicate",
            r#"{"envelope":{"eventId":"evt_1","eventId":"evt_2"}}"#,
        ),
        ("identity unknown", r#"{"identity":{"extra":1}}"#),
        (
            "identity snake_case",
            r#"{"identity":{"agent_type_id":"agt_1"}}"#,
        ),
        (
            "source snake_case",
            r#"{"envelope":{"source":{"control_point":"hook"}}}"#,
        ),
        (
            "redaction snake_case",
            r#"{"envelope":{"redaction":{"withheld_classes":[]}}}"#,
        ),
        (
            "executable snake_case",
            r#"{"identity":{"executable":{"executable_path":"/bin/sh"}}}"#,
        ),
        (
            "observedTime duplicate",
            r#"{"envelope":{"observedTime":{"seconds":1,"seconds":2}}}"#,
        ),
        (
            "agentDetected snake_case",
            r#"{"agentDetected":{"agent_slug":"codex"}}"#,
        ),
        (
            "pathRef snake_case",
            r#"{"agentDetected":{"installPath":{"path_class":"home"}}}"#,
        ),
        (
            "agentRemoved snake_case",
            r#"{"agentRemoved":{"agent_slug":"codex"}}"#,
        ),
        (
            "sessionStarted snake_case",
            r#"{"sessionStarted":{"session_id":"ses_1"}}"#,
        ),
        (
            "sessionEnded snake_case",
            r#"{"sessionEnded":{"session_id":"ses_1"}}"#,
        ),
        (
            "promptSubmitted snake_case",
            r#"{"promptSubmitted":{"prompt_digest":"d"}}"#,
        ),
        (
            "toolCall snake_case",
            r#"{"toolCall":{"tool_name":"Bash"}}"#,
        ),
        (
            "execAction snake_case",
            r#"{"toolCall":{"exec":{"command_classes":[]}}}"#,
        ),
        (
            "mcpCall snake_case",
            r#"{"mcpCall":{"canonical_tool_digest":"d"}}"#,
        ),
        (
            "mcpAction snake_case",
            r#"{"mcpCall":{"mcp":{"manifest_digest":"d"}}}"#,
        ),
        (
            "fileAccess snake_case",
            r#"{"fileAccess":{"operation":"read","file":{"byte_count":1}}}"#,
        ),
        (
            "secretAccess snake_case",
            r#"{"secretAccess":{"locator_id":"loc"}}"#,
        ),
        (
            "credAction snake_case",
            r#"{"secretAccess":{"cred":{"credential_ref":"crd_1"}}}"#,
        ),
        (
            "networkEgress snake_case",
            r#"{"networkEgress":{"bytes_sent":10}}"#,
        ),
        (
            "netAction snake_case",
            r#"{"networkEgress":{"net":{"destination_class":"llm"}}}"#,
        ),
        (
            "kitHealth snake_case",
            r#"{"kitHealth":{"total_drop_count":1}}"#,
        ),
        (
            "kitSourceGap snake_case",
            r#"{"kitHealth":{"sourceGaps":[{"drop_count":1}]}}"#,
        ),
    ];

    for (label, raw) in cases {
        let res = KitEvent::from_proto_json(raw);
        ensure(
            matches!(res, Err(KitSchemaError::ProtoJson(_))),
            format!("expected ProtoJson error for {label}, got {res:?}"),
        )?;
    }
    Ok(())
}

#[test]
fn protojson_handles_null_oneof_arms_and_null_field_defaults() -> Result<(), String> {
    let all_null = KitEvent::from_proto_json(
        r#"{
            "envelope": null,
            "identity": null,
            "agentDetected": null
        }"#,
    )
    .map_err(|e| e.to_string())?;
    ensure(
        all_null == KitEvent::default(),
        format!("expected default KitEvent for null top-level fields, got {all_null:?}"),
    )?;

    let second_arm_set = KitEvent::from_proto_json(
        r#"{
            "agentDetected": null,
            "agentRemoved": {"agentSlug": "codex", "reason": "exited"}
        }"#,
    )
    .map_err(|e| e.to_string())?;
    ensure(
        matches!(
            second_arm_set.payload,
            Some(kit_event::Payload::AgentRemoved(ref r)) if r.agent_slug == "codex"
        ),
        format!("expected AgentRemoved with null sibling arm, got {second_arm_set:?}"),
    )?;

    let first_arm_set = KitEvent::from_proto_json(
        r#"{
            "agentDetected": {"agentSlug": "codex"},
            "agentRemoved": null
        }"#,
    )
    .map_err(|e| e.to_string())?;
    ensure(
        matches!(
            first_arm_set.payload,
            Some(kit_event::Payload::AgentDetected(ref d)) if d.agent_slug == "codex"
        ),
        format!("expected AgentDetected with trailing null sibling arm, got {first_arm_set:?}"),
    )?;

    for (label, dup_json) in [
        (
            "null then value on same oneof arm",
            r#"{"agentDetected": null, "agentDetected": {"agentSlug": "codex"}}"#,
        ),
        (
            "value then null on same oneof arm",
            r#"{"agentDetected": {"agentSlug": "codex"}, "agentDetected": null}"#,
        ),
    ] {
        let res = KitEvent::from_proto_json(dup_json);
        ensure(
            matches!(res, Err(KitSchemaError::ProtoJson(_))),
            format!("expected duplicate field error for {label}, got {res:?}"),
        )?;
    }

    let null_nested = KitEvent::from_proto_json(
        r#"{
            "envelope": {
                "eventId": null,
                "schemaRev": null,
                "kitVersion": null,
                "hostPseudonym": null,
                "observedTime": {"seconds": null, "nanos": null},
                "monotonicNs": null,
                "seq": null,
                "source": {"controlPoint": null, "channel": null, "provenance": null, "component": null},
                "captureLevel": null,
                "redaction": {"withheldClasses": null, "withheldFields": null, "reason": null, "captureLevel": null}
            },
            "identity": {
                "agentTypeId": null,
                "agentInstanceId": null,
                "sessionStack": null
            },
            "kitHealth": {
                "kind": null,
                "totalDropCount": null,
                "sourceGaps": null
            }
        }"#,
    )
    .map_err(|e| e.to_string())?;
    let env = null_nested
        .envelope
        .as_ref()
        .ok_or("missing envelope after null field defaults")?;
    ensure(
        env.event_id.is_empty()
            && env.schema_rev == 0
            && env.capture_level == CAPTURE_UNSPECIFIED
            && env.observed_time
                == Some(ProtoTimestamp {
                    seconds: 0,
                    nanos: 0,
                }),
        format!("unexpected envelope defaults from null fields: {env:?}"),
    )?;
    ensure(
        matches!(
            null_nested.payload,
            Some(kit_event::Payload::KitHealth(ref h))
                if h.kind == KitHealthKind::Unspecified as i32
                    && h.total_drop_count == 0
                    && h.source_gaps.is_empty()
        ),
        format!(
            "unexpected kitHealth defaults from null fields: {:?}",
            null_nested.payload
        ),
    )?;
    Ok(())
}

#[test]
fn protojson_enforces_closed_vs_open_enum_rules_and_case_insensitive_unspecified()
-> Result<(), String> {
    let unspec = KitEvent::from_proto_json(
        r#"{
            "envelope": {
                "captureLevel": "capture_level_unspecified",
                "source": {
                    "controlPoint": "control_point_unspecified",
                    "channel": "channel_kind_unspecified",
                    "provenance": "unspecified"
                }
            },
            "agentDetected": {
                "agentSlug": "codex",
                "discoveryKind": "agent_discovery_kind_unspecified"
            }
        }"#,
    )
    .map_err(|e| e.to_string())?;
    let env = unspec.envelope.as_ref().ok_or("missing envelope")?;
    ensure(
        env.capture_level == CAPTURE_UNSPECIFIED,
        "expected an unspecified capture level",
    )?;
    let src = env.source.as_ref().ok_or("missing source")?;
    ensure(
        src.control_point == ControlPoint::Unspecified as i32
            && src.channel == ChannelKind::Unspecified as i32
            && src.provenance == ProvenanceKind::Unspecified as i32,
        format!("unexpected source enum defaults: {src:?}"),
    )?;

    // Valid integer tags decode and serialize to canonical wire_name on closed enums.
    let int_closed =
        KitEvent::from_proto_json(r#"{"agentRemoved":{"agentSlug":"codex","reason":1}}"#)
            .map_err(|e| e.to_string())?;
    ensure(
        matches!(
            int_closed.payload,
            Some(kit_event::Payload::AgentRemoved(ref r)) if r.reason == AgentRemovalReason::Exited as i32
        ),
        format!("expected Exited from tag 1, got {int_closed:?}"),
    )?;

    // Reject negative, undefined positive, and blank values on closed enums.
    for (label, raw) in [
        (
            "negative closed kit enum tag",
            r#"{"agentRemoved":{"agentSlug":"codex","reason":-1}}"#,
        ),
        (
            "undefined closed kit enum tag",
            r#"{"agentRemoved":{"agentSlug":"codex","reason":99}}"#,
        ),
        (
            "undefined closed common enum tag",
            r#"{"envelope":{"captureLevel":42}}"#,
        ),
        (
            "undefined closed ControlPoint tag",
            r#"{"envelope":{"source":{"controlPoint":99}}}"#,
        ),
        (
            "undefined closed McpMethod tag",
            r#"{"mcpCall":{"method":999}}"#,
        ),
        (
            "undefined closed SecretStoreKind tag",
            r#"{"secretAccess":{"storeKind":999}}"#,
        ),
        (
            "whitespace enum string",
            r#"{"agentRemoved":{"agentSlug":"codex","reason":"   "}}"#,
        ),
    ] {
        let res = KitEvent::from_proto_json(raw);
        ensure(
            matches!(res, Err(KitSchemaError::ProtoJson(_))),
            format!("expected closed-enum rejection for {label}, got {res:?}"),
        )?;
    }

    // Serialization also rejects undefined closed enum integer tags.
    let invalid_closed = KitEvent {
        payload: Some(kit_event::Payload::AgentRemoved(AgentRemoved {
            agent_slug: "codex".into(),
            reason: 999,
            exit_code: None,
        })),
        ..Default::default()
    };
    ensure(
        matches!(
            invalid_closed.to_proto_json(),
            Err(KitSchemaError::ProtoJson(_))
        ),
        "expected serialization failure for undefined closed enum tag 999",
    )?;

    // Open enums (ChannelKind, GapReason) preserve unknown numeric tags on ProtoJSON round-trip.
    let open_evt = KitEvent::from_proto_json(
        r#"{
            "envelope":{"source":{"controlPoint":"hook","channel":42,"provenance":"observed"}},
            "kitHealth":{"kind":"heartbeat","sourceGaps":[{"controlPoint":"sensor","channel":42,"status":"degraded","statusReason":"sensor_error","gapReason":77}]}
        }"#,
    )
    .map_err(|e| e.to_string())?;
    let roundtrip = open_evt.to_proto_json().map_err(|e| e.to_string())?;
    let reparsed = KitEvent::from_proto_json(&roundtrip).map_err(|e| e.to_string())?;
    ensure(
        reparsed == open_evt,
        "open enum unknown tags should round-trip identically",
    )?;
    Ok(())
}
