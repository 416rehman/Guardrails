// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! ProtoJSON (`wire_name` enums, RFC 3339 timestamps) and protobuf binary round-trip tests
//! covering all 11 `grdr.kit.v1alpha1.KitEvent` payload variants.

use grdr_kit_schema::{
    ActionOutcome, ActionPhase, AgentDetected, AgentDiscoveryKind, AgentRemovalReason,
    AgentRemoved, CaptureLevel, ChannelKind, ControlPoint, CredAction, CredentialClass, ExecAction,
    ExecutableRef, FileAccess, FileAccessOperation, FileAction, GapReason, KIT_SCHEMA_REV,
    KitEnvelope, KitEvent, KitHealth, KitHealthKind, KitIdentity, KitSchemaError,
    KitSourceDegradationReason, KitSourceGap, KitSourceStatus, McpAction, McpCall, McpMethod,
    NetAction, NetworkEgress, NetworkEgressKind, PathClass, PathRef, PromptSubmitted,
    ProtoTimestamp, ProvenanceKind, Redaction, SecretAccess, SecretStoreKind, SessionEndReason,
    SessionEnded, SessionStartReason, SessionStarted, Source, ToolCall, kit_event,
};
use serde_json::Value;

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
        capture_level: CaptureLevel::Metadata as i32,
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
        parsed.envelope.as_ref().map(|e| e.capture_level)
            == Some(CaptureLevel::RedactedArguments as i32),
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
