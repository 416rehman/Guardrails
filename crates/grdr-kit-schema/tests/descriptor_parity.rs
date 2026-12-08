// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Descriptor parity and verdict-isolation tests for `grdr-kit-schema` against `proto.binpb`.

use std::collections::{BTreeMap, BTreeSet};

use grdr_kit_schema::serde_kit::WireEnumCodec;
use grdr_kit_schema::{
    ActionOutcome, ActionPhase, AgentDetected, AgentDiscoveryKind, AgentRemovalReason,
    AgentRemoved, CaptureLevel, ChannelKind, ControlPoint, CredAction, CredentialClass, ExecAction,
    ExecutableRef, FileAccess, FileAccessOperation, FileAction, GapReason, KitEnvelope, KitEvent,
    KitHealth, KitHealthKind, KitIdentity, KitSourceDegradationReason, KitSourceGap,
    KitSourceStatus, McpAction, McpCall, McpMethod, NetAction, NetworkEgress, NetworkEgressKind,
    PathClass, PathRef, PromptSubmitted, ProtoTimestamp, ProvenanceKind, Redaction, SecretAccess,
    SecretStoreKind, SessionEndReason, SessionEnded, SessionStartReason, SessionStarted, Source,
    ToolCall, kit_event,
};
use prost::Message as _;

const PROTO_BINPB: &[u8] = include_bytes!("../../grdr-proto/descriptors/proto.binpb");
const FORBIDDEN_PACKAGES: &[&str] = &["grdr.decision.", "grdr.finding.", "grdr.assurance."];
const FORBIDDEN_MESSAGES: &[&str] = &[
    "grdr.event.v1alpha1.Action",
    "grdr.event.v1alpha1.Envelope",
    "grdr.event.v1alpha1.Event",
];
const FIELD_TYPE_MESSAGE: i32 = 11;
const FIELD_TYPE_ENUM: i32 = 14;
const FORBIDDEN_ENUMS: &[&str] = &[
    "grdr.common.v1alpha1.Mode",
    "grdr.common.v1alpha1.Verdict",
    "grdr.common.v1alpha1.AssuranceLevel",
    "grdr.common.v1alpha1.ApprovalGrade",
    "grdr.common.v1alpha1.ApprovalStatus",
    "grdr.common.v1alpha1.GrantScope",
    "grdr.common.v1alpha1.KillScope",
    "grdr.common.v1alpha1.KillAction",
    "grdr.common.v1alpha1.KillState",
    "grdr.common.v1alpha1.FindingClass",
    "grdr.common.v1alpha1.FindingSeverity",
    "grdr.common.v1alpha1.FindingLifecycle",
    "grdr.common.v1alpha1.EvidenceKind",
    "grdr.common.v1alpha1.ControlStrength",
    "grdr.common.v1alpha1.OnFailure",
    "grdr.common.v1alpha1.TamperGrade",
    "grdr.common.v1alpha1.Disposition",
    "grdr.common.v1alpha1.ContainmentMode",
    "grdr.common.v1alpha1.CredentialMode",
    "grdr.common.v1alpha1.RiskTier",
];
const FORBIDDEN_IMPORT_PREFIXES: &[&str] = &["grdr/decision/", "grdr/finding/", "grdr/assurance/"];
const FORBIDDEN_PROTO_FILES: &[&str] = &["grdr/event/v1alpha1/event.proto"];

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct RawFileDescriptorSet {
    #[prost(message, repeated, tag = "1")]
    file: Vec<RawFileDescriptor>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct RawFileDescriptor {
    #[prost(string, optional, tag = "1")]
    name: Option<String>,
    #[prost(string, optional, tag = "2")]
    package: Option<String>,
    #[prost(string, repeated, tag = "3")]
    dependency: Vec<String>,
    #[prost(message, repeated, tag = "4")]
    message_type: Vec<RawDescriptor>,
    #[prost(message, repeated, tag = "5")]
    enum_type: Vec<RawEnumDescriptor>,
    #[prost(message, repeated, tag = "7")]
    extension: Vec<RawFieldDescriptor>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct RawDescriptor {
    #[prost(string, optional, tag = "1")]
    name: Option<String>,
    #[prost(message, repeated, tag = "2")]
    field: Vec<RawFieldDescriptor>,
    #[prost(message, repeated, tag = "3")]
    nested_type: Vec<RawDescriptor>,
    #[prost(message, repeated, tag = "4")]
    enum_type: Vec<RawEnumDescriptor>,
    #[prost(message, optional, tag = "7")]
    options: Option<RawMessageOptions>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct RawMessageOptions {
    #[prost(bool, optional, tag = "7")]
    map_entry: Option<bool>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct RawFieldDescriptor {
    #[prost(string, optional, tag = "1")]
    name: Option<String>,
    #[prost(int32, optional, tag = "3")]
    number: Option<i32>,
    #[prost(int32, optional, tag = "5")]
    r#type: Option<i32>,
    #[prost(string, optional, tag = "6")]
    type_name: Option<String>,
    #[prost(bytes = "vec", optional, tag = "8")]
    raw_options: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct RawEnumDescriptor {
    #[prost(string, optional, tag = "1")]
    name: Option<String>,
    #[prost(message, repeated, tag = "2")]
    value: Vec<RawEnumValueDescriptor>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct RawEnumValueDescriptor {
    #[prost(string, optional, tag = "1")]
    name: Option<String>,
    #[prost(int32, optional, tag = "2")]
    number: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "3")]
    raw_options: Option<Vec<u8>>,
}

struct OptionTags {
    data_class: u32,
    content_kind: u32,
    wire_name: u32,
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut out = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *buf
            .get(*pos)
            .ok_or_else(|| "truncated varint in raw protobuf bytes".to_owned())?;
        *pos += 1;
        out |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(out);
        }
        shift += 7;
        if shift >= 64 {
            return Err("varint overflow in raw protobuf bytes".to_owned());
        }
    }
}

fn scan_raw_wire_tags(bytes: &[u8]) -> Result<BTreeSet<u32>, String> {
    let mut tags = BTreeSet::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let key = read_varint(bytes, &mut pos)?;
        let wire_type = key & 0x7;
        let field_num = u32::try_from(key >> 3).map_err(|_| "tag overflow")?;
        tags.insert(field_num);
        match wire_type {
            0 => {
                let _ = read_varint(bytes, &mut pos)?;
            }
            1 => {
                pos = pos.checked_add(8).ok_or("pos overflow")?;
            }
            2 => {
                let len = usize::try_from(read_varint(bytes, &mut pos)?).map_err(|_| "len")?;
                pos = pos.checked_add(len).ok_or("pos overflow")?;
            }
            5 => {
                pos = pos.checked_add(4).ok_or("pos overflow")?;
            }
            other => return Err(format!("unsupported wire type {other}")),
        }
        if pos > bytes.len() {
            return Err("truncated protobuf field payload".to_owned());
        }
    }
    Ok(tags)
}

fn read_option_varint(raw: &[u8], target_tag: u32) -> Result<Option<u64>, String> {
    let mut pos = 0usize;
    while pos < raw.len() {
        let key = read_varint(raw, &mut pos)?;
        let wire_type = key & 0x7;
        let field_num = u32::try_from(key >> 3).map_err(|_| "tag overflow")?;
        match wire_type {
            0 => {
                let val = read_varint(raw, &mut pos)?;
                if field_num == target_tag {
                    return Ok(Some(val));
                }
            }
            1 => pos = pos.checked_add(8).ok_or("pos overflow")?,
            2 => {
                let len = usize::try_from(read_varint(raw, &mut pos)?).map_err(|_| "len")?;
                pos = pos.checked_add(len).ok_or("pos overflow")?;
            }
            5 => pos = pos.checked_add(4).ok_or("pos overflow")?,
            other => return Err(format!("unsupported option wire type {other}")),
        }
    }
    Ok(None)
}

fn read_option_string(raw: &[u8], target_tag: u32) -> Result<Option<String>, String> {
    let mut pos = 0usize;
    while pos < raw.len() {
        let key = read_varint(raw, &mut pos)?;
        let wire_type = key & 0x7;
        let field_num = u32::try_from(key >> 3).map_err(|_| "tag overflow")?;
        match wire_type {
            0 => {
                let _ = read_varint(raw, &mut pos)?;
            }
            1 => pos = pos.checked_add(8).ok_or("pos overflow")?,
            2 => {
                let len = usize::try_from(read_varint(raw, &mut pos)?).map_err(|_| "len")?;
                let end = pos.checked_add(len).ok_or("pos overflow")?;
                let slice = raw.get(pos..end).ok_or("truncated string option")?;
                pos = end;
                if field_num == target_tag {
                    let s = std::str::from_utf8(slice).map_err(|e| e.to_string())?;
                    return Ok(Some(s.to_owned()));
                }
            }
            5 => pos = pos.checked_add(4).ok_or("pos overflow")?,
            other => return Err(format!("unsupported option wire type {other}")),
        }
    }
    Ok(None)
}

fn collect_messages<'a>(
    prefix: &str,
    msgs: &'a [RawDescriptor],
    out: &mut BTreeMap<String, &'a RawDescriptor>,
) {
    for msg in msgs {
        let Some(name) = msg.name.as_deref() else {
            continue;
        };
        let full = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}.{name}")
        };
        if msg.options.as_ref().and_then(|o| o.map_entry) != Some(true) {
            out.insert(full.clone(), msg);
        }
        collect_messages(&full, &msg.nested_type, out);
    }
}

fn collect_enums<'a>(
    prefix: &str,
    enums: &'a [RawEnumDescriptor],
    msgs: &'a [RawDescriptor],
    out: &mut BTreeMap<String, &'a RawEnumDescriptor>,
) {
    for enm in enums {
        if let Some(name) = enm.name.as_deref() {
            let full = format!("{prefix}.{name}");
            out.insert(full, enm);
        }
    }
    for msg in msgs {
        if let Some(name) = msg.name.as_deref() {
            let full = format!("{prefix}.{name}");
            collect_enums(&full, &msg.enum_type, &msg.nested_type, out);
        }
    }
}

fn resolve_option_tags(set: &RawFileDescriptorSet) -> Result<OptionTags, String> {
    let opt_file = set
        .file
        .iter()
        .find(|f| f.name.as_deref() == Some("grdr/common/v1alpha1/options.proto"))
        .ok_or("options.proto missing from proto.binpb")?;
    let find_ext = |name: &str| -> Result<u32, String> {
        let num = opt_file
            .extension
            .iter()
            .find(|e| e.name.as_deref() == Some(name))
            .and_then(|e| e.number)
            .ok_or_else(|| format!("extension {name} missing"))?;
        u32::try_from(num).map_err(|_| format!("negative extension number for {name}"))
    };
    Ok(OptionTags {
        data_class: find_ext("data_class")?,
        content_kind: find_ext("content_kind")?,
        wire_name: find_ext("wire_name")?,
    })
}

fn index_descriptors(
    set: &RawFileDescriptorSet,
) -> (
    BTreeMap<String, &RawDescriptor>,
    BTreeMap<String, &RawEnumDescriptor>,
) {
    let mut msgs = BTreeMap::new();
    let mut enums = BTreeMap::new();
    for file in &set.file {
        let pkg = file.package.as_deref().unwrap_or("");
        collect_messages(pkg, &file.message_type, &mut msgs);
        collect_enums(pkg, &file.enum_type, &file.message_type, &mut enums);
    }
    (msgs, enums)
}

fn assert_wire_tags_match_descriptor(
    full_name: &str,
    encoded: &[u8],
    msgs: &BTreeMap<String, &RawDescriptor>,
    opts: &OptionTags,
    require_data_class: bool,
) -> Result<(), String> {
    let desc = msgs
        .get(full_name)
        .ok_or_else(|| format!("missing message {full_name} in proto.binpb"))?;
    let mut proto_tags = BTreeSet::new();
    for field in &desc.field {
        let fname = field.name.as_deref().unwrap_or("<unnamed>");
        let num = field
            .number
            .ok_or_else(|| format!("missing number on {full_name}.{fname}"))?;
        let tag = u32::try_from(num).map_err(|_| format!("negative tag on {full_name}.{fname}"))?;
        proto_tags.insert(tag);
        if require_data_class {
            let raw = field.raw_options.as_deref().unwrap_or(&[]);
            let dc = read_option_varint(raw, opts.data_class)?;
            if dc.unwrap_or(0) == 0 {
                return Err(format!("{full_name}.{fname} is missing data_class option"));
            }
            if dc == Some(4) {
                let ck = read_option_varint(raw, opts.content_kind)?;
                if ck.unwrap_or(0) == 0 {
                    return Err(format!(
                        "{full_name}.{fname} has DATA_CLASS_CONTENT without content_kind"
                    ));
                }
            }
        }
    }
    let emitted_tags = scan_raw_wire_tags(encoded)?;
    if emitted_tags != proto_tags {
        return Err(format!(
            "wire tag mismatch on {full_name}: rust emitted {emitted_tags:?}, proto.binpb has {proto_tags:?}"
        ));
    }
    Ok(())
}

fn check_enum_parity<E: WireEnumCodec + TryFrom<i32>>(
    full_name: &str,
    enums: &BTreeMap<String, &RawEnumDescriptor>,
    opts: &OptionTags,
) -> Result<(), String> {
    let desc = enums
        .get(full_name)
        .ok_or_else(|| format!("missing enum {full_name} in proto.binpb"))?;
    let mut saw_zero = false;
    for val in &desc.value {
        let vname = val.name.as_deref().ok_or("missing enum value name")?;
        let num = val.number.ok_or("missing enum value number")?;
        if E::try_from(num).is_err() {
            return Err(format!(
                "{full_name}.{vname} ({num}) missing from Rust enum"
            ));
        }
        let raw_opt = val.raw_options.as_deref().unwrap_or(&[]);
        let proto_wire = read_option_string(raw_opt, opts.wire_name)?;
        if num == 0 {
            saw_zero = true;
            if proto_wire.is_some() {
                return Err(format!(
                    "{full_name}.{vname} zero value cannot set wire_name"
                ));
            }
            if E::to_wire_str(0) != Some(vname) {
                return Err(format!(
                    "{full_name} zero value must map to {vname}, got {:?}",
                    E::to_wire_str(0)
                ));
            }
        } else {
            let expected_wire = proto_wire
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("{full_name}.{vname} missing wire_name option"))?;
            if E::to_wire_str(num) != Some(expected_wire.as_str()) {
                return Err(format!(
                    "{full_name}.{vname} ({num}) serialized as {:?}, expected {expected_wire:?}",
                    E::to_wire_str(num)
                ));
            }
            if E::from_wire_str(&expected_wire) != Some(num) {
                return Err(format!(
                    "{full_name}.{vname} failed to deserialize wire_name {expected_wire:?}"
                ));
            }
            if E::from_wire_str(vname) != Some(num) {
                return Err(format!(
                    "{full_name}.{vname} failed to deserialize proto name {vname:?}"
                ));
            }
        }
    }
    if !saw_zero {
        return Err(format!("{full_name} missing zero UNSPECIFIED variant"));
    }
    Ok(())
}

fn check_forbidden_type_name(normalized: &str, kind: &str, root: &str) -> Result<(), String> {
    for pkg in FORBIDDEN_PACKAGES {
        if normalized.starts_with(pkg) {
            return Err(format!(
                "forbidden package {kind} reachable from {root}: {normalized}"
            ));
        }
    }
    if FORBIDDEN_MESSAGES.contains(&normalized) {
        return Err(format!(
            "forbidden envelope/action message reachable from {root}: {normalized}"
        ));
    }
    if FORBIDDEN_ENUMS.contains(&normalized) {
        return Err(format!(
            "forbidden verdict/assurance/finding enum reachable from {root}: {normalized}"
        ));
    }
    Ok(())
}

fn check_reachable_verdict_isolation(
    root: &str,
    msgs: &BTreeMap<String, &RawDescriptor>,
) -> Result<BTreeSet<String>, String> {
    let mut visited = BTreeSet::new();
    let mut queue = vec![root.to_owned()];
    while let Some(cur) = queue.pop() {
        let normalized = cur.trim_start_matches('.');
        if !visited.insert(normalized.to_owned()) {
            continue;
        }
        check_forbidden_type_name(normalized, "message", root)?;
        let desc = msgs
            .get(normalized)
            .ok_or_else(|| format!("missing reachable message descriptor: {normalized}"))?;
        for field in &desc.field {
            let Some(target) = field.type_name.as_deref() else {
                continue;
            };
            if field.r#type == Some(FIELD_TYPE_MESSAGE) {
                queue.push(target.to_owned());
            } else if field.r#type == Some(FIELD_TYPE_ENUM) {
                check_forbidden_type_name(target.trim_start_matches('.'), "enum", root)?;
            }
        }
    }
    Ok(visited)
}

fn check_transitive_proto_imports(set: &RawFileDescriptorSet) -> Result<BTreeSet<String>, String> {
    let mut files_by_name = BTreeMap::new();
    let mut queue = Vec::new();
    for file in &set.file {
        if let Some(name) = file.name.as_deref() {
            files_by_name.insert(name, file);
            if file.package.as_deref() == Some("grdr.kit.v1alpha1") {
                queue.push(name.to_owned());
            }
        }
    }
    ensure(
        !queue.is_empty(),
        "descriptor set missing grdr.kit.v1alpha1 files".to_owned(),
    )?;
    let mut visited = BTreeSet::new();
    while let Some(file_name) = queue.pop() {
        if !visited.insert(file_name.clone()) {
            continue;
        }
        if let Some(file) = files_by_name.get(file_name.as_str()) {
            if let Some(pkg) = file.package.as_deref() {
                for forbidden_pkg in FORBIDDEN_PACKAGES {
                    if pkg.starts_with(forbidden_pkg) {
                        return Err(format!(
                            "forbidden package {pkg} reachable via transitive proto import {file_name}"
                        ));
                    }
                }
            }
            for dep in &file.dependency {
                ensure(
                    FORBIDDEN_IMPORT_PREFIXES
                        .iter()
                        .all(|prefix| !dep.starts_with(prefix))
                        && !FORBIDDEN_PROTO_FILES.contains(&dep.as_str()),
                    format!("kit file {file_name} transitively imports forbidden proto {dep}"),
                )?;
                if files_by_name.contains_key(dep.as_str()) {
                    queue.push(dep.clone());
                }
            }
        }
    }
    Ok(visited)
}

fn populated_path_ref() -> PathRef {
    PathRef {
        path_class: PathClass::Workspace as i32,
        prefix_template: "$WORKSPACE".into(),
        path_digest: "hmac_sha256:1111".into(),
        display_path: Some("src/main.rs".into()),
    }
}

fn populated_executable() -> ExecutableRef {
    ExecutableRef {
        name: "claude".into(),
        identity: "exe_sha256:2222".into(),
        signer: Some("Anthropic PBC".into()),
        executable_path: Some("/usr/local/bin/claude".into()),
    }
}

#[test]
fn kit_schema_messages_match_proto_binpb_tags_and_options() -> Result<(), String> {
    let set = RawFileDescriptorSet::decode(PROTO_BINPB).map_err(|e| e.to_string())?;
    let opts = resolve_option_tags(&set)?;
    let (msgs, _) = index_descriptors(&set);

    let ts = ProtoTimestamp {
        seconds: 1_765_000_000,
        nanos: 123_456_789,
    };
    let source = Source {
        control_point: ControlPoint::Hook as i32,
        channel: ChannelKind::HookCallback as i32,
        channel_other: Some("custom".into()),
        provenance: ProvenanceKind::Observed as i32,
        component: "grdr-kit-hook".into(),
        adapter: Some("claude_code".into()),
        agent_version: Some("2.1.0".into()),
    };
    let redaction = Redaction {
        withheld_classes: vec!["content.body".into()],
        withheld_fields: vec!["prompt_text".into()],
        reason: "metadata_ceiling".into(),
        capture_level: "metadata".into(),
    };
    let envelope = KitEnvelope {
        event_id: "evt_01".into(),
        schema_rev: 1,
        kit_version: "0.1.0".into(),
        host_pseudonym: "hst_abc".into(),
        observed_time: Some(ts),
        monotonic_ns: 42_000,
        seq: 7,
        source: Some(source.clone()),
        capture_level: CaptureLevel::Metadata as i32,
        redaction: Some(redaction.clone()),
    };
    let identity = KitIdentity {
        agent_type_id: "agt_claude_code".into(),
        agent_instance_id: "agi_1".into(),
        session_stack: vec!["ses_root".into(), "ses_leaf".into()],
        tool_call_id: Some("tc_9".into()),
        pid: Some(1234),
        parent_pid: Some(100),
        executable: Some(populated_executable()),
        user_pseudonym: Some("usr_xyz".into()),
    };
    let exec_action = ExecAction {
        executable: Some(populated_executable()),
        command_classes: vec!["shell".into()],
        argv_count: 2,
        argv_digest: "hmac_sha256:3333".into(),
        cwd: Some(populated_path_ref()),
        exit_code: Some(0),
        argv_redacted: vec!["ls".into(), "-la".into()],
        command_line: Some("ls -la".into()),
    };
    let file_action = FileAction {
        path: Some(populated_path_ref()),
        byte_count: Some(512),
        content_digest: Some("sha256:4444".into()),
        protected_category: Some("workspace".into()),
    };
    let net_action = NetAction {
        host: "api.anthropic.com".into(),
        port: 443,
        protocol: "https".into(),
        method: Some("POST".into()),
        destination_class: Some("llm_provider".into()),
        request_target: Some("/v1/messages".into()),
    };
    let mcp_action = McpAction {
        mcp_id: "mcp_fs".into(),
        tool_name: "read_file".into(),
        manifest_digest: "sha256:5555".into(),
        write_capable: true,
        arguments_preview: Some("{\"path\":\"src/lib.rs\"}".into()),
    };
    let cred_action = CredAction {
        credential_ref: "crd_openai".into(),
        credential_class: "model".into(),
        lease_id: "lse_1".into(),
        peer_verified: true,
        scope_classes: vec!["model.infer".into()],
    };
    let source_gap = KitSourceGap {
        control_point: ControlPoint::Sensor as i32,
        channel: ChannelKind::SensorExec as i32,
        channel_other: Some("custom".into()),
        status: KitSourceStatus::Degraded as i32,
        status_reason: KitSourceDegradationReason::MissingEntitlement as i32,
        gap_reason: GapReason::CollectorLoss as i32,
        gap_reason_other: Some("es_entitlement".into()),
        drop_count: 12,
        first_dropped_seq: Some(10),
        last_dropped_seq: Some(21),
        window_start: Some(ts),
        window_end: Some(ts),
    };

    let mut checked = BTreeSet::new();
    let samples: Vec<(&str, Vec<u8>, bool)> = vec![
        ("google.protobuf.Timestamp", ts.encode_to_vec(), false),
        (
            "grdr.common.v1alpha1.PathRef",
            populated_path_ref().encode_to_vec(),
            true,
        ),
        (
            "grdr.common.v1alpha1.ExecutableRef",
            populated_executable().encode_to_vec(),
            true,
        ),
        (
            "grdr.common.v1alpha1.Redaction",
            redaction.encode_to_vec(),
            true,
        ),
        ("grdr.event.v1alpha1.Source", source.encode_to_vec(), true),
        (
            "grdr.event.v1alpha1.ExecAction",
            exec_action.clone().encode_to_vec(),
            true,
        ),
        (
            "grdr.event.v1alpha1.FileAction",
            file_action.clone().encode_to_vec(),
            true,
        ),
        (
            "grdr.event.v1alpha1.NetAction",
            net_action.clone().encode_to_vec(),
            true,
        ),
        (
            "grdr.event.v1alpha1.McpAction",
            mcp_action.clone().encode_to_vec(),
            true,
        ),
        (
            "grdr.event.v1alpha1.CredAction",
            cred_action.clone().encode_to_vec(),
            true,
        ),
        (
            "grdr.kit.v1alpha1.KitEnvelope",
            envelope.clone().encode_to_vec(),
            true,
        ),
        (
            "grdr.kit.v1alpha1.KitIdentity",
            identity.clone().encode_to_vec(),
            true,
        ),
        (
            "grdr.kit.v1alpha1.AgentDetected",
            AgentDetected {
                agent_slug: "claude-code".into(),
                agent_version: Some("2.1.0".into()),
                discovery_kind: AgentDiscoveryKind::Process as i32,
                vendor_declared: true,
                install_path: Some(populated_path_ref()),
            }
            .encode_to_vec(),
            true,
        ),
        (
            "grdr.kit.v1alpha1.AgentRemoved",
            AgentRemoved {
                agent_slug: "claude-code".into(),
                reason: AgentRemovalReason::Exited as i32,
                exit_code: Some(0),
            }
            .encode_to_vec(),
            true,
        ),
        (
            "grdr.kit.v1alpha1.SessionStarted",
            SessionStarted {
                session_id: "ses_root".into(),
                parent_session_id: Some("ses_parent".into()),
                reason: SessionStartReason::Interactive as i32,
                workspace: Some(populated_path_ref()),
                model: Some("claude-sonnet".into()),
            }
            .encode_to_vec(),
            true,
        ),
        (
            "grdr.kit.v1alpha1.SessionEnded",
            SessionEnded {
                session_id: "ses_root".into(),
                reason: SessionEndReason::Completed as i32,
                duration_ms: 9_000,
                exit_code: Some(0),
            }
            .encode_to_vec(),
            true,
        ),
        (
            "grdr.kit.v1alpha1.PromptSubmitted",
            PromptSubmitted {
                prompt_digest: "hmac_sha256:7777".into(),
                byte_size: 64,
                model: "claude-sonnet".into(),
                provider_host: Some("api.anthropic.com".into()),
                input_tokens: Some(24),
                output_tokens: Some(12),
                prompt_text: Some("summarize diff".into()),
            }
            .encode_to_vec(),
            true,
        ),
        (
            "grdr.kit.v1alpha1.ToolCall",
            ToolCall {
                phase: ActionPhase::Outcome as i32,
                outcome: ActionOutcome::Completed as i32,
                tool_name: "Bash".into(),
                duration_ms: Some(120),
                exec: Some(exec_action),
                arguments_redacted: Some("{\"command\":\"ls\"}".into()),
            }
            .encode_to_vec(),
            true,
        ),
        (
            "grdr.kit.v1alpha1.McpCall",
            McpCall {
                phase: ActionPhase::Intent as i32,
                outcome: ActionOutcome::Attempted as i32,
                method: McpMethod::ToolsCall as i32,
                observed_by: ControlPoint::McpBroker as i32,
                manifest_seen: true,
                canonical_tool_digest: "sha256:8888".into(),
                argument_count: 1,
                argument_keys: vec!["path".into()],
                mcp: Some(mcp_action),
            }
            .encode_to_vec(),
            true,
        ),
        (
            "grdr.kit.v1alpha1.FileAccess",
            FileAccess {
                phase: ActionPhase::Outcome as i32,
                outcome: ActionOutcome::Completed as i32,
                operation: FileAccessOperation::Write as i32,
                file: Some(file_action),
            }
            .encode_to_vec(),
            true,
        ),
        (
            "grdr.kit.v1alpha1.SecretAccess",
            SecretAccess {
                phase: ActionPhase::Intent as i32,
                outcome: ActionOutcome::Attempted as i32,
                locator_id: "loc_aws_creds".into(),
                credential_class: CredentialClass::Cloud as i32,
                store_kind: SecretStoreKind::IniProfile as i32,
                cred: Some(cred_action),
            }
            .encode_to_vec(),
            true,
        ),
        (
            "grdr.kit.v1alpha1.NetworkEgress",
            NetworkEgress {
                phase: ActionPhase::Outcome as i32,
                outcome: ActionOutcome::Completed as i32,
                kind: NetworkEgressKind::LlmApi as i32,
                net: Some(net_action),
                bytes_sent: Some(256),
                bytes_received: Some(1024),
            }
            .encode_to_vec(),
            true,
        ),
        (
            "grdr.kit.v1alpha1.KitSourceGap",
            source_gap.clone().encode_to_vec(),
            true,
        ),
        (
            "grdr.kit.v1alpha1.KitHealth",
            KitHealth {
                kind: KitHealthKind::SourceDegraded as i32,
                total_drop_count: 12,
                first_dropped_seq: Some(10),
                last_dropped_seq: Some(21),
                window_start: Some(ts),
                window_end: Some(ts),
                source_gaps: vec![source_gap],
            }
            .encode_to_vec(),
            true,
        ),
    ];

    for (name, bytes, require_dc) in samples {
        checked.insert(name.to_owned());
        assert_wire_tags_match_descriptor(name, &bytes, &msgs, &opts, require_dc)?;
    }

    // Exercise every payload arm on KitEvent so all 11 oneof tags emit against proto.binpb.
    let mut emitted_kit_event_tags = BTreeSet::new();
    let payloads = vec![
        kit_event::Payload::AgentDetected(AgentDetected {
            agent_slug: "a".into(),
            ..Default::default()
        }),
        kit_event::Payload::AgentRemoved(AgentRemoved {
            agent_slug: "a".into(),
            ..Default::default()
        }),
        kit_event::Payload::SessionStarted(SessionStarted {
            session_id: "s".into(),
            ..Default::default()
        }),
        kit_event::Payload::SessionEnded(SessionEnded {
            session_id: "s".into(),
            ..Default::default()
        }),
        kit_event::Payload::PromptSubmitted(PromptSubmitted {
            prompt_digest: "d".into(),
            ..Default::default()
        }),
        kit_event::Payload::ToolCall(ToolCall {
            tool_name: "Bash".into(),
            ..Default::default()
        }),
        kit_event::Payload::McpCall(McpCall {
            canonical_tool_digest: "d".into(),
            ..Default::default()
        }),
        kit_event::Payload::FileAccess(FileAccess {
            operation: FileAccessOperation::Read as i32,
            ..Default::default()
        }),
        kit_event::Payload::SecretAccess(SecretAccess {
            locator_id: "loc".into(),
            ..Default::default()
        }),
        kit_event::Payload::NetworkEgress(NetworkEgress {
            kind: NetworkEgressKind::Connect as i32,
            ..Default::default()
        }),
        kit_event::Payload::KitHealth(KitHealth {
            kind: KitHealthKind::Heartbeat as i32,
            ..Default::default()
        }),
    ];
    for p in payloads {
        let evt = KitEvent {
            envelope: Some(envelope.clone()),
            identity: Some(identity.clone()),
            payload: Some(p),
        };
        emitted_kit_event_tags.extend(scan_raw_wire_tags(&evt.encode_proto())?);
    }
    let kit_event_desc = msgs
        .get("grdr.kit.v1alpha1.KitEvent")
        .ok_or("missing KitEvent")?;
    let expected_kit_tags: BTreeSet<u32> = kit_event_desc
        .field
        .iter()
        .filter_map(|f| f.number.and_then(|n| u32::try_from(n).ok()))
        .collect();
    if emitted_kit_event_tags != expected_kit_tags {
        return Err(format!(
            "KitEvent tag parity mismatch: rust {emitted_kit_event_tags:?}, proto {expected_kit_tags:?}"
        ));
    }
    checked.insert("grdr.kit.v1alpha1.KitEvent".to_owned());

    // Confirm every grdr.kit.v1alpha1 message in proto.binpb is covered above.
    for full_name in msgs.keys() {
        if full_name.starts_with("grdr.kit.v1alpha1.") && !checked.contains(full_name) {
            return Err(format!(
                "grdr.kit.v1alpha1 message {full_name} is missing descriptor parity coverage"
            ));
        }
    }
    Ok(())
}

#[test]
fn kit_enums_match_proto_binpb_wire_names() -> Result<(), String> {
    let set = RawFileDescriptorSet::decode(PROTO_BINPB).map_err(|e| e.to_string())?;
    let opts = resolve_option_tags(&set)?;
    let (_, enums) = index_descriptors(&set);

    check_enum_parity::<ControlPoint>("grdr.common.v1alpha1.ControlPoint", &enums, &opts)?;
    check_enum_parity::<ChannelKind>("grdr.common.v1alpha1.ChannelKind", &enums, &opts)?;
    check_enum_parity::<ProvenanceKind>("grdr.common.v1alpha1.ProvenanceKind", &enums, &opts)?;
    check_enum_parity::<CaptureLevel>("grdr.common.v1alpha1.CaptureLevel", &enums, &opts)?;
    check_enum_parity::<ActionPhase>("grdr.common.v1alpha1.ActionPhase", &enums, &opts)?;
    check_enum_parity::<ActionOutcome>("grdr.common.v1alpha1.ActionOutcome", &enums, &opts)?;
    check_enum_parity::<PathClass>("grdr.common.v1alpha1.PathClass", &enums, &opts)?;
    check_enum_parity::<GapReason>("grdr.common.v1alpha1.GapReason", &enums, &opts)?;

    check_enum_parity::<AgentDiscoveryKind>("grdr.kit.v1alpha1.AgentDiscoveryKind", &enums, &opts)?;
    check_enum_parity::<AgentRemovalReason>("grdr.kit.v1alpha1.AgentRemovalReason", &enums, &opts)?;
    check_enum_parity::<SessionStartReason>("grdr.kit.v1alpha1.SessionStartReason", &enums, &opts)?;
    check_enum_parity::<SessionEndReason>("grdr.kit.v1alpha1.SessionEndReason", &enums, &opts)?;
    check_enum_parity::<McpMethod>("grdr.kit.v1alpha1.McpMethod", &enums, &opts)?;
    check_enum_parity::<FileAccessOperation>(
        "grdr.kit.v1alpha1.FileAccessOperation",
        &enums,
        &opts,
    )?;
    check_enum_parity::<CredentialClass>("grdr.kit.v1alpha1.CredentialClass", &enums, &opts)?;
    check_enum_parity::<SecretStoreKind>("grdr.kit.v1alpha1.SecretStoreKind", &enums, &opts)?;
    check_enum_parity::<NetworkEgressKind>("grdr.kit.v1alpha1.NetworkEgressKind", &enums, &opts)?;
    check_enum_parity::<KitHealthKind>("grdr.kit.v1alpha1.KitHealthKind", &enums, &opts)?;
    check_enum_parity::<KitSourceStatus>("grdr.kit.v1alpha1.KitSourceStatus", &enums, &opts)?;
    check_enum_parity::<KitSourceDegradationReason>(
        "grdr.kit.v1alpha1.KitSourceDegradationReason",
        &enums,
        &opts,
    )?;

    let kit_enums = [
        "grdr.kit.v1alpha1.AgentDiscoveryKind",
        "grdr.kit.v1alpha1.AgentRemovalReason",
        "grdr.kit.v1alpha1.SessionStartReason",
        "grdr.kit.v1alpha1.SessionEndReason",
        "grdr.kit.v1alpha1.McpMethod",
        "grdr.kit.v1alpha1.FileAccessOperation",
        "grdr.kit.v1alpha1.CredentialClass",
        "grdr.kit.v1alpha1.SecretStoreKind",
        "grdr.kit.v1alpha1.NetworkEgressKind",
        "grdr.kit.v1alpha1.KitHealthKind",
        "grdr.kit.v1alpha1.KitSourceStatus",
        "grdr.kit.v1alpha1.KitSourceDegradationReason",
    ];
    for full_name in enums.keys() {
        if full_name.starts_with("grdr.kit.v1alpha1.") && !kit_enums.contains(&full_name.as_str()) {
            return Err(format!("uncovered kit enum in proto.binpb: {full_name}"));
        }
    }
    Ok(())
}

fn ensure(cond: bool, msg: impl Into<String>) -> Result<(), String> {
    if cond { Ok(()) } else { Err(msg.into()) }
}

#[test]
fn kit_event_cannot_reach_decision_finding_assurance_or_action() -> Result<(), String> {
    let set = RawFileDescriptorSet::decode(PROTO_BINPB).map_err(|e| e.to_string())?;
    let (msgs, _) = index_descriptors(&set);
    let visited = check_reachable_verdict_isolation("grdr.kit.v1alpha1.KitEvent", &msgs)?;
    ensure(
        visited.contains("grdr.kit.v1alpha1.KitEnvelope"),
        "expected KitEnvelope in reachable set",
    )?;
    ensure(
        visited.contains("grdr.event.v1alpha1.ExecAction"),
        "expected ExecAction in reachable set",
    )?;

    // Verify kit files and all transitive .proto dependencies exclude decision, finding, assurance, and raw Event.
    let imported_files = check_transitive_proto_imports(&set)?;
    ensure(
        imported_files.contains("grdr/event/v1alpha1/envelope.proto")
            && imported_files.contains("grdr/event/v1alpha1/action.proto"),
        format!("expected transitive envelope/action imports, got {imported_files:?}"),
    )?;

    // Negative test: injecting any forbidden message or enum reference fails the reachability gate.
    for (label, field_type, forbidden_target) in [
        (
            "decision_msg",
            FIELD_TYPE_MESSAGE,
            ".grdr.decision.v1alpha1.DecisionRecord",
        ),
        (
            "finding_msg",
            FIELD_TYPE_MESSAGE,
            ".grdr.finding.v1alpha1.Finding",
        ),
        (
            "assurance_msg",
            FIELD_TYPE_MESSAGE,
            ".grdr.assurance.v1alpha1.AssuranceRecord",
        ),
        (
            "action_msg",
            FIELD_TYPE_MESSAGE,
            ".grdr.event.v1alpha1.Action",
        ),
        (
            "decision_enum",
            FIELD_TYPE_ENUM,
            ".grdr.decision.v1alpha1.DecisionKind",
        ),
        (
            "finding_enum",
            FIELD_TYPE_ENUM,
            ".grdr.finding.v1alpha1.FindingRule",
        ),
        (
            "assurance_enum",
            FIELD_TYPE_ENUM,
            ".grdr.assurance.v1alpha1.AssuranceTier",
        ),
        (
            "common_verdict",
            FIELD_TYPE_ENUM,
            ".grdr.common.v1alpha1.Verdict",
        ),
        ("common_mode", FIELD_TYPE_ENUM, ".grdr.common.v1alpha1.Mode"),
        (
            "common_assurance",
            FIELD_TYPE_ENUM,
            ".grdr.common.v1alpha1.AssuranceLevel",
        ),
        (
            "common_finding_class",
            FIELD_TYPE_ENUM,
            ".grdr.common.v1alpha1.FindingClass",
        ),
    ] {
        let mut mutated = set.clone();
        mutated.file.push(RawFileDescriptor {
            name: Some("grdr/kit/v1alpha1/test_bad.proto".into()),
            package: Some("grdr.kit.v1alpha1".into()),
            dependency: vec![],
            message_type: vec![RawDescriptor {
                name: Some("BadWrapper".into()),
                field: vec![RawFieldDescriptor {
                    name: Some(label.into()),
                    number: Some(1),
                    r#type: Some(field_type),
                    type_name: Some(forbidden_target.into()),
                    raw_options: None,
                }],
                nested_type: vec![],
                enum_type: vec![],
                options: None,
            }],
            enum_type: vec![],
            extension: vec![],
        });
        let (mut_msgs, _) = index_descriptors(&mutated);
        let err = check_reachable_verdict_isolation("grdr.kit.v1alpha1.BadWrapper", &mut_msgs)
            .err()
            .ok_or_else(|| format!("expected reachability isolation failure for {label}"))?;
        ensure(
            err.contains("forbidden"),
            format!("unexpected error for {label}: {err}"),
        )?;
    }

    // Negative test: injecting a forbidden transitive import on an indirect dependency fails.
    for (target_file, forbidden_dep) in [
        (
            "grdr/event/v1alpha1/action.proto",
            "grdr/decision/v1alpha1/decision.proto",
        ),
        (
            "grdr/event/v1alpha1/envelope.proto",
            "grdr/finding/v1alpha1/finding.proto",
        ),
        (
            "grdr/entity/v1alpha1/entity.proto",
            "grdr/assurance/v1alpha1/assurance.proto",
        ),
        (
            "grdr/event/v1alpha1/envelope.proto",
            "grdr/event/v1alpha1/event.proto",
        ),
    ] {
        let mut mutated = set.clone();
        let file = mutated
            .file
            .iter_mut()
            .find(|f| f.name.as_deref() == Some(target_file))
            .ok_or_else(|| format!("missing expected transitive dependency {target_file}"))?;
        file.dependency.push(forbidden_dep.into());
        let err = check_transitive_proto_imports(&mutated)
            .err()
            .ok_or_else(|| {
                format!("expected transitive import isolation failure for {target_file} -> {forbidden_dep}")
            })?;
        ensure(
            err.contains("forbidden"),
            format!("unexpected transitive import error for {forbidden_dep}: {err}"),
        )?;
    }
    Ok(())
}
