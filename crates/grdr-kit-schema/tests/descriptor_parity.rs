// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Descriptor parity and verdict-isolation tests for `grdr-kit-schema` against `proto.binpb`.

use std::collections::{BTreeMap, BTreeSet};

use grdr_kit_schema::serde_kit::WireEnumCodec;
use grdr_kit_schema::{
    ActionOutcome, ActionPhase, AgentDetected, AgentDiscoveryKind, AgentRemovalReason,
    AgentRemoved, CaptureLevelWire, ChannelKind, ControlPoint, CredAction, CredentialClass,
    ExecAction, ExecutableRef, FileAccess, FileAccessOperation, FileAction, GapReason, KitEnvelope,
    KitEvent, KitHealth, KitHealthKind, KitIdentity, KitSourceDegradationReason, KitSourceGap,
    KitSourceStatus, McpAction, McpCall, McpMethod, NetAction, NetworkEgress, NetworkEgressKind,
    PathClass, PathRef, PromptSubmitted, ProtoTimestamp, ProvenanceKind, Redaction, SecretAccess,
    SecretStoreKind, SessionEndReason, SessionEnded, SessionStartReason, SessionStarted, Source,
    ToolCall, kit_event,
};
use prost::Message as _;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

const CAPTURE_METADATA: i32 = 1;

const PROTO_BINPB: &[u8] = include_bytes!("../../grdr-proto/descriptors/proto.binpb");

const LABEL_OPTIONAL: i32 = 1;
const LABEL_REPEATED: i32 = 3;

const FIELD_TYPE_DOUBLE: i32 = 1;
const FIELD_TYPE_FLOAT: i32 = 2;
const FIELD_TYPE_INT64: i32 = 3;
const FIELD_TYPE_UINT64: i32 = 4;
const FIELD_TYPE_INT32: i32 = 5;
const FIELD_TYPE_FIXED64: i32 = 6;
const FIELD_TYPE_FIXED32: i32 = 7;
const FIELD_TYPE_BOOL: i32 = 8;
const FIELD_TYPE_STRING: i32 = 9;
const FIELD_TYPE_MESSAGE: i32 = 11;
const FIELD_TYPE_BYTES: i32 = 12;
const FIELD_TYPE_UINT32: i32 = 13;
const FIELD_TYPE_ENUM: i32 = 14;
const FIELD_TYPE_SFIXED32: i32 = 15;
const FIELD_TYPE_SFIXED64: i32 = 16;
const FIELD_TYPE_SINT32: i32 = 17;
const FIELD_TYPE_SINT64: i32 = 18;

const ALLOWED_REACHABLE_MESSAGES: &[&str] = &[
    "google.protobuf.Timestamp",
    "grdr.common.v1alpha1.PathRef",
    "grdr.common.v1alpha1.ExecutableRef",
    "grdr.common.v1alpha1.Redaction",
    "grdr.event.v1alpha1.Source",
    "grdr.event.v1alpha1.ExecAction",
    "grdr.event.v1alpha1.FileAction",
    "grdr.event.v1alpha1.NetAction",
    "grdr.event.v1alpha1.McpAction",
    "grdr.event.v1alpha1.CredAction",
];

const ALLOWED_KIT_ENUMS: &[&str] = &[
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

const ALLOWED_COMMON_ENUMS: &[&str] = &[
    "grdr.common.v1alpha1.ControlPoint",
    "grdr.common.v1alpha1.ChannelKind",
    "grdr.common.v1alpha1.ProvenanceKind",
    "grdr.common.v1alpha1.CaptureLevel",
    "grdr.common.v1alpha1.ActionPhase",
    "grdr.common.v1alpha1.ActionOutcome",
    "grdr.common.v1alpha1.PathClass",
    "grdr.common.v1alpha1.GapReason",
];

const ALLOWED_TRANSITIVE_PROTO_FILES: &[&str] = &[
    "google/protobuf/descriptor.proto",
    "google/protobuf/timestamp.proto",
    "grdr/common/v1alpha1/enums.proto",
    "grdr/common/v1alpha1/ids.proto",
    "grdr/common/v1alpha1/options.proto",
    "grdr/common/v1alpha1/redaction.proto",
    "grdr/event/v1alpha1/envelope.proto",
    "grdr/event/v1alpha1/action.proto",
    "grdr/entity/v1alpha1/entity.proto",
];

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
    #[prost(int32, optional, tag = "4")]
    label: Option<i32>,
    #[prost(int32, optional, tag = "5")]
    r#type: Option<i32>,
    #[prost(string, optional, tag = "6")]
    type_name: Option<String>,
    #[prost(bytes = "vec", optional, tag = "8")]
    raw_options: Option<Vec<u8>>,
    #[prost(int32, optional, tag = "9")]
    oneof_index: Option<i32>,
    #[prost(string, optional, tag = "10")]
    json_name: Option<String>,
    #[prost(bool, optional, tag = "17")]
    proto3_optional: Option<bool>,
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

fn ensure(cond: bool, msg: impl Into<String>) -> Result<(), String> {
    if cond { Ok(()) } else { Err(msg.into()) }
}

fn snake_to_camel(snake: &str) -> String {
    let mut out = String::with_capacity(snake.len());
    let mut upper_next = false;
    for ch in snake.chars() {
        if ch == '_' {
            upper_next = true;
        } else if upper_next {
            out.push(ch.to_ascii_uppercase());
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

fn expected_wire_type(field_type: i32) -> Result<u64, String> {
    match field_type {
        FIELD_TYPE_INT64 | FIELD_TYPE_UINT64 | FIELD_TYPE_INT32 | FIELD_TYPE_BOOL
        | FIELD_TYPE_UINT32 | FIELD_TYPE_ENUM | FIELD_TYPE_SINT32 | FIELD_TYPE_SINT64 => Ok(0),
        FIELD_TYPE_DOUBLE | FIELD_TYPE_FIXED64 | FIELD_TYPE_SFIXED64 => Ok(1),
        FIELD_TYPE_STRING | FIELD_TYPE_MESSAGE | FIELD_TYPE_BYTES => Ok(2),
        FIELD_TYPE_FLOAT | FIELD_TYPE_FIXED32 | FIELD_TYPE_SFIXED32 => Ok(5),
        other => Err(format!("unsupported protobuf field type {other}")),
    }
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut out = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *buf
            .get(*pos)
            .ok_or_else(|| "truncated varint in raw protobuf bytes".to_owned())?;
        *pos = pos.checked_add(1).ok_or("pos overflow")?;
        out |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(out);
        }
        shift = shift.checked_add(7).ok_or("shift overflow")?;
        if shift >= 64 {
            return Err("varint overflow in raw protobuf bytes".to_owned());
        }
    }
}

fn scan_raw_wire_fields(bytes: &[u8]) -> Result<BTreeMap<u32, BTreeSet<u64>>, String> {
    let mut fields: BTreeMap<u32, BTreeSet<u64>> = BTreeMap::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let key = read_varint(bytes, &mut pos)?;
        let wire_type = key & 0x7;
        let field_num = u32::try_from(key >> 3).map_err(|_| "tag overflow")?;
        fields.entry(field_num).or_default().insert(wire_type);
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
    Ok(fields)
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
        out.insert(full.clone(), msg);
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

fn is_map_entry(desc: &RawDescriptor) -> bool {
    desc.options.as_ref().and_then(|o| o.map_entry) == Some(true)
}

fn validate_descriptor_fields<'a>(
    full_name: &str,
    desc: &'a RawDescriptor,
    opts: &OptionTags,
    require_data_class: bool,
) -> Result<BTreeMap<u32, &'a RawFieldDescriptor>, String> {
    let mut by_tag = BTreeMap::new();
    for field in &desc.field {
        let fname = field
            .name
            .as_deref()
            .ok_or_else(|| format!("unnamed field on {full_name}"))?;
        let num = field
            .number
            .ok_or_else(|| format!("missing number on {full_name}.{fname}"))?;
        let tag = u32::try_from(num).map_err(|_| format!("negative tag on {full_name}.{fname}"))?;
        let expected_camel = snake_to_camel(fname);
        let actual_json = field
            .json_name
            .as_deref()
            .ok_or_else(|| format!("missing json_name on {full_name}.{fname}"))?;
        ensure(
            actual_json == expected_camel,
            format!(
                "{full_name}.{fname} json_name mismatch: got {actual_json:?}, expected {expected_camel:?}"
            ),
        )?;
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
        by_tag.insert(tag, field);
    }
    Ok(by_tag)
}

fn check_wire_fields(
    full_name: &str,
    bytes: &[u8],
    fields_by_tag: &BTreeMap<u32, &RawFieldDescriptor>,
) -> Result<(), String> {
    let emitted = scan_raw_wire_fields(bytes)?;
    let emitted_tags: BTreeSet<u32> = emitted.keys().copied().collect();
    let proto_tags: BTreeSet<u32> = fields_by_tag.keys().copied().collect();
    if emitted_tags != proto_tags {
        return Err(format!(
            "wire tag mismatch on {full_name}: rust emitted {emitted_tags:?}, proto.binpb has {proto_tags:?}"
        ));
    }
    for (tag, field) in fields_by_tag {
        let ftype = field
            .r#type
            .ok_or_else(|| format!("missing field type on {full_name} tag {tag}"))?;
        let want_wire = expected_wire_type(ftype)?;
        let got_wires = emitted
            .get(tag)
            .ok_or_else(|| format!("missing emitted wire type on {full_name} tag {tag}"))?;
        ensure(
            got_wires.contains(&want_wire) && got_wires.len() == 1,
            format!(
                "wire type mismatch on {full_name} tag {tag}: got {got_wires:?}, expected {want_wire}"
            ),
        )?;
    }
    Ok(())
}

fn check_json_scalar_value(
    full_name: &str,
    json_key: &str,
    field: &RawFieldDescriptor,
    val: &Value,
) -> Result<(), String> {
    let ftype = field
        .r#type
        .ok_or_else(|| format!("missing field type on {full_name}.{json_key}"))?;
    match ftype {
        FIELD_TYPE_STRING => ensure(
            val.is_string(),
            format!("{full_name}.{json_key} expected JSON string, got {val:?}"),
        ),
        FIELD_TYPE_BOOL => ensure(
            val.is_boolean(),
            format!("{full_name}.{json_key} expected JSON bool, got {val:?}"),
        ),
        FIELD_TYPE_ENUM => ensure(
            val.is_string(),
            format!("{full_name}.{json_key} expected ProtoJSON enum string, got {val:?}"),
        ),
        FIELD_TYPE_INT32 | FIELD_TYPE_SINT32 | FIELD_TYPE_SFIXED32 => {
            let n = val
                .as_i64()
                .ok_or_else(|| format!("{full_name}.{json_key} expected int32, got {val:?}"))?;
            ensure(
                i32::try_from(n).is_ok(),
                format!("{full_name}.{json_key} out of i32 range: {n}"),
            )
        }
        FIELD_TYPE_UINT32 | FIELD_TYPE_FIXED32 => {
            let n = val
                .as_u64()
                .ok_or_else(|| format!("{full_name}.{json_key} expected uint32, got {val:?}"))?;
            ensure(
                u32::try_from(n).is_ok(),
                format!("{full_name}.{json_key} out of u32 range: {n}"),
            )
        }
        FIELD_TYPE_INT64 | FIELD_TYPE_SINT64 | FIELD_TYPE_SFIXED64 => ensure(
            val.as_i64().is_some(),
            format!("{full_name}.{json_key} expected int64, got {val:?}"),
        ),
        FIELD_TYPE_UINT64 | FIELD_TYPE_FIXED64 => ensure(
            val.as_u64().is_some(),
            format!("{full_name}.{json_key} expected uint64, got {val:?}"),
        ),
        FIELD_TYPE_MESSAGE => {
            if field.type_name.as_deref() == Some(".google.protobuf.Timestamp") {
                ensure(
                    val.is_string(),
                    format!("{full_name}.{json_key} expected RFC 3339 string, got {val:?}"),
                )
            } else {
                ensure(
                    val.is_object(),
                    format!("{full_name}.{json_key} expected JSON object, got {val:?}"),
                )
            }
        }
        other => Err(format!(
            "unhandled field type {other} on {full_name}.{json_key}"
        )),
    }
}

fn check_integer_bounds_probe<T: DeserializeOwned>(
    full_name: &str,
    json_key: &str,
    ftype: i32,
) -> Result<(), String> {
    let make_obj = |num: Value| -> Value {
        let mut map = Map::new();
        map.insert(json_key.to_owned(), num);
        Value::Object(map)
    };
    let too_big_for_32 = i64::from(u32::MAX).saturating_add(1);
    match ftype {
        FIELD_TYPE_UINT32 | FIELD_TYPE_FIXED32 => {
            ensure(
                serde_json::from_value::<T>(make_obj(json!(-1))).is_err(),
                format!("{full_name}.{json_key} (uint32) must reject -1"),
            )?;
            ensure(
                serde_json::from_value::<T>(make_obj(json!(too_big_for_32))).is_err(),
                format!("{full_name}.{json_key} (uint32) must reject > u32::MAX"),
            )?;
            ensure(
                serde_json::from_value::<T>(make_obj(json!(u32::MAX))).is_ok(),
                format!("{full_name}.{json_key} (uint32) must accept u32::MAX"),
            )?;
        }
        FIELD_TYPE_INT32 | FIELD_TYPE_SINT32 | FIELD_TYPE_SFIXED32 => {
            ensure(
                serde_json::from_value::<T>(make_obj(json!(-1))).is_ok(),
                format!("{full_name}.{json_key} (int32) must accept -1"),
            )?;
            ensure(
                serde_json::from_value::<T>(make_obj(json!(too_big_for_32))).is_err(),
                format!("{full_name}.{json_key} (int32) must reject > i32::MAX"),
            )?;
        }
        FIELD_TYPE_UINT64 | FIELD_TYPE_FIXED64 => {
            ensure(
                serde_json::from_value::<T>(make_obj(json!(-1))).is_err(),
                format!("{full_name}.{json_key} (uint64) must reject -1"),
            )?;
            ensure(
                serde_json::from_value::<T>(make_obj(json!(too_big_for_32))).is_ok(),
                format!("{full_name}.{json_key} (uint64) must accept > u32::MAX"),
            )?;
        }
        FIELD_TYPE_INT64 | FIELD_TYPE_SINT64 | FIELD_TYPE_SFIXED64 => {
            ensure(
                serde_json::from_value::<T>(make_obj(json!(-1))).is_ok(),
                format!("{full_name}.{json_key} (int64) must accept -1"),
            )?;
            ensure(
                serde_json::from_value::<T>(make_obj(json!(too_big_for_32))).is_ok(),
                format!("{full_name}.{json_key} (int64) must accept > u32::MAX"),
            )?;
        }
        _ => {}
    }
    Ok(())
}

fn assert_message_parity<T>(
    full_name: &str,
    sample: &T,
    msgs: &BTreeMap<String, &RawDescriptor>,
    opts: &OptionTags,
    require_data_class: bool,
) -> Result<(), String>
where
    T: prost::Message + Default + Serialize + DeserializeOwned,
{
    let desc = msgs
        .get(full_name)
        .ok_or_else(|| format!("missing message {full_name} in proto.binpb"))?;
    let fields_by_tag = validate_descriptor_fields(full_name, desc, opts, require_data_class)?;
    let encoded = sample.encode_to_vec();
    check_wire_fields(full_name, &encoded, &fields_by_tag)?;

    ensure(
        T::default().encode_to_vec().is_empty(),
        format!("default {full_name} must encode to zero bytes"),
    )?;

    if full_name == "google.protobuf.Timestamp" {
        let json_val = serde_json::to_value(sample).map_err(|e| e.to_string())?;
        ensure(
            json_val.is_string(),
            format!(
                "google.protobuf.Timestamp must serialize as RFC 3339 string, got {json_val:?}"
            ),
        )?;
        check_integer_bounds_probe::<T>(full_name, "seconds", FIELD_TYPE_INT64)?;
        let too_big_for_32 = i64::from(u32::MAX).saturating_add(1);
        ensure(
            serde_json::from_value::<T>(json!({ "nanos": 999_999_999 })).is_ok()
                && serde_json::from_value::<T>(json!({ "nanos": -1 })).is_err()
                && serde_json::from_value::<T>(json!({ "nanos": too_big_for_32 })).is_err(),
            "google.protobuf.Timestamp.nanos must enforce protobuf int32 [0, 999_999_999] bounds",
        )?;
        return Ok(());
    }

    let pop_val = serde_json::to_value(sample).map_err(|e| e.to_string())?;
    let pop_obj = pop_val
        .as_object()
        .ok_or_else(|| format!("{full_name} did not serialize to JSON object"))?;
    let def_val = serde_json::to_value(T::default()).map_err(|e| e.to_string())?;
    let def_obj = def_val
        .as_object()
        .ok_or_else(|| format!("default {full_name} did not serialize to JSON object"))?;

    let expected_keys: BTreeSet<&str> = desc
        .field
        .iter()
        .filter_map(|f| f.json_name.as_deref())
        .collect();
    let pop_keys: BTreeSet<&str> = pop_obj.keys().map(String::as_str).collect();
    let def_keys: BTreeSet<&str> = def_obj.keys().map(String::as_str).collect();
    ensure(
        pop_keys == expected_keys && def_keys == expected_keys,
        format!(
            "ProtoJSON camelCase key mismatch on {full_name}: pop={pop_keys:?}, def={def_keys:?}, proto={expected_keys:?}"
        ),
    )?;

    for field in &desc.field {
        let jname = field
            .json_name
            .as_deref()
            .ok_or_else(|| format!("missing json_name on {full_name}"))?;
        let label = field
            .label
            .ok_or_else(|| format!("missing label on {full_name}.{jname}"))?;
        let ftype = field
            .r#type
            .ok_or_else(|| format!("missing type on {full_name}.{jname}"))?;
        let pop_field = pop_obj
            .get(jname)
            .ok_or_else(|| format!("missing populated JSON key {full_name}.{jname}"))?;
        let def_field = def_obj
            .get(jname)
            .ok_or_else(|| format!("missing default JSON key {full_name}.{jname}"))?;

        if label == LABEL_REPEATED {
            ensure(
                def_field.as_array().is_some_and(Vec::is_empty),
                format!("{full_name}.{jname} repeated field default must be empty array"),
            )?;
            let arr = pop_field
                .as_array()
                .ok_or_else(|| format!("{full_name}.{jname} expected JSON array"))?;
            ensure(
                !arr.is_empty(),
                format!("{full_name}.{jname} sample array must be non-empty"),
            )?;
            for elem in arr {
                check_json_scalar_value(full_name, jname, field, elem)?;
            }
        } else {
            ensure(
                label == LABEL_OPTIONAL,
                format!("unexpected field label {label} on {full_name}.{jname}"),
            )?;
            let expect_nullable =
                field.proto3_optional == Some(true) || ftype == FIELD_TYPE_MESSAGE;
            if expect_nullable {
                ensure(
                    def_field.is_null(),
                    format!("{full_name}.{jname} optional/message default must be JSON null"),
                )?;
            } else {
                ensure(
                    !def_field.is_null(),
                    format!("{full_name}.{jname} non-optional scalar default must not be null"),
                )?;
            }
            check_json_scalar_value(full_name, jname, field, pop_field)?;
            check_integer_bounds_probe::<T>(full_name, jname, ftype)?;
        }
    }
    Ok(())
}

fn check_enum_parity<E: WireEnumCodec>(
    full_name: &str,
    enums: &BTreeMap<String, &RawEnumDescriptor>,
    opts: &OptionTags,
    expected_closed: bool,
) -> Result<(), String> {
    let desc = enums
        .get(full_name)
        .ok_or_else(|| format!("missing enum {full_name} in proto.binpb"))?;
    ensure(
        E::IS_CLOSED == expected_closed,
        format!(
            "{full_name} closedness mismatch: rust IS_CLOSED={}, expected {expected_closed}",
            E::IS_CLOSED
        ),
    )?;
    let mut proto_entries = BTreeMap::new();
    let mut saw_zero = false;
    for val in &desc.value {
        let vname = val.name.as_deref().ok_or("missing enum value name")?;
        let num = val.number.ok_or("missing enum value number")?;
        if E::to_wire_str(num).is_none() {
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
            if E::from_wire_str(&vname.to_ascii_lowercase()) != Some(0) {
                return Err(format!(
                    "{full_name} failed case-insensitive unspecified parse for {vname}"
                ));
            }
            proto_entries.insert(num, (vname.to_owned(), vname.to_owned()));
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
            proto_entries.insert(num, (expected_wire, vname.to_owned()));
        }
    }
    if !saw_zero {
        return Err(format!("{full_name} missing zero UNSPECIFIED variant"));
    }

    // Reverse parity: Rust cannot define extra variants absent from proto.binpb.
    let rust_variants = E::all_variants();
    let mut rust_numbers = BTreeSet::new();
    for &(num, wire_name, proto_name) in rust_variants {
        ensure(
            rust_numbers.insert(num),
            format!("{full_name} duplicate Rust enum number {num}"),
        )?;
        let (expected_wire, expected_proto) = proto_entries.get(&num).ok_or_else(|| {
            format!("{full_name} Rust variant {proto_name} ({num}) missing from proto.binpb")
        })?;
        ensure(
            wire_name == expected_wire && proto_name == expected_proto,
            format!(
                "{full_name} Rust variant ({num}, {wire_name}, {proto_name}) != proto.binpb ({expected_wire}, {expected_proto})"
            ),
        )?;
    }
    ensure(
        rust_variants.len() == proto_entries.len(),
        format!(
            "{full_name} variant count mismatch: rust={}, proto={}",
            rust_variants.len(),
            proto_entries.len()
        ),
    )?;
    Ok(())
}

fn is_allowed_reachable_message(normalized: &str) -> bool {
    normalized.starts_with("grdr.kit.v1alpha1.") || ALLOWED_REACHABLE_MESSAGES.contains(&normalized)
}

fn is_allowed_reachable_enum(normalized: &str) -> bool {
    ALLOWED_KIT_ENUMS.contains(&normalized) || ALLOWED_COMMON_ENUMS.contains(&normalized)
}

fn check_reachable_verdict_isolation(
    root: &str,
    msgs: &BTreeMap<String, &RawDescriptor>,
) -> Result<BTreeSet<String>, String> {
    let mut visited = BTreeSet::new();
    let mut queue = vec![(root.to_owned(), false)];
    while let Some((cur, via_map_entry)) = queue.pop() {
        let normalized = cur.trim_start_matches('.');
        if !visited.insert(normalized.to_owned()) {
            continue;
        }
        let desc = msgs
            .get(normalized)
            .ok_or_else(|| format!("missing reachable message descriptor: {normalized}"))?;
        let map_entry = is_map_entry(desc);
        if !(via_map_entry && map_entry) && !is_allowed_reachable_message(normalized) {
            return Err(format!(
                "forbidden non-allowlisted message reachable from {root}: {normalized}"
            ));
        }
        for field in &desc.field {
            let Some(target) = field.type_name.as_deref() else {
                continue;
            };
            let target_norm = target.trim_start_matches('.');
            if field.r#type == Some(FIELD_TYPE_MESSAGE) {
                let target_is_map = msgs.get(target_norm).is_some_and(|d| is_map_entry(d));
                queue.push((target.to_owned(), target_is_map));
            } else if field.r#type == Some(FIELD_TYPE_ENUM)
                && !is_allowed_reachable_enum(target_norm)
            {
                return Err(format!(
                    "forbidden non-allowlisted enum reachable from {root}: {target_norm}"
                ));
            }
        }
    }
    Ok(visited)
}

fn is_allowed_transitive_proto_file(file_name: &str) -> bool {
    file_name.starts_with("grdr/kit/v1alpha1/")
        || ALLOWED_TRANSITIVE_PROTO_FILES.contains(&file_name)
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
        ensure(
            is_allowed_transitive_proto_file(&file_name),
            format!("forbidden non-allowlisted proto file reachable from kit: {file_name}"),
        )?;
        if let Some(file) = files_by_name.get(file_name.as_str()) {
            for dep in &file.dependency {
                ensure(
                    is_allowed_transitive_proto_file(dep),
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
fn kit_schema_messages_match_proto_binpb_tags_types_and_options() -> Result<(), String> {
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
        capture_level: CAPTURE_METADATA,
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
    let agent_detected = AgentDetected {
        agent_slug: "claude-code".into(),
        agent_version: Some("2.1.0".into()),
        discovery_kind: AgentDiscoveryKind::Process as i32,
        vendor_declared: true,
        install_path: Some(populated_path_ref()),
    };
    let agent_removed = AgentRemoved {
        agent_slug: "claude-code".into(),
        reason: AgentRemovalReason::Exited as i32,
        exit_code: Some(0),
    };
    let session_started = SessionStarted {
        session_id: "ses_root".into(),
        parent_session_id: Some("ses_parent".into()),
        reason: SessionStartReason::Interactive as i32,
        workspace: Some(populated_path_ref()),
        model: Some("claude-sonnet".into()),
    };
    let session_ended = SessionEnded {
        session_id: "ses_root".into(),
        reason: SessionEndReason::Completed as i32,
        duration_ms: 9_000,
        exit_code: Some(0),
    };
    let prompt_submitted = PromptSubmitted {
        prompt_digest: "hmac_sha256:7777".into(),
        byte_size: 64,
        model: "claude-sonnet".into(),
        provider_host: Some("api.anthropic.com".into()),
        input_tokens: Some(24),
        output_tokens: Some(12),
        prompt_text: Some("summarize diff".into()),
    };
    let tool_call = ToolCall {
        phase: ActionPhase::Outcome as i32,
        outcome: ActionOutcome::Completed as i32,
        tool_name: "Bash".into(),
        duration_ms: Some(120),
        exec: Some(exec_action.clone()),
        arguments_redacted: Some("{\"command\":\"ls\"}".into()),
    };
    let mcp_call = McpCall {
        phase: ActionPhase::Intent as i32,
        outcome: ActionOutcome::Attempted as i32,
        method: McpMethod::ToolsCall as i32,
        observed_by: ControlPoint::McpBroker as i32,
        manifest_seen: true,
        canonical_tool_digest: "sha256:8888".into(),
        argument_count: 1,
        argument_keys: vec!["path".into()],
        mcp: Some(mcp_action.clone()),
    };
    let file_access = FileAccess {
        phase: ActionPhase::Outcome as i32,
        outcome: ActionOutcome::Completed as i32,
        operation: FileAccessOperation::Write as i32,
        file: Some(file_action.clone()),
    };
    let secret_access = SecretAccess {
        phase: ActionPhase::Intent as i32,
        outcome: ActionOutcome::Attempted as i32,
        locator_id: "loc_aws_creds".into(),
        credential_class: CredentialClass::Cloud as i32,
        store_kind: SecretStoreKind::IniProfile as i32,
        cred: Some(cred_action.clone()),
    };
    let network_egress = NetworkEgress {
        phase: ActionPhase::Outcome as i32,
        outcome: ActionOutcome::Completed as i32,
        kind: NetworkEgressKind::LlmApi as i32,
        net: Some(net_action.clone()),
        bytes_sent: Some(256),
        bytes_received: Some(1024),
    };
    let kit_health = KitHealth {
        kind: KitHealthKind::SourceDegraded as i32,
        total_drop_count: 12,
        first_dropped_seq: Some(10),
        last_dropped_seq: Some(21),
        window_start: Some(ts),
        window_end: Some(ts),
        source_gaps: vec![source_gap.clone()],
    };

    let mut checked = BTreeSet::new();
    let mut check = |name: &str, ok: Result<(), String>| -> Result<(), String> {
        checked.insert(name.to_owned());
        ok
    };
    check(
        "google.protobuf.Timestamp",
        assert_message_parity("google.protobuf.Timestamp", &ts, &msgs, &opts, false),
    )?;
    check(
        "grdr.common.v1alpha1.PathRef",
        assert_message_parity(
            "grdr.common.v1alpha1.PathRef",
            &populated_path_ref(),
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.common.v1alpha1.ExecutableRef",
        assert_message_parity(
            "grdr.common.v1alpha1.ExecutableRef",
            &populated_executable(),
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.common.v1alpha1.Redaction",
        assert_message_parity(
            "grdr.common.v1alpha1.Redaction",
            &redaction,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.event.v1alpha1.Source",
        assert_message_parity("grdr.event.v1alpha1.Source", &source, &msgs, &opts, true),
    )?;
    check(
        "grdr.event.v1alpha1.ExecAction",
        assert_message_parity(
            "grdr.event.v1alpha1.ExecAction",
            &exec_action,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.event.v1alpha1.FileAction",
        assert_message_parity(
            "grdr.event.v1alpha1.FileAction",
            &file_action,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.event.v1alpha1.NetAction",
        assert_message_parity(
            "grdr.event.v1alpha1.NetAction",
            &net_action,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.event.v1alpha1.McpAction",
        assert_message_parity(
            "grdr.event.v1alpha1.McpAction",
            &mcp_action,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.event.v1alpha1.CredAction",
        assert_message_parity(
            "grdr.event.v1alpha1.CredAction",
            &cred_action,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.kit.v1alpha1.KitEnvelope",
        assert_message_parity(
            "grdr.kit.v1alpha1.KitEnvelope",
            &envelope,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.kit.v1alpha1.KitIdentity",
        assert_message_parity(
            "grdr.kit.v1alpha1.KitIdentity",
            &identity,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.kit.v1alpha1.AgentDetected",
        assert_message_parity(
            "grdr.kit.v1alpha1.AgentDetected",
            &agent_detected,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.kit.v1alpha1.AgentRemoved",
        assert_message_parity(
            "grdr.kit.v1alpha1.AgentRemoved",
            &agent_removed,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.kit.v1alpha1.SessionStarted",
        assert_message_parity(
            "grdr.kit.v1alpha1.SessionStarted",
            &session_started,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.kit.v1alpha1.SessionEnded",
        assert_message_parity(
            "grdr.kit.v1alpha1.SessionEnded",
            &session_ended,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.kit.v1alpha1.PromptSubmitted",
        assert_message_parity(
            "grdr.kit.v1alpha1.PromptSubmitted",
            &prompt_submitted,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.kit.v1alpha1.ToolCall",
        assert_message_parity("grdr.kit.v1alpha1.ToolCall", &tool_call, &msgs, &opts, true),
    )?;
    check(
        "grdr.kit.v1alpha1.McpCall",
        assert_message_parity("grdr.kit.v1alpha1.McpCall", &mcp_call, &msgs, &opts, true),
    )?;
    check(
        "grdr.kit.v1alpha1.FileAccess",
        assert_message_parity(
            "grdr.kit.v1alpha1.FileAccess",
            &file_access,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.kit.v1alpha1.SecretAccess",
        assert_message_parity(
            "grdr.kit.v1alpha1.SecretAccess",
            &secret_access,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.kit.v1alpha1.NetworkEgress",
        assert_message_parity(
            "grdr.kit.v1alpha1.NetworkEgress",
            &network_egress,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.kit.v1alpha1.KitSourceGap",
        assert_message_parity(
            "grdr.kit.v1alpha1.KitSourceGap",
            &source_gap,
            &msgs,
            &opts,
            true,
        ),
    )?;
    check(
        "grdr.kit.v1alpha1.KitHealth",
        assert_message_parity(
            "grdr.kit.v1alpha1.KitHealth",
            &kit_health,
            &msgs,
            &opts,
            true,
        ),
    )?;

    // Validate KitEvent fields 1..=13 (data_class, json_name, wire types, ProtoJSON keys/types).
    let kit_event_name = "grdr.kit.v1alpha1.KitEvent";
    let kit_event_desc = msgs.get(kit_event_name).ok_or("missing KitEvent")?;
    let kit_event_fields = validate_descriptor_fields(kit_event_name, kit_event_desc, &opts, true)?;
    ensure(
        KitEvent::default().encode_proto().is_empty(),
        "default KitEvent must encode to zero bytes",
    )?;
    ensure(
        serde_json::to_value(KitEvent::default())
            .map_err(|e| e.to_string())?
            .as_object()
            .is_some_and(Map::is_empty),
        "default KitEvent must serialize to empty JSON object",
    )?;

    let mut emitted_wire: BTreeMap<u32, BTreeSet<u64>> = BTreeMap::new();
    let mut emitted_json_keys = BTreeSet::new();
    for payload in [
        kit_event::Payload::AgentDetected(agent_detected),
        kit_event::Payload::AgentRemoved(agent_removed),
        kit_event::Payload::SessionStarted(session_started),
        kit_event::Payload::SessionEnded(session_ended),
        kit_event::Payload::PromptSubmitted(prompt_submitted),
        kit_event::Payload::ToolCall(tool_call),
        kit_event::Payload::McpCall(mcp_call),
        kit_event::Payload::FileAccess(file_access),
        kit_event::Payload::SecretAccess(secret_access),
        kit_event::Payload::NetworkEgress(network_egress),
        kit_event::Payload::KitHealth(kit_health),
    ] {
        let evt = KitEvent {
            envelope: Some(envelope.clone()),
            identity: Some(identity.clone()),
            payload: Some(payload),
        };
        for (tag, wires) in scan_raw_wire_fields(&evt.encode_proto())? {
            emitted_wire.entry(tag).or_default().extend(wires);
        }
        let val = serde_json::to_value(&evt).map_err(|e| e.to_string())?;
        let obj = val
            .as_object()
            .ok_or("KitEvent did not serialize to object")?;
        for (k, v) in obj {
            emitted_json_keys.insert(k.clone());
            ensure(
                v.is_object(),
                format!("KitEvent field {k} expected JSON object, got {v:?}"),
            )?;
        }
    }
    let expected_kit_tags: BTreeSet<u32> = kit_event_fields.keys().copied().collect();
    let emitted_kit_tags: BTreeSet<u32> = emitted_wire.keys().copied().collect();
    ensure(
        emitted_kit_tags == expected_kit_tags,
        format!(
            "KitEvent tag parity mismatch: rust {emitted_kit_tags:?}, proto {expected_kit_tags:?}"
        ),
    )?;
    for (tag, field) in &kit_event_fields {
        let ftype = field.r#type.ok_or("missing KitEvent field type")?;
        let want_wire = expected_wire_type(ftype)?;
        let got = emitted_wire.get(tag).ok_or("missing KitEvent wire type")?;
        ensure(
            got.contains(&want_wire) && got.len() == 1,
            format!("KitEvent wire type mismatch on tag {tag}: {got:?}"),
        )?;
    }
    let expected_kit_json_keys: BTreeSet<String> = kit_event_desc
        .field
        .iter()
        .filter_map(|f| f.json_name.clone())
        .collect();
    ensure(
        emitted_json_keys == expected_kit_json_keys,
        format!(
            "KitEvent json_name parity mismatch: rust {emitted_json_keys:?}, proto {expected_kit_json_keys:?}"
        ),
    )?;
    checked.insert(kit_event_name.to_owned());

    for (full_name, desc) in &msgs {
        if full_name.starts_with("grdr.kit.v1alpha1.")
            && !is_map_entry(desc)
            && !checked.contains(full_name)
        {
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

    check_enum_parity::<ControlPoint>("grdr.common.v1alpha1.ControlPoint", &enums, &opts, true)?;
    check_enum_parity::<ChannelKind>("grdr.common.v1alpha1.ChannelKind", &enums, &opts, false)?;
    check_enum_parity::<ProvenanceKind>(
        "grdr.common.v1alpha1.ProvenanceKind",
        &enums,
        &opts,
        true,
    )?;
    check_enum_parity::<CaptureLevelWire>(
        "grdr.common.v1alpha1.CaptureLevel",
        &enums,
        &opts,
        true,
    )?;
    check_enum_parity::<ActionPhase>("grdr.common.v1alpha1.ActionPhase", &enums, &opts, true)?;
    check_enum_parity::<ActionOutcome>("grdr.common.v1alpha1.ActionOutcome", &enums, &opts, true)?;
    check_enum_parity::<PathClass>("grdr.common.v1alpha1.PathClass", &enums, &opts, true)?;
    check_enum_parity::<GapReason>("grdr.common.v1alpha1.GapReason", &enums, &opts, false)?;

    check_enum_parity::<AgentDiscoveryKind>(
        "grdr.kit.v1alpha1.AgentDiscoveryKind",
        &enums,
        &opts,
        true,
    )?;
    check_enum_parity::<AgentRemovalReason>(
        "grdr.kit.v1alpha1.AgentRemovalReason",
        &enums,
        &opts,
        true,
    )?;
    check_enum_parity::<SessionStartReason>(
        "grdr.kit.v1alpha1.SessionStartReason",
        &enums,
        &opts,
        true,
    )?;
    check_enum_parity::<SessionEndReason>(
        "grdr.kit.v1alpha1.SessionEndReason",
        &enums,
        &opts,
        true,
    )?;
    check_enum_parity::<McpMethod>("grdr.kit.v1alpha1.McpMethod", &enums, &opts, true)?;
    check_enum_parity::<FileAccessOperation>(
        "grdr.kit.v1alpha1.FileAccessOperation",
        &enums,
        &opts,
        true,
    )?;
    check_enum_parity::<CredentialClass>("grdr.kit.v1alpha1.CredentialClass", &enums, &opts, true)?;
    check_enum_parity::<SecretStoreKind>("grdr.kit.v1alpha1.SecretStoreKind", &enums, &opts, true)?;
    check_enum_parity::<NetworkEgressKind>(
        "grdr.kit.v1alpha1.NetworkEgressKind",
        &enums,
        &opts,
        true,
    )?;
    check_enum_parity::<KitHealthKind>("grdr.kit.v1alpha1.KitHealthKind", &enums, &opts, true)?;
    check_enum_parity::<KitSourceStatus>("grdr.kit.v1alpha1.KitSourceStatus", &enums, &opts, true)?;
    check_enum_parity::<KitSourceDegradationReason>(
        "grdr.kit.v1alpha1.KitSourceDegradationReason",
        &enums,
        &opts,
        true,
    )?;

    for full_name in enums.keys() {
        if full_name.starts_with("grdr.kit.v1alpha1.")
            && !ALLOWED_KIT_ENUMS.contains(&full_name.as_str())
        {
            return Err(format!("uncovered kit enum in proto.binpb: {full_name}"));
        }
    }
    Ok(())
}

#[test]
fn kit_event_cannot_reach_decision_finding_assurance_or_non_allowlisted_types() -> Result<(), String>
{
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

    let imported_files = check_transitive_proto_imports(&set)?;
    ensure(
        imported_files.contains("grdr/event/v1alpha1/envelope.proto")
            && imported_files.contains("grdr/event/v1alpha1/action.proto"),
        format!("expected transitive envelope/action imports, got {imported_files:?}"),
    )?;

    // Negative tests: any non-allowlisted message or enum (direct or inside a map<K, V>) fails.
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
            "action_rollup_msg",
            FIELD_TYPE_MESSAGE,
            ".grdr.event.v1alpha1.ActionRollup",
        ),
        (
            "attribution_msg",
            FIELD_TYPE_MESSAGE,
            ".grdr.event.v1alpha1.Attribution",
        ),
        (
            "health_event_msg",
            FIELD_TYPE_MESSAGE,
            ".grdr.event.v1alpha1.HealthEvent",
        ),
        (
            "entity_session_msg",
            FIELD_TYPE_MESSAGE,
            ".grdr.entity.v1alpha1.Session",
        ),
        (
            "decide_msg",
            FIELD_TYPE_MESSAGE,
            ".grdr.decide.v1alpha1.DecideRequest",
        ),
        (
            "local_msg",
            FIELD_TYPE_MESSAGE,
            ".grdr.local.v1alpha1.GetStatusResponse",
        ),
        (
            "provider_msg",
            FIELD_TYPE_MESSAGE,
            ".grdr.provider.v1alpha1.EvaluateVerdictResponse",
        ),
        (
            "api_msg",
            FIELD_TYPE_MESSAGE,
            ".grdr.api.overview.v1alpha1.GetOverviewResponse",
        ),
        (
            "operator_msg",
            FIELD_TYPE_MESSAGE,
            ".grdr.operator.v1alpha1.OperatorRuntimeConfig",
        ),
        (
            "common_sealed_msg",
            FIELD_TYPE_MESSAGE,
            ".grdr.common.v1alpha1.Sealed",
        ),
        (
            "common_verdict",
            FIELD_TYPE_ENUM,
            ".grdr.common.v1alpha1.Verdict",
        ),
        ("common_mode", FIELD_TYPE_ENUM, ".grdr.common.v1alpha1.Mode"),
        (
            "common_resolution_kind",
            FIELD_TYPE_ENUM,
            ".grdr.common.v1alpha1.ResolutionKind",
        ),
        (
            "common_identity_mode",
            FIELD_TYPE_ENUM,
            ".grdr.common.v1alpha1.IdentityMode",
        ),
        (
            "unknown_kit_enum",
            FIELD_TYPE_ENUM,
            ".grdr.kit.v1alpha1.ForbiddenVerdictEnum",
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
                    label: Some(LABEL_OPTIONAL),
                    r#type: Some(field_type),
                    type_name: Some(forbidden_target.into()),
                    raw_options: None,
                    oneof_index: None,
                    json_name: None,
                    proto3_optional: None,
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

    // Map-entry traversal negative test: map<string, DecisionRecord> and map<string, ResolutionKind>.
    for (label, val_type, val_target) in [
        (
            "map_decision_msg",
            FIELD_TYPE_MESSAGE,
            ".grdr.decision.v1alpha1.DecisionRecord",
        ),
        (
            "map_resolution_enum",
            FIELD_TYPE_ENUM,
            ".grdr.common.v1alpha1.ResolutionKind",
        ),
    ] {
        let mut mutated = set.clone();
        mutated.file.push(RawFileDescriptor {
            name: Some("grdr/kit/v1alpha1/test_bad_map.proto".into()),
            package: Some("grdr.kit.v1alpha1".into()),
            dependency: vec![],
            message_type: vec![RawDescriptor {
                name: Some("BadMapWrapper".into()),
                field: vec![RawFieldDescriptor {
                    name: Some("attrs".into()),
                    number: Some(1),
                    label: Some(LABEL_REPEATED),
                    r#type: Some(FIELD_TYPE_MESSAGE),
                    type_name: Some(".grdr.kit.v1alpha1.BadMapWrapper.AttrsEntry".into()),
                    raw_options: None,
                    oneof_index: None,
                    json_name: None,
                    proto3_optional: None,
                }],
                nested_type: vec![RawDescriptor {
                    name: Some("AttrsEntry".into()),
                    field: vec![
                        RawFieldDescriptor {
                            name: Some("key".into()),
                            number: Some(1),
                            label: Some(LABEL_OPTIONAL),
                            r#type: Some(FIELD_TYPE_STRING),
                            type_name: None,
                            raw_options: None,
                            oneof_index: None,
                            json_name: None,
                            proto3_optional: None,
                        },
                        RawFieldDescriptor {
                            name: Some("value".into()),
                            number: Some(2),
                            label: Some(LABEL_OPTIONAL),
                            r#type: Some(val_type),
                            type_name: Some(val_target.into()),
                            raw_options: None,
                            oneof_index: None,
                            json_name: None,
                            proto3_optional: None,
                        },
                    ],
                    nested_type: vec![],
                    enum_type: vec![],
                    options: Some(RawMessageOptions {
                        map_entry: Some(true),
                    }),
                }],
                enum_type: vec![],
                options: None,
            }],
            enum_type: vec![],
            extension: vec![],
        });
        let (mut_msgs, _) = index_descriptors(&mutated);
        let err = check_reachable_verdict_isolation("grdr.kit.v1alpha1.BadMapWrapper", &mut_msgs)
            .err()
            .ok_or_else(|| format!("expected map_entry isolation failure for {label}"))?;
        ensure(
            err.contains("forbidden"),
            format!("unexpected map_entry error for {label}: {err}"),
        )?;
    }

    // Negative test: injecting any non-allowlisted transitive .proto import fails.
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
        (
            "grdr/event/v1alpha1/action.proto",
            "grdr/decide/v1alpha1/decide.proto",
        ),
        (
            "grdr/event/v1alpha1/envelope.proto",
            "grdr/operator/v1alpha1/runtime.proto",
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
