// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Cached descriptor index for strict proto3 JSON validation and dynamic `(wire_name)` lookups.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use buffa::encoding::{Tag, WireType, decode_varint, skip_field};

use crate::ProtoError;
use crate::descriptor::{
    DescriptorSet, EnumDescriptor, FILE_DESCRIPTOR_SET_BYTES, FieldLabel, FieldType,
    MessageDescriptor, load_embedded_descriptor_set, read_string_option,
    resolve_options_extensions,
};

#[derive(Clone, Debug)]
pub(crate) struct FieldSchema {
    pub number: i32,
    pub kind: FieldType,
    pub is_repeated: bool,
    pub is_map: bool,
    pub is_optional: bool,
    pub type_name: String,
}

#[derive(Clone, Debug)]
pub(crate) struct MessageSchema {
    pub is_map_entry: bool,
    pub fields_by_key: BTreeMap<String, FieldSchema>,
    pub map_value_field: Option<FieldSchema>,
}

#[derive(Clone, Debug)]
pub(crate) struct EnumSchema {
    pub canonical_to_number: BTreeMap<String, i32>,
    pub canonical_lower_to_number: BTreeMap<String, i32>,
    pub number_to_canonical: BTreeMap<i32, String>,
    pub wire_to_canonical: BTreeMap<String, String>,
    pub wire_to_number: BTreeMap<String, i32>,
    pub wire_lower_to_number: BTreeMap<String, i32>,
    pub number_to_wire: BTreeMap<i32, String>,
}

#[derive(Clone, Debug)]
pub(crate) struct DescriptorSchema {
    pub messages: BTreeMap<String, MessageSchema>,
    pub enums: BTreeMap<String, EnumSchema>,
}

static SCHEMA_CACHE: OnceLock<Result<DescriptorSchema, ProtoError>> = OnceLock::new();

impl EnumSchema {
    /// The canonical name a legacy `(wire_name)` spelling stands for. Case is ignored, as
    /// `wire_lookup` does, because clients serialise `al1` as `AL1`.
    pub(crate) fn legacy_canonical(&self, raw: &str) -> Option<&String> {
        self.wire_to_canonical.get(raw).or_else(|| {
            let number = self.wire_lower_to_number.get(&raw.to_ascii_lowercase())?;
            self.number_to_canonical.get(number)
        })
    }
}

pub(crate) fn embedded_schema() -> Result<&'static DescriptorSchema, ProtoError> {
    match SCHEMA_CACHE.get_or_init(build_embedded_schema) {
        Ok(schema) => Ok(schema),
        Err(err) => Err(err.clone()),
    }
}

fn build_embedded_schema() -> Result<DescriptorSchema, ProtoError> {
    let set = load_embedded_descriptor_set()?;
    let opts_file = set
        .files
        .iter()
        .find(|f| f.package == "grdr.common.v1alpha1" && f.name.ends_with("options.proto"))
        .ok_or_else(|| {
            ProtoError::ConstraintViolation(
                "options.proto missing from embedded descriptor set".into(),
            )
        })?;
    let ext = resolve_options_extensions(opts_file)?;
    let json_names = extract_json_names(FILE_DESCRIPTOR_SET_BYTES)?;

    let mut messages = BTreeMap::new();
    let mut enums = BTreeMap::new();

    collect_descriptor_schema(
        &set,
        ext.enum_wire_name_tag,
        &json_names,
        &mut messages,
        &mut enums,
    )?;
    Ok(DescriptorSchema { messages, enums })
}

fn collect_descriptor_schema(
    set: &DescriptorSet,
    wire_name_tag: i32,
    json_names: &BTreeMap<(String, String), String>,
    messages: &mut BTreeMap<String, MessageSchema>,
    enums: &mut BTreeMap<String, EnumSchema>,
) -> Result<(), ProtoError> {
    for file in &set.files {
        let prefix = file.package.as_str();
        for enm in &file.enums {
            let fqn = join_fqn(prefix, &enm.name);
            enums.insert(fqn, build_enum_schema(enm, wire_name_tag)?);
        }
        for msg in &file.messages {
            collect_message_recursive(prefix, msg, wire_name_tag, json_names, messages, enums)?;
        }
    }
    Ok(())
}

fn collect_message_recursive(
    prefix: &str,
    msg: &MessageDescriptor,
    wire_name_tag: i32,
    json_names: &BTreeMap<(String, String), String>,
    messages: &mut BTreeMap<String, MessageSchema>,
    enums: &mut BTreeMap<String, EnumSchema>,
) -> Result<(), ProtoError> {
    let fqn = join_fqn(prefix, &msg.name);
    for nested_enum in &msg.nested_enums {
        let enum_fqn = join_fqn(&fqn, &nested_enum.name);
        enums.insert(enum_fqn, build_enum_schema(nested_enum, wire_name_tag)?);
    }
    for nested_msg in &msg.nested_messages {
        collect_message_recursive(&fqn, nested_msg, wire_name_tag, json_names, messages, enums)?;
    }

    let mut fields_by_key = BTreeMap::new();
    let mut map_value_field = None;

    for field in &msg.fields {
        let field_type_fqn = strip_leading_dot(&field.type_name).to_owned();
        let is_repeated = field.label == FieldLabel::Repeated;
        let is_map = is_repeated
            && field.kind == FieldType::Message
            && messages
                .get(&field_type_fqn)
                .is_some_and(|entry| entry.is_map_entry);

        let schema = FieldSchema {
            number: field.number,
            kind: field.kind,
            is_repeated,
            is_map,
            is_optional: field.proto3_optional,
            type_name: field_type_fqn,
        };

        if msg.is_map_entry && field.number == 2 {
            map_value_field = Some(schema.clone());
        }

        let json_name = json_names
            .get(&(fqn.clone(), field.name.clone()))
            .filter(|name| !name.is_empty())
            .cloned()
            .unwrap_or_else(|| to_lower_camel_case(&field.name));

        fields_by_key.insert(json_name, schema.clone());
        fields_by_key.insert(field.name.clone(), schema);
    }

    messages.insert(
        fqn,
        MessageSchema {
            is_map_entry: msg.is_map_entry,
            fields_by_key,
            map_value_field,
        },
    );
    Ok(())
}

fn build_enum_schema(enm: &EnumDescriptor, wire_name_tag: i32) -> Result<EnumSchema, ProtoError> {
    let mut canonical_to_number = BTreeMap::new();
    let mut canonical_lower_to_number = BTreeMap::new();
    let mut number_to_canonical = BTreeMap::new();
    let mut wire_to_canonical = BTreeMap::new();
    let mut wire_to_number = BTreeMap::new();
    let mut wire_lower_to_number = BTreeMap::new();
    let mut number_to_wire = BTreeMap::new();

    for val in &enm.values {
        canonical_to_number.insert(val.name.clone(), val.number);
        canonical_lower_to_number.insert(val.name.to_ascii_lowercase(), val.number);
        number_to_canonical
            .entry(val.number)
            .or_insert_with(|| val.name.clone());

        if let Some(wire_name) = read_string_option(&val.raw_options, wire_name_tag)? {
            wire_to_canonical.insert(wire_name.clone(), val.name.clone());
            wire_to_number.insert(wire_name.clone(), val.number);
            wire_lower_to_number.insert(wire_name.to_ascii_lowercase(), val.number);
            number_to_wire.entry(val.number).or_insert(wire_name);
        }
    }

    Ok(EnumSchema {
        canonical_to_number,
        canonical_lower_to_number,
        number_to_canonical,
        wire_to_canonical,
        wire_to_number,
        wire_lower_to_number,
        number_to_wire,
    })
}

pub(crate) fn join_fqn(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}.{name}")
    }
}

pub(crate) fn strip_leading_dot(s: &str) -> &str {
    s.strip_prefix('.').unwrap_or(s)
}

fn to_lower_camel_case(snake: &str) -> String {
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

fn extract_json_names(raw: &[u8]) -> Result<BTreeMap<(String, String), String>, ProtoError> {
    let mut out = BTreeMap::new();
    let mut buf = raw;
    while !buf.is_empty() {
        let tag = decode_tag(&mut buf)?;
        if tag.field_number() == 1 && tag.wire_type() == WireType::LengthDelimited {
            let slice = read_bytes_slice(&mut buf)?;
            extract_file_json_names(slice, &mut out)?;
        } else {
            skip_buffa_field(tag, &mut buf)?;
        }
    }
    Ok(out)
}

fn extract_file_json_names(
    mut buf: &[u8],
    out: &mut BTreeMap<(String, String), String>,
) -> Result<(), ProtoError> {
    let mut package = String::new();
    let mut raw_messages = Vec::new();
    while !buf.is_empty() {
        let tag = decode_tag(&mut buf)?;
        match (tag.field_number(), tag.wire_type()) {
            (2, WireType::LengthDelimited) => package = read_utf8_str(&mut buf)?,
            (4, WireType::LengthDelimited) => raw_messages.push(read_bytes_slice(&mut buf)?),
            _ => skip_buffa_field(tag, &mut buf)?,
        }
    }
    for raw_msg in raw_messages {
        extract_message_json_names(&package, raw_msg, out)?;
    }
    Ok(())
}

fn extract_message_json_names(
    prefix: &str,
    mut buf: &[u8],
    out: &mut BTreeMap<(String, String), String>,
) -> Result<(), ProtoError> {
    let mut name = String::new();
    let mut raw_fields = Vec::new();
    let mut raw_nested = Vec::new();
    while !buf.is_empty() {
        let tag = decode_tag(&mut buf)?;
        match (tag.field_number(), tag.wire_type()) {
            (1, WireType::LengthDelimited) => name = read_utf8_str(&mut buf)?,
            (2, WireType::LengthDelimited) => raw_fields.push(read_bytes_slice(&mut buf)?),
            (3, WireType::LengthDelimited) => raw_nested.push(read_bytes_slice(&mut buf)?),
            _ => skip_buffa_field(tag, &mut buf)?,
        }
    }
    let fqn = join_fqn(prefix, &name);
    for raw_field in raw_fields {
        let (field_name, json_name) = extract_field_json_name(raw_field)?;
        if !field_name.is_empty() && !json_name.is_empty() {
            out.insert((fqn.clone(), field_name), json_name);
        }
    }
    for nested in raw_nested {
        extract_message_json_names(&fqn, nested, out)?;
    }
    Ok(())
}

fn extract_field_json_name(mut buf: &[u8]) -> Result<(String, String), ProtoError> {
    let mut name = String::new();
    let mut json_name = String::new();
    while !buf.is_empty() {
        let tag = decode_tag(&mut buf)?;
        match (tag.field_number(), tag.wire_type()) {
            (1, WireType::LengthDelimited) => name = read_utf8_str(&mut buf)?,
            (10, WireType::LengthDelimited) => json_name = read_utf8_str(&mut buf)?,
            _ => skip_buffa_field(tag, &mut buf)?,
        }
    }
    Ok((name, json_name))
}

fn decode_tag(buf: &mut &[u8]) -> Result<Tag, ProtoError> {
    Tag::decode(buf).map_err(|e| ProtoError::InvalidPayload(format!("descriptor tag error: {e}")))
}

fn skip_buffa_field(tag: Tag, buf: &mut &[u8]) -> Result<(), ProtoError> {
    skip_field(tag, buf)
        .map_err(|e| ProtoError::InvalidPayload(format!("descriptor skip error: {e}")))
}

fn read_bytes_slice<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], ProtoError> {
    let len_u64 = decode_varint(buf)
        .map_err(|e| ProtoError::InvalidPayload(format!("descriptor length error: {e}")))?;
    let len = usize::try_from(len_u64)
        .map_err(|_| ProtoError::InvalidPayload("descriptor length exceeds usize".into()))?;
    let slice = buf
        .get(..len)
        .ok_or_else(|| ProtoError::InvalidPayload("truncated descriptor slice".into()))?;
    *buf = buf
        .get(len..)
        .ok_or_else(|| ProtoError::InvalidPayload("truncated descriptor cursor".into()))?;
    Ok(slice)
}

fn read_utf8_str(buf: &mut &[u8]) -> Result<String, ProtoError> {
    let bytes = read_bytes_slice(buf)?;
    core::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|e| ProtoError::InvalidPayload(format!("invalid utf8 in descriptor: {e}")))
}

pub(crate) fn is_well_known_freeform_object(fqn: &str) -> bool {
    matches!(
        fqn,
        "google.protobuf.Struct" | "google.protobuf.Value" | "google.protobuf.Any"
    )
}

pub(crate) fn is_well_known_non_object(fqn: &str) -> bool {
    matches!(
        fqn,
        "google.protobuf.Timestamp"
            | "google.protobuf.Duration"
            | "google.protobuf.FieldMask"
            | "google.protobuf.ListValue"
            | "google.protobuf.BoolValue"
            | "google.protobuf.Int32Value"
            | "google.protobuf.Int64Value"
            | "google.protobuf.UInt32Value"
            | "google.protobuf.UInt64Value"
            | "google.protobuf.FloatValue"
            | "google.protobuf.DoubleValue"
            | "google.protobuf.StringValue"
            | "google.protobuf.BytesValue"
    )
}
