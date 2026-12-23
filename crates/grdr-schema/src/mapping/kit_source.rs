// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where a kit binding reads its value from. A source is written in the manifest as text and
//! resolved against the field registry when the manifest loads, so a path that is not a field of
//! the kit event fails the load and every path carries the data class of the field it names.

use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::Value;

use crate::CommitmentClass;
use crate::registry::{REGISTERED_FIELDS, RegistryFieldSpec, find_field};

const KIT_EVENT_MESSAGE: &str = "grdr.kit.v1alpha1.KitEvent";
const TIMESTAMP_MESSAGE: &str = "google.protobuf.Timestamp";
const LITERAL_PREFIX: &str = "literal:";
const FILL_PREFIX: &str = "fill:";
const EPOCH_MS_PREFIX: &str = "epoch_ms:";
const LOOKUP_PREFIX: &str = "lookup:";
const ALTERNATIVE_SEPARATOR: char = '|';

/// One step of a path through the ProtoJSON form of a kit event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Step {
    pub(super) json_key: String,
    pub(super) index: Option<i64>,
}

/// A path from the kit event down to one field, as the manifest writes it (`network_egress.net.host`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KitPath {
    text: String,
    pub(super) steps: Vec<Step>,
    registry_path: &'static str,
    pub(super) class: CommitmentClass,
}

/// What is done to the value a path reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transform {
    Verbatim,
    EpochMillis,
    Lookup(String),
}

/// How one OCSF attribute gets its value.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum KitSource {
    /// A constant, written `literal:<json>`.
    Literal(Value),
    /// A constant, written `fill:<json>`, set only when the object it lands in already exists.
    Fill(Value),
    /// The first alternative (`a|b`) the event carries and the capture filter let through.
    Field {
        paths: Vec<KitPath>,
        transform: Transform,
    },
}

impl KitPath {
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The payload arm this path reads, or `None` for the envelope and the identity.
    pub fn payload_arm(&self) -> Option<&str> {
        let first = self.text.split(['.', '[']).next()?;
        (first != "envelope" && first != "identity").then_some(first)
    }

    /// The path as written, without its list indices.
    pub fn text_without_indices(&self) -> String {
        self.text
            .split('.')
            .map(|segment| segment.split('[').next().unwrap_or(segment))
            .collect::<Vec<_>>()
            .join(".")
    }

    /// The registry path of the field this path ends at.
    pub fn registry_path(&self) -> &'static str {
        self.registry_path
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let mut message = KIT_EVENT_MESSAGE.to_owned();
        let mut steps = Vec::new();
        let mut leaf: Option<&'static RegistryFieldSpec> = None;
        let segments: Vec<&str> = text.split('.').collect();
        let last = segments.len().saturating_sub(1);
        for (position, segment) in segments.iter().enumerate() {
            let (name, index) = split_index(segment, text)?;
            let spec = find_field(&format!("{message}.{name}"))
                .ok_or_else(|| format!("`{text}`: `{name}` is not a field of {message}"))?;
            if index.is_some() && !spec.repeated {
                return Err(format!("`{text}`: `{name}` is not repeated"));
            }
            steps.push(Step {
                json_key: snake_to_camel(name),
                index,
            });
            if position == last {
                leaf = Some(spec);
                break;
            }
            if spec.repeated && index.is_none() {
                return Err(format!("`{text}`: repeated `{name}` needs an index"));
            }
            message = spec
                .type_name
                .ok_or_else(|| format!("`{text}`: `{name}` has no fields"))?
                .to_owned();
        }
        let leaf = leaf.ok_or_else(|| format!("`{text}` is empty"))?;
        if let Some(type_name) = leaf.type_name
            && type_name != TIMESTAMP_MESSAGE
            && message_holds_content(type_name, &mut BTreeSet::new())
        {
            return Err(format!(
                "`{text}` copies whole message {type_name}, which holds content fields; bind its leaf fields"
            ));
        }
        Ok(Self {
            text: text.to_owned(),
            steps,
            registry_path: leaf.path,
            class: leaf.commitment_class,
        })
    }
}

impl KitSource {
    /// Every path the source reads.
    pub fn paths(&self) -> &[KitPath] {
        match self {
            Self::Field { paths, .. } => paths,
            Self::Literal(_) | Self::Fill(_) => &[],
        }
    }

    pub fn lookup_table(&self) -> Option<&str> {
        match self {
            Self::Field {
                transform: Transform::Lookup(table),
                ..
            } => Some(table),
            _ => None,
        }
    }

    pub(super) fn is_fill(&self) -> bool {
        matches!(self, Self::Fill(_))
    }
}

impl<'de> Deserialize<'de> for KitPath {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

impl TryFrom<String> for KitSource {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        if let Some(json) = text.strip_prefix(LITERAL_PREFIX) {
            return parse_json(json, &text).map(Self::Literal);
        }
        if let Some(json) = text.strip_prefix(FILL_PREFIX) {
            return parse_json(json, &text).map(Self::Fill);
        }
        let (transform, paths) = if let Some(paths) = text.strip_prefix(EPOCH_MS_PREFIX) {
            (Transform::EpochMillis, paths)
        } else if let Some(rest) = text.strip_prefix(LOOKUP_PREFIX) {
            let (table, paths) = rest
                .split_once(':')
                .ok_or_else(|| format!("`{text}`: expected lookup:<table>:<path>"))?;
            (Transform::Lookup(table.to_owned()), paths)
        } else {
            (Transform::Verbatim, text.as_str())
        };
        let paths = paths
            .split(ALTERNATIVE_SEPARATOR)
            .map(KitPath::parse)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::Field { paths, transform })
    }
}

fn parse_json(json: &str, whole: &str) -> Result<Value, String> {
    serde_json::from_str(json).map_err(|err| format!("`{whole}` is not JSON: {err}"))
}

fn split_index<'a>(segment: &'a str, whole: &str) -> Result<(&'a str, Option<i64>), String> {
    let Some((name, rest)) = segment.split_once('[') else {
        return Ok((segment, None));
    };
    let index = rest
        .strip_suffix(']')
        .and_then(|digits| digits.parse().ok())
        .ok_or_else(|| format!("`{whole}`: bad index in `{segment}`"))?;
    Ok((name, Some(index)))
}

pub(super) fn snake_to_camel(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper_next = false;
    for ch in name.chars() {
        if ch == '_' {
            upper_next = true;
        } else if upper_next {
            out.extend(ch.to_uppercase());
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

/// Whether any field of `message`, or of a message nested in it, carries content.
fn message_holds_content(message: &str, visited: &mut BTreeSet<String>) -> bool {
    if !visited.insert(message.to_owned()) {
        return false;
    }
    REGISTERED_FIELDS
        .iter()
        .filter(|field| owner_message(field) == message)
        .any(|field| {
            matches!(
                field.commitment_class,
                CommitmentClass::ContentArgument | CommitmentClass::ContentBody
            ) || field
                .type_name
                .is_some_and(|nested| message_holds_content(nested, visited))
        })
}

fn owner_message(field: &RegistryFieldSpec) -> String {
    format!("{}.{}", field.package, field.message)
}
