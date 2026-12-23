// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The `kit` section of a mapping manifest: for each kit event class, the OCSF class and
//! activity it is written as and the bindings that fill its attributes.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

use super::kit_source::{KitPath, KitSource};

pub type KitBindings = BTreeMap<String, KitSource>;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KitMapping {
    /// The `schema_rev` of the kit events this section maps; an event of any other revision is
    /// refused.
    pub source_schema_rev: u32,
    /// Named sets of bindings that entries and variants share. A group that reads a payload
    /// field may be used only by the entry of that payload.
    #[serde(default)]
    pub binding_groups: BTreeMap<String, KitBindings>,
    /// Named value tables a `lookup:<table>:<path>` binding reads, keyed by the ProtoJSON value.
    #[serde(default)]
    pub value_tables: BTreeMap<String, BTreeMap<String, Value>>,
    /// One entry per kit event payload, keyed by its wire name (`network_egress`).
    pub events: BTreeMap<String, KitEventMapping>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KitEventMapping {
    pub class_uid: u32,
    pub class_name: String,
    pub category_uid: u32,
    pub category_name: String,
    pub activity_id: u32,
    pub activity_name: String,
    /// OCSF profiles the record uses; written to `metadata.profiles`.
    #[serde(default)]
    pub profiles: Vec<String>,
    /// Binding groups applied first, in order; the entry's own bindings replace theirs.
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub field_bindings: KitBindings,
    /// Alternatives to the entry, tried in order; the first whose condition holds is used
    /// instead of the entry, with its own groups and bindings.
    #[serde(default)]
    pub variants: Vec<KitVariant>,
}

/// An alternative to an entry for events that meet a condition: its own class, activity and
/// bindings. It keeps the entry's profiles.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KitVariant {
    pub when: KitCondition,
    pub class_uid: u32,
    pub class_name: String,
    pub category_uid: u32,
    pub category_name: String,
    pub activity_id: u32,
    pub activity_name: String,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub field_bindings: KitBindings,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum KitCondition {
    /// The field reads as this ProtoJSON string (an enum's `wire_name`).
    Equals { field: KitPath, equals: String },
    /// The field is present (`true`) or absent (`false`).
    Present { field: KitPath, present: bool },
}

/// The class and activity an event is written as.
#[derive(Debug, Clone, Copy)]
pub(super) struct KitClassRef<'a> {
    pub(super) class_uid: u32,
    pub(super) class_name: &'a str,
    pub(super) category_uid: u32,
    pub(super) category_name: &'a str,
    pub(super) activity_id: u32,
    pub(super) activity_name: &'a str,
}

impl KitEventMapping {
    pub(super) fn class(&self) -> KitClassRef<'_> {
        KitClassRef {
            class_uid: self.class_uid,
            class_name: &self.class_name,
            category_uid: self.category_uid,
            category_name: &self.category_name,
            activity_id: self.activity_id,
            activity_name: &self.activity_name,
        }
    }
}

impl KitVariant {
    pub(super) fn class(&self) -> KitClassRef<'_> {
        KitClassRef {
            class_uid: self.class_uid,
            class_name: &self.class_name,
            category_uid: self.category_uid,
            category_name: &self.category_name,
            activity_id: self.activity_id,
            activity_name: &self.activity_name,
        }
    }
}

impl KitCondition {
    pub fn field(&self) -> &KitPath {
        match self {
            Self::Equals { field, .. } | Self::Present { field, .. } => field,
        }
    }
}
