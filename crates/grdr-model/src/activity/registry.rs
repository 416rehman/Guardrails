// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The Activity field registry, read once from the `ActivityEvent` descriptor: the proto
//! options are the one source of which fields filter, sort, group, facet, rank and roll up.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use buffa::Enumeration as _;
use grdr_proto::api::activity::FieldValueType;
#[cfg(feature = "runtime")]
use grdr_proto::api::activity::{ActivityField, GetActivitySchemaResponse};
use grdr_proto::common::{
    FacetVisibility, Grouping, RollupGrain, SchemaDataClass, find_common_enum_table,
};
use grdr_proto::descriptor::{
    DescriptorSet, FieldDescriptor, FieldType, ResolvedOptionsExtension,
    load_embedded_descriptor_set, read_string_option, read_varint_option,
    resolve_options_extensions,
};
use grdr_proto::enum_table::EnumValueTable;

use super::error::ActivityError;
#[cfg(feature = "runtime")]
use crate::IdentityMode;
use crate::aip_filter::{FilterFieldSpec, FilterFieldType};

const EVENT_MESSAGE: &str = "ActivityEvent";
const EVENT_PACKAGE: &str = "grdr.api.activity.v1alpha1";
const OPTIONS_PACKAGE: &str = "grdr.common.v1alpha1";
const DATA_CLASS_IDENTIFIER: u64 = 1;
const DATA_CLASS_CONTENT: u64 = 4;
const TIME_SUFFIX: &str = "_time";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FieldCapability {
    Filterable,
    Sortable,
    Bubbleup,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryField {
    pub name: String,
    pub value_type: FieldValueType,
    /// Enum number to wire name, for enum fields.
    pub enum_values: BTreeMap<i32, String>,
    pub enum_table: Option<&'static EnumValueTable>,
    pub data_class: SchemaDataClass,
    pub capabilities: BTreeSet<FieldCapability>,
    pub grouping: Grouping,
    pub facet: FacetVisibility,
    pub rollup: RollupGrain,
}

#[derive(Debug)]
pub struct Registry {
    pub fields: Vec<RegistryField>,
}

static REGISTRY: OnceLock<Result<Registry, String>> = OnceLock::new();

impl RegistryField {
    pub fn is_person(&self) -> bool {
        self.data_class == SchemaDataClass::NamedIdentity
    }

    pub fn is_content(&self) -> bool {
        self.data_class == SchemaDataClass::Content
    }

    pub fn supports(&self, cap: FieldCapability) -> bool {
        self.capabilities.contains(&cap)
    }
}

impl Registry {
    pub fn field(&self, name: &str) -> Option<&RegistryField> {
        self.fields.iter().find(|f| f.name == name)
    }
}

/// The registry, built from the embedded descriptor on first use.
pub fn registry() -> Result<&'static Registry, ActivityError> {
    match REGISTRY.get_or_init(build_registry) {
        Ok(reg) => Ok(reg),
        Err(detail) => Err(ActivityError::source(format!(
            "The Activity field registry could not be read: {detail}"
        ))),
    }
}

/// The registry as the schema read returns it, with the caller's retention. Where the
/// organisation shows people as pseudonyms, person fields are left out (D-56).
#[cfg(feature = "runtime")]
pub fn activity_schema(
    retention_secs: u64,
    identity_mode: IdentityMode,
) -> Result<GetActivitySchemaResponse, ActivityError> {
    let reg = registry()?;
    let fields = reg
        .fields
        .iter()
        .filter(|f| !(f.is_person() && identity_mode == IdentityMode::Pseudonymous))
        .map(field_to_proto)
        .collect();
    Ok(GetActivitySchemaResponse {
        fields,
        retention_seconds: retention_secs,
        ..Default::default()
    })
}

#[cfg(feature = "runtime")]
fn field_to_proto(f: &RegistryField) -> ActivityField {
    ActivityField {
        name: f.name.clone(),
        value_type: f.value_type.into(),
        values: f.enum_values.values().cloned().collect(),
        filterable: f.supports(FieldCapability::Filterable),
        sortable: f.supports(FieldCapability::Sortable),
        groupable: f.grouping.into(),
        facet: f.facet.into(),
        bubbleup: f.supports(FieldCapability::Bubbleup),
        rollup: f.rollup.into(),
        data_class: f.data_class.into(),
        ..Default::default()
    }
}

fn build_registry() -> Result<Registry, String> {
    let set = load_embedded_descriptor_set().map_err(|e| e.to_string())?;
    let options = set
        .files
        .iter()
        .find(|f| f.package == OPTIONS_PACKAGE && f.name.ends_with("options.proto"))
        .ok_or("options.proto missing")?;
    let ext = resolve_options_extensions(options).map_err(|e| e.to_string())?;
    let wire_tag = ext.enum_wire_name_tag;
    let event = set
        .files
        .iter()
        .filter(|f| f.package == EVENT_PACKAGE)
        .flat_map(|f| f.messages.iter())
        .find(|m| m.name == EVENT_MESSAGE)
        .ok_or("ActivityEvent missing")?;
    let mut fields = Vec::with_capacity(event.fields.len());
    for field in &event.fields {
        fields.push(registry_field(&set, field, &ext, wire_tag)?);
    }
    Ok(Registry { fields })
}

fn flag(field: &FieldDescriptor, tag: i32) -> Result<u64, String> {
    read_varint_option(&field.raw_options, tag)
        .map(|v| v.unwrap_or(0))
        .map_err(|e| e.to_string())
}

fn registry_field(
    set: &DescriptorSet,
    field: &FieldDescriptor,
    ext: &ResolvedOptionsExtension,
    wire_tag: i32,
) -> Result<RegistryField, String> {
    let data_class = match flag(field, ext.field_data_class_tag)? {
        DATA_CLASS_CONTENT => SchemaDataClass::Content,
        DATA_CLASS_IDENTIFIER => SchemaDataClass::NamedIdentity,
        _ => SchemaDataClass::Metadata,
    };
    let as_i32 = |v: u64| i32::try_from(v).unwrap_or_default();
    let (value_type, enum_values, enum_table) = match field.kind {
        FieldType::Enum => {
            let enum_name = field
                .type_name
                .trim_start_matches('.')
                .rsplit_once('.')
                .map(|(_, name)| name)
                .ok_or("enum type without package")?;
            (
                FieldValueType::Enum,
                enum_wire_names(set, &field.type_name, wire_tag)?,
                find_common_enum_table(enum_name),
            )
        }
        FieldType::Bool => (FieldValueType::Bool, BTreeMap::new(), None),
        FieldType::Uint32 | FieldType::Uint64 => (FieldValueType::Number, BTreeMap::new(), None),
        _ if field.name.ends_with(TIME_SUFFIX) => (FieldValueType::Time, BTreeMap::new(), None),
        _ => (FieldValueType::Text, BTreeMap::new(), None),
    };
    let mut capabilities = BTreeSet::new();
    for (cap, tag) in [
        (FieldCapability::Filterable, ext.field_filterable_tag),
        (FieldCapability::Sortable, ext.field_sortable_tag),
        (FieldCapability::Bubbleup, ext.field_bubbleup_tag),
    ] {
        if flag(field, tag)? != 0 {
            capabilities.insert(cap);
        }
    }
    if capabilities.contains(&FieldCapability::Filterable)
        && value_type == FieldValueType::Enum
        && enum_table.is_none()
    {
        return Err(format!(
            "filterable enum field `{}` is missing a generated EnumValueTable for `{}`",
            field.name, field.type_name
        ));
    }
    Ok(RegistryField {
        name: field.name.clone(),
        value_type,
        enum_values,
        enum_table,
        data_class,
        capabilities,
        grouping: Grouping::from_i32(as_i32(flag(field, ext.field_groupable_tag)?))
            .unwrap_or(Grouping::Unspecified),
        facet: FacetVisibility::from_i32(as_i32(flag(field, ext.field_facet_tag)?))
            .unwrap_or(FacetVisibility::Unspecified),
        rollup: RollupGrain::from_i32(as_i32(flag(field, ext.field_rollup_tag)?))
            .unwrap_or(RollupGrain::Unspecified),
    })
}

fn enum_wire_names(
    set: &DescriptorSet,
    type_name: &str,
    wire_tag: i32,
) -> Result<BTreeMap<i32, String>, String> {
    let (package, name) = type_name
        .trim_start_matches('.')
        .rsplit_once('.')
        .ok_or("enum type without package")?;
    let descriptor = set
        .files
        .iter()
        .filter(|f| f.package == package)
        .flat_map(|f| f.enums.iter())
        .find(|e| e.name == name)
        .ok_or_else(|| format!("enum {type_name} missing"))?;
    let mut out = BTreeMap::new();
    for value in &descriptor.values {
        if let Some(wire) =
            read_string_option(&value.raw_options, wire_tag).map_err(|e| e.to_string())?
        {
            out.insert(value.number, wire);
        }
    }
    Ok(out)
}

/// Filter specs for every filterable field; names borrow from the static registry.
pub fn filter_specs(reg: &'static Registry) -> Vec<FilterFieldSpec> {
    reg.fields
        .iter()
        .filter(|f| f.supports(FieldCapability::Filterable))
        .map(|f| FilterFieldSpec {
            name: f.name.as_str(),
            ty: match f.value_type {
                FieldValueType::Bool => FilterFieldType::Bool,
                FieldValueType::Number => FilterFieldType::U64,
                FieldValueType::Time => FilterFieldType::Timestamp,
                FieldValueType::Enum => f
                    .enum_table
                    .map_or(FilterFieldType::Text, FilterFieldType::Enum),
                _ => FilterFieldType::Text,
            },
        })
        .collect()
}
