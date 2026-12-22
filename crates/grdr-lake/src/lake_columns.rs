// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};

use arrow::datatypes::{DataType, Field, Fields, Schema, SchemaRef};
use serde::Deserialize;

use grdr_model::CodedError;
use grdr_ports::CODE_LAKE_IO;
use grdr_schema::registry::REGISTERED_FIELDS;

const COLUMN_DECLARATION: &str = include_str!("../lake_columns.toml");

pub(crate) const COL_EVENT_ID: &str = "event_id";
pub(crate) const COL_DEVICE_ID: &str = "device_id";
pub(crate) const COL_EPOCH: &str = "epoch";
pub(crate) const COL_LANE: &str = "lane";
pub(crate) const COL_SEQ: &str = "seq";
pub(crate) const COL_RETENTION_CLASS: &str = "retention_class";
pub(crate) const COL_CATEGORY: &str = "category";
pub(crate) const COL_ROOT_SESSION_ID: &str = "root_session_id";
pub(crate) const COL_SESSION_ID: &str = "session_id";
pub(crate) const COL_TOOL_CALL_ID: &str = "tool_call_id";
pub(crate) const COL_OBSERVED_TIME_MS: &str = "observed_time_ms";
pub(crate) const COL_MONOTONIC_NS: &str = "monotonic_ns";
pub(crate) const COL_RECEIVED_AT_MS: &str = "received_at_ms";
pub(crate) const COL_SCHEMA_REV: &str = "schema_rev";
pub(crate) const COL_FIELDS: &str = "fields";
pub(crate) const COL_CONTENT_FIELDS: &str = "content_fields";
pub(crate) const COL_OBSERVABLES: &str = "observables";

pub(crate) const MAP_ENTRIES: &str = "entries";
pub(crate) const MAP_KEY: &str = "key";
pub(crate) const MAP_VALUE: &str = "value";
pub(crate) const OBSERVABLE_ITEM: &str = "item";
pub(crate) const OBSERVABLE_TYPE: &str = "observable_type";
pub(crate) const OBSERVABLE_VALUE: &str = "value";

static COLUMNS: OnceLock<Result<LakeColumns, String>> = OnceLock::new();

#[derive(Debug, Deserialize)]
struct ColumnDeclaration {
    envelope_bloom_columns: Vec<String>,
    #[serde(default)]
    promoted: Vec<PromotedDeclaration>,
}

#[derive(Debug, Deserialize)]
struct PromotedDeclaration {
    field: String,
    #[serde(default)]
    bloom: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PromotedType {
    Text,
    Unsigned,
}

#[derive(Debug, Clone)]
pub(crate) struct PromotedColumn {
    pub(crate) name: String,
    pub(crate) kind: PromotedType,
}

/// The Parquet schema of a lake segment: the fixed record envelope, the promoted columns
/// declared in `lake_columns.toml` and the residual maps.
#[derive(Debug)]
pub(crate) struct LakeColumns {
    schema: SchemaRef,
    promoted: Vec<PromotedColumn>,
    bloom_columns: Vec<String>,
}

impl PromotedType {
    pub(crate) fn data_type(self) -> DataType {
        match self {
            Self::Text => DataType::Utf8,
            Self::Unsigned => DataType::UInt64,
        }
    }

    fn from_registry(field: &str) -> Result<Self, String> {
        let kinds: BTreeSet<Self> = REGISTERED_FIELDS
            .iter()
            .filter(|spec| spec.field == field && !spec.repeated && spec.map_entry.is_none())
            .filter_map(|spec| spec.scalar_type)
            .map(Self::from_scalar)
            .collect::<Result<_, _>>()?;
        let mut kinds = kinds.into_iter();
        match (kinds.next(), kinds.next()) {
            (Some(kind), None) => Ok(kind),
            (None, _) => Err(format!("`{field}` is not a scalar field of the registry")),
            (Some(_), Some(_)) => Err(format!("`{field}` has conflicting registry types")),
        }
    }

    fn from_scalar(scalar: &str) -> Result<Self, String> {
        match scalar {
            "string" | "enum" => Ok(Self::Text),
            "uint32" | "uint64" => Ok(Self::Unsigned),
            other => Err(format!("registry scalar type `{other}` cannot be promoted")),
        }
    }
}

impl LakeColumns {
    pub(crate) fn get() -> Result<&'static Self, CodedError> {
        COLUMNS.get_or_init(Self::build).as_ref().map_err(|reason| {
            CodedError::new(
                CODE_LAKE_IO,
                format!("Lake column declaration is invalid: {reason}"),
                "Fix crates/grdr-lake/lake_columns.toml against the schema registry.",
            )
        })
    }

    pub(crate) fn schema(&self) -> SchemaRef {
        Arc::clone(&self.schema)
    }

    pub(crate) fn promoted(&self) -> &[PromotedColumn] {
        &self.promoted
    }

    pub(crate) fn promoted_column(&self, name: &str) -> Option<&PromotedColumn> {
        self.promoted.iter().find(|column| column.name == name)
    }

    pub(crate) fn bloom_columns(&self) -> &[String] {
        &self.bloom_columns
    }

    pub(crate) fn is_envelope(name: &str) -> bool {
        matches!(
            name,
            COL_EVENT_ID
                | COL_DEVICE_ID
                | COL_EPOCH
                | COL_LANE
                | COL_SEQ
                | COL_RETENTION_CLASS
                | COL_CATEGORY
                | COL_ROOT_SESSION_ID
                | COL_SESSION_ID
                | COL_TOOL_CALL_ID
                | COL_OBSERVED_TIME_MS
                | COL_MONOTONIC_NS
                | COL_RECEIVED_AT_MS
                | COL_SCHEMA_REV
        )
    }

    fn build() -> Result<Self, String> {
        let declaration: ColumnDeclaration =
            toml::from_str(COLUMN_DECLARATION).map_err(|e| e.to_string())?;
        let mut fields = envelope_fields();
        let mut promoted = Vec::with_capacity(declaration.promoted.len());
        let mut bloom_columns = Vec::new();
        for name in &declaration.envelope_bloom_columns {
            if !Self::is_envelope(name) {
                return Err(format!("bloom column `{name}` is not an envelope column"));
            }
            bloom_columns.push(name.clone());
        }
        let mut seen = BTreeSet::new();
        for entry in declaration.promoted {
            if Self::is_envelope(&entry.field)
                || matches!(
                    entry.field.as_str(),
                    COL_FIELDS | COL_CONTENT_FIELDS | COL_OBSERVABLES
                )
                || !seen.insert(entry.field.clone())
            {
                return Err(format!("promoted column `{}` is a duplicate", entry.field));
            }
            let kind = PromotedType::from_registry(&entry.field)?;
            fields.push(Field::new(&entry.field, kind.data_type(), true));
            if entry.bloom {
                bloom_columns.push(entry.field.clone());
            }
            promoted.push(PromotedColumn {
                name: entry.field,
                kind,
            });
        }
        fields.push(string_map_field(COL_FIELDS));
        fields.push(string_map_field(COL_CONTENT_FIELDS));
        fields.push(observables_field());
        Ok(Self {
            schema: Arc::new(Schema::new(fields)),
            promoted,
            bloom_columns,
        })
    }
}

fn envelope_fields() -> Vec<Field> {
    vec![
        Field::new(COL_EVENT_ID, DataType::Utf8, false),
        Field::new(COL_DEVICE_ID, DataType::Utf8, false),
        Field::new(COL_EPOCH, DataType::UInt64, false),
        Field::new(COL_LANE, DataType::Utf8, false),
        Field::new(COL_SEQ, DataType::UInt64, false),
        Field::new(COL_RETENTION_CLASS, DataType::Utf8, false),
        Field::new(COL_CATEGORY, DataType::Utf8, false),
        Field::new(COL_ROOT_SESSION_ID, DataType::Utf8, false),
        Field::new(COL_SESSION_ID, DataType::Utf8, false),
        Field::new(COL_TOOL_CALL_ID, DataType::Utf8, true),
        Field::new(COL_OBSERVED_TIME_MS, DataType::Int64, false),
        Field::new(COL_MONOTONIC_NS, DataType::UInt64, false),
        Field::new(COL_RECEIVED_AT_MS, DataType::Int64, false),
        Field::new(COL_SCHEMA_REV, DataType::UInt32, false),
    ]
}

fn string_map_field(name: &str) -> Field {
    let entries = Field::new(
        MAP_ENTRIES,
        DataType::Struct(Fields::from(vec![
            Field::new(MAP_KEY, DataType::Utf8, false),
            Field::new(MAP_VALUE, DataType::Utf8, true),
        ])),
        false,
    );
    Field::new(name, DataType::Map(Arc::new(entries), false), false)
}

fn observables_field() -> Field {
    let item = Field::new(
        OBSERVABLE_ITEM,
        DataType::Struct(Fields::from(vec![
            Field::new(OBSERVABLE_TYPE, DataType::Utf8, false),
            Field::new(OBSERVABLE_VALUE, DataType::Utf8, false),
        ])),
        false,
    );
    Field::new(COL_OBSERVABLES, DataType::List(Arc::new(item)), false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declaration_matches_the_registry_and_types_every_promoted_column() {
        let columns = LakeColumns::get().unwrap();
        assert!(!columns.promoted().is_empty());
        let duration = columns.promoted_column("duration_ms").unwrap();
        assert_eq!(duration.kind, PromotedType::Unsigned);
        let verdict = columns.promoted_column("verdict").unwrap();
        assert_eq!(verdict.kind, PromotedType::Text);
        for name in columns.bloom_columns() {
            assert!(
                columns.schema().column_with_name(name).is_some(),
                "bloom column `{name}` missing from the schema"
            );
        }
    }

    #[test]
    fn a_field_missing_from_the_registry_is_rejected() {
        assert!(PromotedType::from_registry("no_such_registry_field").is_err());
    }
}
