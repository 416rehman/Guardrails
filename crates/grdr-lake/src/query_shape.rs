// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::sync::Arc;

use arrow::datatypes::{DataType, Field, Schema, SchemaRef};

use grdr_model::CodedError;
use grdr_ports::{LakeAggOp, LakeTimeWindow, RetentionClass};

use crate::errors::{arrow_err, segment_err};
use crate::lake_columns::{COL_CONTENT_FIELDS, COL_FIELDS, COL_OBSERVABLES, LakeColumns};
use crate::segment_read::RowGroupCondition;

pub(crate) const COL_ORGANISATION: &str = "organisation_id";
pub(crate) const COL_CONTENT_SHREDDED: &str = "content_shredded";
pub(crate) const CONTENT_PREFIX: &str = "content.";
const RESIDUAL_PREFIX: &str = "fields.";

/// A column the scan must deliver to the engine. Ordered, so a query always builds one schema.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NeededColumn {
    Organisation,
    Plain(String),
    Residual(String),
    Content(String),
    FieldsMap,
    ContentMap,
    Observables,
    ContentShredded,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ColumnNeeds(BTreeSet<NeededColumn>);

/// How the sealed content of rows reaches the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContentMode {
    /// The query asked for no content.
    Absent,
    /// Content is opened for the rows the engine returns.
    Deferred,
    /// A predicate reads content, so the scan opens it before the engine filters.
    Eager,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FilterTerm {
    Class(RetentionClass),
    CategoryIgnoreCase(String),
    TextEquals { column: String, value: String },
    TextContains { column: String, needle: String },
    Present { column: String },
    Window(LakeTimeWindow),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RowOrder {
    Arrival,
    Timeline,
    Export,
}

#[derive(Debug, Clone)]
pub(crate) struct AggregateItem {
    pub(crate) alias: String,
    pub(crate) op: LakeAggOp,
    pub(crate) column: Option<NeededColumn>,
}

#[derive(Debug, Clone)]
pub(crate) enum PlanSpec {
    Rows {
        order: RowOrder,
        skip: usize,
        fetch: usize,
        projection: Vec<String>,
    },
    Aggregate {
        group_by: Vec<(String, NeededColumn)>,
        items: Vec<AggregateItem>,
    },
}

/// An observable a row must carry; the scan filters on it before the engine sees the row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObservableMatch {
    pub(crate) observable_type: Option<String>,
    pub(crate) value: String,
}

/// Everything the scan and the engine need to know about one query.
#[derive(Debug, Clone)]
pub(crate) struct QueryShape {
    pub(crate) class: Option<RetentionClass>,
    pub(crate) window: Option<LakeTimeWindow>,
    pub(crate) session: Option<String>,
    pub(crate) observable: Option<ObservableMatch>,
    pub(crate) content: ContentMode,
    pub(crate) filters: Vec<FilterTerm>,
    pub(crate) conditions: Vec<RowGroupCondition>,
    pub(crate) needs: ColumnNeeds,
    pub(crate) plan: PlanSpec,
}

impl NeededColumn {
    /// Resolves a query field name to the column that carries it.
    pub(crate) fn for_field(field: &str) -> Result<Self, CodedError> {
        if let Some(key) = field.strip_prefix(CONTENT_PREFIX) {
            return Ok(Self::Content(key.to_string()));
        }
        let columns = LakeColumns::get()?;
        if LakeColumns::is_envelope(field) || columns.promoted_column(field).is_some() {
            return Ok(Self::Plain(field.to_string()));
        }
        Ok(Self::Residual(field.to_string()))
    }

    pub(crate) fn name(&self) -> String {
        match self {
            Self::Organisation => COL_ORGANISATION.to_string(),
            Self::Plain(name) => name.clone(),
            Self::Residual(key) => format!("{RESIDUAL_PREFIX}{key}"),
            Self::Content(key) => format!("{CONTENT_PREFIX}{key}"),
            Self::FieldsMap => COL_FIELDS.to_string(),
            Self::ContentMap => COL_CONTENT_FIELDS.to_string(),
            Self::Observables => COL_OBSERVABLES.to_string(),
            Self::ContentShredded => COL_CONTENT_SHREDDED.to_string(),
        }
    }

    /// Whether values compare as numbers rather than text.
    pub(crate) fn is_numeric(&self) -> Result<bool, CodedError> {
        match self {
            Self::Plain(name) => {
                let schema = LakeColumns::get()?.schema();
                let field = schema.field_with_name(name).map_err(arrow_err)?;
                Ok(!matches!(field.data_type(), DataType::Utf8))
            }
            _ => Ok(false),
        }
    }

    fn field(&self) -> Result<Field, CodedError> {
        let columns = LakeColumns::get()?;
        let schema = columns.schema();
        let lake_field = |name: &str| {
            schema
                .field_with_name(name)
                .cloned()
                .map_err(|e| segment_err(e.to_string()))
        };
        match self {
            Self::Organisation => Ok(Field::new(self.name(), DataType::Utf8, false)),
            Self::Plain(name) => lake_field(name),
            Self::Residual(_) | Self::Content(_) => {
                Ok(Field::new(self.name(), DataType::Utf8, true))
            }
            Self::FieldsMap => lake_field(COL_FIELDS),
            Self::ContentMap => lake_field(COL_CONTENT_FIELDS),
            Self::Observables => lake_field(COL_OBSERVABLES),
            Self::ContentShredded => Ok(Field::new(self.name(), DataType::Boolean, false)),
        }
    }
}

impl ColumnNeeds {
    pub(crate) fn require(&mut self, column: NeededColumn) {
        self.0.insert(column);
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &NeededColumn> {
        self.0.iter()
    }

    pub(crate) fn schema(&self) -> Result<SchemaRef, CodedError> {
        let fields = self
            .0
            .iter()
            .map(NeededColumn::field)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Arc::new(Schema::new(fields)))
    }

    /// The envelope and promoted columns the Parquet reader must decode.
    pub(crate) fn stored_columns(&self) -> Vec<&str> {
        let mut stored = BTreeSet::new();
        let mut needs_fields_map = false;
        for column in &self.0 {
            match column {
                NeededColumn::Plain(name) => {
                    stored.insert(name.as_str());
                }
                NeededColumn::Residual(_) | NeededColumn::FieldsMap => needs_fields_map = true,
                NeededColumn::Content(_) | NeededColumn::ContentMap => {
                    stored.insert(COL_CONTENT_FIELDS);
                }
                NeededColumn::Observables => {
                    stored.insert(COL_OBSERVABLES);
                }
                NeededColumn::Organisation | NeededColumn::ContentShredded => {}
            }
        }
        if needs_fields_map {
            stored.insert(COL_FIELDS);
        }
        stored.into_iter().collect()
    }
}

impl QueryShape {
    pub(crate) fn wants_content(&self) -> bool {
        self.content != ContentMode::Absent
    }
}
