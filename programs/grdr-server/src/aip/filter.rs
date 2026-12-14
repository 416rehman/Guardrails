// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

pub use grdr_model::aip_filter::{
    FilterError, FilterExpr, FilterFieldSpec, FilterFieldType, FilterValue, parse_filter,
};

/// A server collection item an AIP-160 filter reads; the parser and evaluator are shared with
/// Activity in `grdr_model::aip_filter`.
pub trait FilterRecord {
    fn field_value(&self, field: &str) -> Option<FilterValue>;
}

struct Shared<'a>(&'a dyn FilterRecord);

impl grdr_model::aip_filter::FilterRecord for Shared<'_> {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        self.0.field_value(field)
    }
}

pub fn eval_filter(expr: &FilterExpr, record: &dyn FilterRecord) -> bool {
    grdr_model::aip_filter::eval_filter(expr, &Shared(record))
}
