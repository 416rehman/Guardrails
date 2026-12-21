// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::{CompareOp, FilterExpr, FilterRecord, FilterValue};

pub fn eval_filter(expr: &FilterExpr, record: &dyn FilterRecord) -> bool {
    match expr {
        FilterExpr::And(a, b) => eval_filter(a, record) && eval_filter(b, record),
        FilterExpr::Or(a, b) => eval_filter(a, record) || eval_filter(b, record),
        FilterExpr::Not(inner) => !eval_filter(inner, record),
        FilterExpr::Compare { field, op, value } => {
            let Some(actual) = record.field_value(field) else {
                return false;
            };
            compare_values(&actual, *op, value)
        }
    }
}

fn compare_values(actual: &FilterValue, op: CompareOp, expected: &FilterValue) -> bool {
    match (actual, expected) {
        (FilterValue::Text(a), FilterValue::Text(b)) => {
            let a_l = a.to_ascii_lowercase();
            let b_l = b.to_ascii_lowercase();
            match op {
                CompareOp::Eq => a_l == b_l,
                CompareOp::Ne => a_l != b_l,
                CompareOp::Lt => a_l < b_l,
                CompareOp::Le => a_l <= b_l,
                CompareOp::Gt => a_l > b_l,
                CompareOp::Ge => a_l >= b_l,
                CompareOp::Has => a_l.contains(&b_l),
            }
        }
        (FilterValue::Identifier(a), FilterValue::Identifier(b)) => match op {
            CompareOp::Eq => a == b,
            CompareOp::Ne => a != b,
            CompareOp::Lt => a < b,
            CompareOp::Le => a <= b,
            CompareOp::Gt => a > b,
            CompareOp::Ge => a >= b,
            CompareOp::Has => a.contains(b),
        },
        (FilterValue::Bool(a), FilterValue::Bool(b)) => match op {
            CompareOp::Eq | CompareOp::Has => a == b,
            CompareOp::Ne => a != b,
            _ => false,
        },
        (FilterValue::U64(a), FilterValue::U64(b)) => match op {
            CompareOp::Eq | CompareOp::Has => a == b,
            CompareOp::Ne => a != b,
            CompareOp::Lt => a < b,
            CompareOp::Le => a <= b,
            CompareOp::Gt => a > b,
            CompareOp::Ge => a >= b,
        },
        (FilterValue::Timestamp(a), FilterValue::Timestamp(b)) => match op {
            CompareOp::Eq | CompareOp::Has => a == b,
            CompareOp::Ne => a != b,
            CompareOp::Lt => a < b,
            CompareOp::Le => a <= b,
            CompareOp::Gt => a > b,
            CompareOp::Ge => a >= b,
        },
        (FilterValue::Enum(a), FilterValue::Enum(b)) => match op {
            CompareOp::Eq | CompareOp::Has => a == b,
            CompareOp::Ne => a != b,
            _ => false,
        },
        (FilterValue::EnumSet(set), FilterValue::Enum(wanted)) => match op {
            CompareOp::Eq | CompareOp::Has => set.contains(wanted),
            CompareOp::Ne => !set.contains(wanted),
            _ => false,
        },
        (FilterValue::EnumSet(set), FilterValue::Present) => !set.is_empty(),
        (FilterValue::TextSet(set), FilterValue::Text(wanted)) => match op {
            CompareOp::Eq | CompareOp::Has => {
                set.iter().any(|item| item.eq_ignore_ascii_case(wanted))
            }
            CompareOp::Ne => !set.iter().any(|item| item.eq_ignore_ascii_case(wanted)),
            _ => false,
        },
        (FilterValue::TextSet(set), FilterValue::Present) => !set.is_empty(),
        _ => false,
    }
}
