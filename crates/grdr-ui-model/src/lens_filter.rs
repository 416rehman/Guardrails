// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::activity::registry;
use grdr_model::aip_filter::{
    CompareOp, FilterError, FilterExpr, FilterFieldSpec, FilterFieldType, FilterValue, parse_filter,
};
use serde::{Deserialize, Serialize};

use crate::lens_error::{FilterIssue, LensError};
use crate::lens_rules::LensRules;

/// The answer to "is this filter valid", given as the person types.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FilterCheck {
    Empty,
    Valid { canonical: String },
    Invalid { issue: FilterIssue },
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Shape {
    Term,
    Not,
    And,
    Or,
}

struct Rendered {
    text: String,
    shape: Shape,
}

/// Parses an AIP-160 filter with the one parser the server uses.
pub(crate) fn parse(raw: &str, rules: &LensRules) -> Result<Option<FilterExpr>, LensError> {
    let expr =
        parse_filter(raw, &rules.specs, &rules.filter_limits).map_err(|err| LensError::Filter {
            issue: issue_of(&err, rules),
        })?;
    if expr.as_ref().is_some_and(contains_control) {
        return Err(LensError::Filter {
            issue: FilterIssue::Syntax,
        });
    }
    Ok(expr)
}

fn contains_control(expr: &FilterExpr) -> bool {
    match expr {
        FilterExpr::And(a, b) | FilterExpr::Or(a, b) => contains_control(a) || contains_control(b),
        FilterExpr::Not(inner) => contains_control(inner),
        FilterExpr::Compare { value, .. } => match value {
            FilterValue::Text(s) | FilterValue::Identifier(s) => s.chars().any(char::is_control),
            FilterValue::TextSet(items) => items.iter().any(|s| s.chars().any(char::is_control)),
            _ => false,
        },
    }
}

/// The canonical text of a filter: terms sorted and deduplicated, `AND` and `OR` spelled out,
/// values quoted and enum values in their wire spelling. Empty when the filter is empty.
pub fn canonical_filter(raw: &str, rules: &LensRules) -> Result<String, LensError> {
    Ok(parse(raw, rules)?.map_or_else(String::new, |expr| render_expr(&expr, rules)))
}

#[must_use]
pub fn check_filter(raw: &str, rules: &LensRules) -> FilterCheck {
    match canonical_filter(raw, rules) {
        Ok(canonical) if canonical.is_empty() => FilterCheck::Empty,
        Ok(canonical) => FilterCheck::Valid { canonical },
        Err(LensError::Filter { issue }) => FilterCheck::Invalid { issue },
        Err(_) => FilterCheck::Invalid {
            issue: FilterIssue::Syntax,
        },
    }
}

pub(crate) fn render_expr(expr: &FilterExpr, rules: &LensRules) -> String {
    render(expr, &rules.specs).text
}

fn issue_of(err: &FilterError, rules: &LensRules) -> FilterIssue {
    match err {
        FilterError::Syntax(_) => FilterIssue::Syntax,
        FilterError::TooLong { max_chars } => FilterIssue::TooLong { max: *max_chars },
        FilterError::TooDeep { max_depth } => FilterIssue::TooDeep { max: *max_depth },
        FilterError::TooManyTerms { max_terms } => FilterIssue::TooManyTerms { max: *max_terms },
        FilterError::BareLiteralDisallowed(literal) => FilterIssue::BareLiteral {
            literal: literal.clone(),
        },
        FilterError::UnknownField(field) => unknown_field(field, rules),
        FilterError::TypeMismatch { field, .. } => type_issue(field, rules),
        FilterError::InvalidEnumValue {
            field,
            value,
            accepted,
        } => FilterIssue::InvalidChoice {
            field: field.clone(),
            value: value.clone(),
            accepted: accepted.clone(),
        },
    }
}

fn unknown_field(field: &str, rules: &LensRules) -> FilterIssue {
    let holds_content = registry()
        .ok()
        .and_then(|reg| reg.field(field))
        .is_some_and(|f| f.is_content());
    if holds_content {
        return FilterIssue::ContentField {
            field: field.to_owned(),
        };
    }
    FilterIssue::UnknownField {
        field: field.to_owned(),
        suggestion: suggest(field, rules),
    }
}

fn type_issue(field: &str, rules: &LensRules) -> FilterIssue {
    let field = field.to_owned();
    match rules.specs.iter().find(|s| s.name == field).map(|s| s.ty) {
        Some(FilterFieldType::Bool) => FilterIssue::ExpectsBool { field },
        Some(FilterFieldType::Timestamp) => FilterIssue::ExpectsTime { field },
        Some(FilterFieldType::Enum(_) | FilterFieldType::EnumSet(_)) => {
            FilterIssue::ExpectsChoice { field }
        }
        _ => FilterIssue::ExpectsNumber { field },
    }
}

/// The nearest real field to a mistyped one: a small edit distance first, then a field the
/// input starts or abbreviates. Ties go to the shorter, then the earlier, name.
fn suggest(input: &str, rules: &LensRules) -> Option<String> {
    let wanted = input.to_ascii_lowercase();
    let limit = wanted.chars().count() / rules.suggest_edit_share + 1;
    rules
        .specs
        .iter()
        .filter_map(|spec| {
            let name = spec.name;
            let distance = edit_distance(&wanted, name);
            let class = if distance <= limit {
                0
            } else if name.starts_with(&wanted) {
                1
            } else if is_subsequence(&wanted, name) {
                2
            } else {
                return None;
            };
            Some(((class, distance, name.chars().count(), name), name))
        })
        .min_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, name)| name.to_owned())
}

fn is_subsequence(needle: &str, haystack: &str) -> bool {
    let mut rest = haystack.chars();
    needle.chars().all(|c| rest.any(|h| h == c))
}

fn edit_distance(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = Vec::with_capacity(prev.len());
        cur.push(i + 1);
        for (j, cb) in b_chars.iter().enumerate() {
            let substitute = prev.get(j).copied().unwrap_or(0) + usize::from(ca != *cb);
            let delete = prev.get(j + 1).copied().unwrap_or(0) + 1;
            let insert = cur.last().copied().unwrap_or(0) + 1;
            cur.push(substitute.min(delete).min(insert));
        }
        prev = cur;
    }
    prev.last().copied().unwrap_or(0)
}

fn render(expr: &FilterExpr, specs: &[FilterFieldSpec]) -> Rendered {
    match expr {
        FilterExpr::Compare { field, op, value } => Rendered {
            text: render_compare(field, *op, value, specs),
            shape: Shape::Term,
        },
        FilterExpr::Not(inner) => match inner.as_ref() {
            FilterExpr::Not(twice) => render(twice, specs),
            other => {
                let inner = render(other, specs);
                let text = if inner.shape >= Shape::And {
                    format!("NOT ({})", inner.text)
                } else {
                    format!("NOT {}", inner.text)
                };
                Rendered {
                    text,
                    shape: Shape::Not,
                }
            }
        },
        FilterExpr::And(..) => join(expr, Shape::And, specs),
        FilterExpr::Or(..) => join(expr, Shape::Or, specs),
    }
}

/// Joins a chain of one operator: operands are flattened, sorted and deduplicated, and an
/// operand that is itself an `AND` or `OR` is bracketed, so the text means the same under
/// either precedence rule.
fn join(expr: &FilterExpr, shape: Shape, specs: &[FilterFieldSpec]) -> Rendered {
    let mut operands = Vec::new();
    collect(expr, shape, &mut operands);
    let mut parts: Vec<Rendered> = operands.iter().map(|e| render(e, specs)).collect();
    parts.sort_by(|a, b| a.text.cmp(&b.text));
    parts.dedup_by(|a, b| a.text == b.text);
    if parts.len() == 1
        && let Some(only) = parts.pop()
    {
        return only;
    }
    let word = if shape == Shape::And { " AND " } else { " OR " };
    let text = parts
        .iter()
        .map(|p| {
            if p.shape >= Shape::And {
                format!("({})", p.text)
            } else {
                p.text.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(word);
    Rendered { text, shape }
}

fn collect<'a>(expr: &'a FilterExpr, shape: Shape, out: &mut Vec<&'a FilterExpr>) {
    match (expr, shape) {
        (FilterExpr::And(a, b), Shape::And) | (FilterExpr::Or(a, b), Shape::Or) => {
            collect(a, shape, out);
            collect(b, shape, out);
        }
        (other, _) => out.push(other),
    }
}

fn render_compare(
    field: &str,
    op: CompareOp,
    value: &FilterValue,
    specs: &[FilterFieldSpec],
) -> String {
    let value = render_value(field, value, specs);
    match op {
        CompareOp::Has => format!("{field}:{value}"),
        CompareOp::Eq => format!("{field} = {value}"),
        CompareOp::Ne => format!("{field} != {value}"),
        CompareOp::Lt => format!("{field} < {value}"),
        CompareOp::Le => format!("{field} <= {value}"),
        CompareOp::Gt => format!("{field} > {value}"),
        CompareOp::Ge => format!("{field} >= {value}"),
    }
}

fn render_value(field: &str, value: &FilterValue, specs: &[FilterFieldSpec]) -> String {
    match value {
        FilterValue::Text(s) | FilterValue::Identifier(s) => quote(s),
        FilterValue::Bool(b) => b.to_string(),
        FilterValue::U64(n) => n.to_string(),
        FilterValue::Timestamp(t) => quote(&t.to_string()),
        FilterValue::Enum(number) => render_enum(field, *number, specs),
        FilterValue::EnumSet(numbers) => {
            let items: Vec<String> = numbers
                .iter()
                .map(|number| render_enum(field, *number, specs))
                .collect();
            format!("[{}]", items.join(", "))
        }
        FilterValue::TextSet(values) => {
            let items: Vec<String> = values.iter().map(|s| quote(s)).collect();
            format!("[{}]", items.join(", "))
        }
        FilterValue::Present => "*".to_owned(),
    }
}

fn render_enum(field: &str, number: i32, specs: &[FilterFieldSpec]) -> String {
    let table = specs
        .iter()
        .find(|s| s.name == field)
        .and_then(|s| match s.ty {
            FilterFieldType::Enum(table) | FilterFieldType::EnumSet(table) => Some(table),
            _ => None,
        });
    let wire = table
        .and_then(|t| t.entries.iter().find(|e| e.number == number))
        .map_or_else(|| number.to_string(), |e| e.wire_name.to_owned());
    quote(&wire)
}

fn quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for c in raw.chars() {
        if c.is_control() {
            continue;
        }
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use grdr_schema::limits::FilterLimits;

    use super::*;

    const LIMITS: FilterLimits = FilterLimits {
        max_chars: 2_048,
        max_depth: 16,
        max_terms: 16,
    };

    const TEXT_SET_SPECS: &[FilterFieldSpec] = &[FilterFieldSpec {
        name: "risk_signals",
        ty: FilterFieldType::TextSet,
    }];

    #[test]
    fn text_set_renders_quoted_list_and_rejects_control_chars() {
        assert_eq!(
            render_value("risk_signals", &FilterValue::TextSet(vec![]), &[]),
            "[]"
        );
        assert_eq!(
            render_value(
                "risk_signals",
                &FilterValue::TextSet(vec!["has-scripts".to_owned()]),
                &[],
            ),
            "[\"has-scripts\"]"
        );
        assert_eq!(
            render_value(
                "risk_signals",
                &FilterValue::TextSet(vec![
                    "bidi\"obfuscation".to_owned(),
                    "path\\escape\n".to_owned(),
                ]),
                &[],
            ),
            "[\"bidi\\\"obfuscation\", \"path\\\\escape\"]"
        );
        let clean = FilterExpr::Compare {
            field: "risk_signals".to_owned(),
            op: CompareOp::Has,
            value: FilterValue::TextSet(vec!["has-scripts".to_owned()]),
        };
        let dirty = FilterExpr::Compare {
            field: "risk_signals".to_owned(),
            op: CompareOp::Has,
            value: FilterValue::TextSet(vec!["ok".to_owned(), "bad\n".to_owned()]),
        };
        assert!(!contains_control(&clean));
        assert!(contains_control(&dirty));
    }

    #[test]
    fn text_set_filter_expressions_round_trip_canonically() -> Result<(), String> {
        for (raw, expected) in [
            ("risk_signals:has-scripts", "risk_signals:\"has-scripts\""),
            ("risk_signals:*", "risk_signals:*"),
        ] {
            let first = parse_filter(raw, TEXT_SET_SPECS, &LIMITS)
                .map_err(|err| err.to_string())?
                .ok_or_else(|| format!("expected parsed expr for {raw}"))?;
            let rendered = render(&first, TEXT_SET_SPECS).text;
            if rendered != expected {
                return Err(format!("expected {expected}, got {rendered}"));
            }
            let second = parse_filter(&rendered, TEXT_SET_SPECS, &LIMITS)
                .map_err(|err| err.to_string())?
                .ok_or_else(|| format!("expected reparsed expr for {rendered}"))?;
            if second != first {
                return Err(format!("reparsed expr differed for {rendered}"));
            }
        }
        Ok(())
    }
}
