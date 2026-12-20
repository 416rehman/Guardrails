// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::aip_filter::FilterExpr;
use serde::{Deserialize, Serialize};

use crate::lens::Lens;
use crate::lens_error::LensError;
use crate::lens_filter::{canonical_filter, parse, render_expr};
use crate::lens_range::{Compare, Window};
use crate::lens_rules::LensRules;

/// One change to a Lens, as a facet click, a menu entry or the query bar makes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LensPatch {
    /// Replace the time range ("Zoom to this range").
    Range {
        window: Window,
    },
    /// Replace the whole filter with one the person typed.
    Filter {
        filter: String,
    },
    /// Keep what matches and also require `field = value`.
    Add {
        field: String,
        value: String,
    },
    /// Keep what matches and drop events where `field = value`.
    Exclude {
        field: String,
        value: String,
    },
    /// Replace every earlier term on `field` with `field = value`.
    Only {
        field: String,
        value: String,
    },
    /// Remove every top-level term on `field`.
    Remove {
        field: String,
    },
    Group {
        fields: Vec<String>,
    },
    Compare {
        compare: Option<Compare>,
    },
    /// Back to the scope's default range with no filter, group or comparison.
    Reset,
}

impl Lens {
    /// The Lens after one change, checked and canonical. The Lens itself is not touched.
    pub fn apply(&self, patch: &LensPatch, rules: &LensRules) -> Result<Self, LensError> {
        let mut next = self.canonicalise(rules)?;
        match patch {
            LensPatch::Range { window } => next.window = *window,
            LensPatch::Filter { filter } => next.filter = filter.clone(),
            LensPatch::Add { field, value } => {
                next.filter = and_term(&next.filter, term(field, value, false, rules)?, rules)?;
            }
            LensPatch::Exclude { field, value } => {
                next.filter = and_term(&next.filter, term(field, value, true, rules)?, rules)?;
            }
            LensPatch::Only { field, value } => {
                let rest = without_field(&next.filter, field, rules)?;
                next.filter = and_term(&rest, term(field, value, false, rules)?, rules)?;
            }
            LensPatch::Remove { field } => next.filter = without_field(&next.filter, field, rules)?,
            LensPatch::Group { fields } => next.group = fields.clone(),
            LensPatch::Compare { compare } => next.compare = *compare,
            LensPatch::Reset => return Ok(Self::new(next.scope, rules)),
        }
        next.canonicalise(rules)
    }
}

fn ensure_known_field(field: &str, rules: &LensRules) -> Result<(), LensError> {
    if rules.specs.iter().any(|spec| spec.name == field) {
        return Ok(());
    }
    Err(LensError::value("field", field))
}

fn term(field: &str, value: &str, negated: bool, rules: &LensRules) -> Result<String, LensError> {
    ensure_known_field(field, rules)?;
    if value.chars().any(char::is_control) {
        return Err(LensError::value(field, value));
    }
    let value = value.replace('\\', "\\\\").replace('"', "\\\"");
    let not = if negated { "NOT " } else { "" };
    Ok(format!("{not}{field} = \"{value}\""))
}

fn and_term(filter: &str, term: String, rules: &LensRules) -> Result<String, LensError> {
    if filter.is_empty() {
        return Ok(term);
    }
    canonical_filter(&format!("({filter}) AND {term}"), rules)
}

/// The filter without its top-level terms on `field`; terms inside an `OR` stay, because
/// removing one would widen what the rest of the `OR` selects.
fn without_field(filter: &str, field: &str, rules: &LensRules) -> Result<String, LensError> {
    ensure_known_field(field, rules)?;
    let Some(expr) = parse(filter, rules)? else {
        return Ok(String::new());
    };
    Ok(drop_terms(expr, field).map_or_else(String::new, |kept| render_expr(&kept, rules)))
}

fn drop_terms(expr: FilterExpr, field: &str) -> Option<FilterExpr> {
    match expr {
        FilterExpr::And(a, b) => match (drop_terms(*a, field), drop_terms(*b, field)) {
            (Some(a), Some(b)) => Some(FilterExpr::And(Box::new(a), Box::new(b))),
            (one, None) | (None, one) => one,
        },
        FilterExpr::Compare { field: f, .. } if f == field => None,
        FilterExpr::Not(inner) => match inner.as_ref() {
            FilterExpr::Compare { field: f, .. } if f == field => None,
            _ => Some(FilterExpr::Not(inner)),
        },
        other => Some(other),
    }
}
