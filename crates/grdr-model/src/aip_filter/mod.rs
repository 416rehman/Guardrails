// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod eval;
mod parse;

use grdr_proto::enum_table::EnumValueTable;
use jiff::Timestamp;

pub use eval::eval_filter;
pub use parse::parse_filter;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterFieldType {
    Text,
    Identifier,
    Bool,
    U64,
    Timestamp,
    Enum(&'static EnumValueTable),
    /// A repeated enum field: `field:value` matches when the value is in the set, and
    /// `field:*` matches when the set is not empty.
    EnumSet(&'static EnumValueTable),
    /// A repeated text field (for example rule ids): `field:value` matches when the value is in
    /// the set (ASCII case-insensitive), and `field:*` matches when the set is not empty.
    TextSet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterFieldSpec {
    pub name: &'static str,
    pub ty: FilterFieldType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterValue {
    Text(String),
    Identifier(String),
    Bool(bool),
    U64(u64),
    Timestamp(Timestamp),
    Enum(i32),
    EnumSet(Vec<i32>),
    TextSet(Vec<String>),
    /// The `*` operand of `field:*`, which tests that the field holds a value.
    Present,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Has,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterExpr {
    And(Box<FilterExpr>, Box<FilterExpr>),
    Or(Box<FilterExpr>, Box<FilterExpr>),
    Not(Box<FilterExpr>),
    Compare {
        field: String,
        op: CompareOp,
        value: FilterValue,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterError {
    Syntax(String),
    TooLong {
        max_chars: u32,
    },
    TooDeep {
        max_depth: u32,
    },
    TooManyTerms {
        max_terms: u32,
    },
    UnknownField(String),
    TypeMismatch {
        field: String,
        expected: &'static str,
    },
    InvalidEnumValue {
        field: String,
        value: String,
        accepted: String,
    },
    BareLiteralDisallowed(String),
}

pub trait FilterRecord {
    fn field_value(&self, field: &str) -> Option<FilterValue>;
}

impl std::fmt::Display for FilterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Syntax(msg) => write!(f, "invalid filter syntax: {msg}"),
            Self::TooLong { max_chars } => {
                write!(f, "filter is longer than {max_chars} characters")
            }
            Self::TooDeep { max_depth } => {
                write!(
                    f,
                    "filter nests parentheses and NOT deeper than {max_depth} levels"
                )
            }
            Self::TooManyTerms { max_terms } => {
                write!(f, "filter has more than {max_terms} comparisons")
            }
            Self::UnknownField(field) => {
                write!(f, "field '{field}' is not filterable on this resource")
            }
            Self::TypeMismatch { field, expected } => {
                write!(f, "field '{field}' expects {expected} value")
            }
            Self::InvalidEnumValue {
                field,
                value,
                accepted,
            } => write!(
                f,
                "invalid filter value '{value}' for field '{field}'; accepted values: {accepted}"
            ),
            Self::BareLiteralDisallowed(lit) => {
                write!(
                    f,
                    "bare literal '{lit}' is not allowed; specify field operator value"
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_schema::limits::FilterLimits;
    use std::collections::BTreeMap;

    struct MapFilterRecord(BTreeMap<&'static str, FilterValue>);

    impl FilterRecord for MapFilterRecord {
        fn field_value(&self, field: &str) -> Option<FilterValue> {
            self.0.get(field).cloned()
        }
    }

    const LIMITS: FilterLimits = FilterLimits {
        max_chars: 2_048,
        max_depth: 16,
        max_terms: 16,
    };

    fn parse(raw: &str) -> Result<Option<FilterExpr>, FilterError> {
        parse_filter(raw, specs(), &LIMITS)
    }

    fn specs() -> &'static [FilterFieldSpec] {
        &[
            FilterFieldSpec {
                name: "os",
                ty: FilterFieldType::Text,
            },
            FilterFieldSpec {
                name: "online",
                ty: FilterFieldType::Bool,
            },
            FilterFieldSpec {
                name: "blocked_count",
                ty: FilterFieldType::U64,
            },
            FilterFieldSpec {
                name: "last_seen",
                ty: FilterFieldType::Timestamp,
            },
            FilterFieldSpec {
                name: "target",
                ty: FilterFieldType::Identifier,
            },
        ]
    }

    #[test]
    fn identifier_filters_match_case_sensitively() {
        let exact = parse(r#"target = "RuleAlpha""#).unwrap().unwrap();
        let lower = MapFilterRecord(BTreeMap::from([(
            "target",
            FilterValue::Identifier("rulealpha".into()),
        )]));
        let exact_rec = MapFilterRecord(BTreeMap::from([(
            "target",
            FilterValue::Identifier("RuleAlpha".into()),
        )]));
        assert!(!eval_filter(&exact, &lower));
        assert!(eval_filter(&exact, &exact_rec));
    }

    #[test]
    fn parses_and_evaluates_compound_aip160_filter() {
        let expr =
            parse(r#"os = "macos" AND (online = true OR blocked_count >= 5) AND NOT os:win"#)
                .unwrap()
                .unwrap();

        let rec = MapFilterRecord(BTreeMap::from([
            ("os", FilterValue::Text("macos".into())),
            ("online", FilterValue::Bool(true)),
            ("blocked_count", FilterValue::U64(1)),
        ]));
        assert!(eval_filter(&expr, &rec));
    }

    #[test]
    fn rejects_bare_literals_unknown_fields_and_excess_terms() {
        assert!(matches!(
            parse("macos"),
            Err(FilterError::BareLiteralDisallowed(_))
        ));
        assert!(matches!(
            parse("unknown_field = '/etc/passwd'"),
            Err(FilterError::UnknownField(_))
        ));
        assert!(matches!(
            parse("online = maybe"),
            Err(FilterError::TypeMismatch { .. })
        ));
        let many = (0..17)
            .map(|i| format!("blocked_count = {i}"))
            .collect::<Vec<_>>()
            .join(" AND ");
        assert!(matches!(
            parse(&many),
            Err(FilterError::TooManyTerms { max_terms: 16 })
        ));
    }

    fn wrapped(open: &str, depth: usize) -> String {
        let close = if open == "(" {
            ")".repeat(depth)
        } else {
            String::new()
        };
        format!("{}os = \"a\"{close}", open.repeat(depth))
    }

    #[test]
    fn refuses_deep_nesting_and_long_filters_before_recursing() {
        assert!(matches!(
            parse(&wrapped("(", 20_000)),
            Err(FilterError::TooLong { max_chars: 2_048 })
        ));
        for open in ["(", "NOT ", "-"] {
            assert!(
                matches!(
                    parse(&wrapped(open, 17)),
                    Err(FilterError::TooDeep { max_depth: 16 })
                ),
                "{open} nested past the bound"
            );
            assert!(parse(&wrapped(open, 16)).is_ok(), "{open} within the bound");
        }
        let long_allowed = FilterLimits {
            max_chars: 1_000_000,
            ..LIMITS
        };
        assert!(matches!(
            parse_filter(&wrapped("(", 100_000), specs(), &long_allowed),
            Err(FilterError::TooDeep { max_depth: 16 })
        ));
    }

    const SET_SPECS: &[FilterFieldSpec] = &[
        FilterFieldSpec {
            name: "kinds",
            ty: FilterFieldType::EnumSet(&grdr_proto::common::ARTIFACT_KIND_VALUES),
        },
        FilterFieldSpec {
            name: "risk_signals",
            ty: FilterFieldType::TextSet,
        },
    ];

    fn set_record(kinds: &[&str]) -> MapFilterRecord {
        let numbers = kinds
            .iter()
            .filter_map(|kind| grdr_proto::common::ARTIFACT_KIND_VALUES.from_proto_or_wire(kind))
            .collect();
        MapFilterRecord(BTreeMap::from([("kinds", FilterValue::EnumSet(numbers))]))
    }

    fn matches_set(filter: &str, kinds: &[&str]) -> bool {
        let expr = parse_filter(filter, SET_SPECS, &LIMITS).unwrap().unwrap();
        eval_filter(&expr, &set_record(kinds))
    }

    fn matches_text_set(filter: &str, values: &[&str]) -> bool {
        let expr = parse_filter(filter, SET_SPECS, &LIMITS).unwrap().unwrap();
        let record = MapFilterRecord(BTreeMap::from([(
            "risk_signals",
            FilterValue::TextSet(values.iter().map(|v| (*v).to_owned()).collect()),
        )]));
        eval_filter(&expr, &record)
    }

    #[test]
    fn enum_set_matches_membership_and_presence() {
        assert!(matches_set("kinds:skill", &["skill", "rule"]));
        assert!(matches_set("kinds = skill", &["skill"]));
        assert!(!matches_set("kinds:skill", &["rule"]));
        assert!(matches_set("kinds != skill", &["rule"]));
        assert!(!matches_set("kinds != skill", &["skill"]));
        assert!(matches_set("kinds:*", &["plugin"]));
        assert!(!matches_set("kinds:*", &[]));
        assert!(matches_set("NOT kinds:*", &[]));
    }

    #[test]
    fn enum_set_refuses_unknown_values_and_ordering() {
        for filter in ["kinds:nonsense", "kinds > skill", "kinds = *"] {
            assert!(
                parse_filter(filter, SET_SPECS, &LIMITS).is_err(),
                "{filter} must be refused"
            );
        }
    }

    #[test]
    fn text_set_matches_membership_presence_and_refuses_ordering() {
        assert!(matches_text_set(
            "risk_signals:has-scripts",
            &["has-scripts", "bidi-obfuscation"]
        ));
        assert!(matches_text_set(
            "risk_signals = has-scripts",
            &["HAS-SCRIPTS"]
        ));
        assert!(!matches_text_set(
            "risk_signals:has-scripts",
            &["bidi-obfuscation"]
        ));
        assert!(matches_text_set(
            "risk_signals != has-scripts",
            &["bidi-obfuscation"]
        ));
        assert!(!matches_text_set(
            "risk_signals != has-scripts",
            &["has-scripts"]
        ));
        assert!(matches_text_set("risk_signals:*", &["has-scripts"]));
        assert!(!matches_text_set("risk_signals:*", &[]));
        assert!(matches_text_set("NOT risk_signals:*", &[]));
        assert!(!matches_text_set(r#"risk_signals:"*""#, &["has-scripts"]));
        assert!(matches_text_set(r#"risk_signals:"*""#, &["*"]));
        assert!(matches_text_set(r#"risk_signals = "*""#, &["*"]));
        assert!(!matches_text_set(r#"risk_signals = "*""#, &["has-scripts"]));
        assert!(parse_filter(r#"kinds:"*""#, SET_SPECS, &LIMITS).is_err());
        for filter in ["risk_signals > has-scripts", "risk_signals = *"] {
            assert!(
                parse_filter(filter, SET_SPECS, &LIMITS).is_err(),
                "{filter} must be refused"
            );
        }
    }
}
