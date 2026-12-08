// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_proto::enum_table::EnumValueTable;
use grdr_schema::limits::FilterLimits;
use jiff::Timestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterFieldType {
    Text,
    Identifier,
    Bool,
    U64,
    Timestamp,
    Enum(&'static EnumValueTable),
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Quoted(String),
    Op(CompareOp),
    LParen,
    RParen,
    Minus,
    And,
    Or,
    Not,
}

pub trait FilterRecord {
    fn field_value(&self, field: &str) -> Option<FilterValue>;
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    terms: u32,
    depth: u32,
    limits: &'a FilterLimits,
    allowed: &'a [FilterFieldSpec],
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

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn advance(&mut self) -> Option<&Token> {
        let tok = self.tokens.get(self.pos);
        if tok.is_some() {
            self.pos = self.pos.saturating_add(1);
        }
        tok
    }

    /// Enters one level of parentheses or `NOT`, refusing past the depth bound so a hostile
    /// filter can never recurse deep enough to exhaust the stack.
    fn descend(&mut self) -> Result<(), FilterError> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > self.limits.max_depth {
            return Err(FilterError::TooDeep {
                max_depth: self.limits.max_depth,
            });
        }
        Ok(())
    }

    fn ascend(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_or(&mut self) -> Result<FilterExpr, FilterError> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.advance();
            let right = self.parse_and()?;
            left = FilterExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<FilterExpr, FilterError> {
        let mut left = self.parse_unary()?;
        loop {
            if matches!(self.peek(), Some(Token::And)) {
                self.advance();
                let right = self.parse_unary()?;
                left = FilterExpr::And(Box::new(left), Box::new(right));
            } else if matches!(
                self.peek(),
                Some(
                    Token::Ident(_) | Token::Quoted(_) | Token::LParen | Token::Not | Token::Minus
                )
            ) {
                let right = self.parse_unary()?;
                left = FilterExpr::And(Box::new(left), Box::new(right));
            } else {
                break;
            }
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<FilterExpr, FilterError> {
        if matches!(self.peek(), Some(Token::Not | Token::Minus)) {
            self.advance();
            self.descend()?;
            let inner = self.parse_unary()?;
            self.ascend();
            return Ok(FilterExpr::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<FilterExpr, FilterError> {
        if matches!(self.peek(), Some(Token::LParen)) {
            self.advance();
            self.descend()?;
            let inner = self.parse_or()?;
            if !matches!(self.advance(), Some(Token::RParen)) {
                return Err(FilterError::Syntax("unclosed '(' in filter".into()));
            }
            self.ascend();
            return Ok(inner);
        }

        let field = match self.advance() {
            Some(Token::Ident(name)) => name.clone(),
            Some(Token::Quoted(lit)) => {
                return Err(FilterError::BareLiteralDisallowed(lit.clone()));
            }
            Some(other) => {
                return Err(FilterError::Syntax(format!(
                    "unexpected token {other:?} in filter"
                )));
            }
            None => return Err(FilterError::Syntax("unexpected end of filter".into())),
        };

        let Some(Token::Op(op)) = self.peek().cloned() else {
            return Err(FilterError::BareLiteralDisallowed(field));
        };
        self.advance();

        let raw_val = match self.advance() {
            Some(Token::Ident(s) | Token::Quoted(s)) => s.clone(),
            _ => {
                return Err(FilterError::Syntax(format!(
                    "expected comparison value after '{field}'"
                )));
            }
        };

        self.terms = self.terms.saturating_add(1);
        if self.terms > self.limits.max_terms {
            return Err(FilterError::TooManyTerms {
                max_terms: self.limits.max_terms,
            });
        }

        let Some(spec) = self.allowed.iter().find(|s| s.name == field) else {
            return Err(FilterError::UnknownField(field));
        };

        let typed = parse_typed_value(&field, spec.ty, op, &raw_val)?;
        Ok(FilterExpr::Compare {
            field,
            op,
            value: typed,
        })
    }
}

/// Parses an AIP-160 filter over `allowed` fields. A filter over `limits` is refused: by length
/// before it is tokenized, by nesting and comparisons while it is parsed.
pub fn parse_filter(
    raw: &str,
    allowed: &[FilterFieldSpec],
    limits: &FilterLimits,
) -> Result<Option<FilterExpr>, FilterError> {
    let max_chars = usize::try_from(limits.max_chars).unwrap_or(usize::MAX);
    if raw.chars().nth(max_chars).is_some() {
        return Err(FilterError::TooLong {
            max_chars: limits.max_chars,
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let tokens = tokenize(trimmed)?;
    if tokens.is_empty() {
        return Ok(None);
    }
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        terms: 0,
        depth: 0,
        limits,
        allowed,
    };
    let expr = parser.parse_or()?;
    if let Some(extra) = parser.peek() {
        return Err(FilterError::Syntax(format!(
            "unexpected trailing token {extra:?}"
        )));
    }
    Ok(Some(expr))
}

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
        _ => false,
    }
}

fn parse_typed_value(
    field: &str,
    ty: FilterFieldType,
    op: CompareOp,
    raw: &str,
) -> Result<FilterValue, FilterError> {
    match ty {
        FilterFieldType::Text => Ok(FilterValue::Text(raw.to_string())),
        FilterFieldType::Identifier => Ok(FilterValue::Identifier(raw.to_string())),
        FilterFieldType::Bool => {
            if !matches!(op, CompareOp::Eq | CompareOp::Ne | CompareOp::Has) {
                return Err(FilterError::TypeMismatch {
                    field: field.into(),
                    expected: "boolean equality",
                });
            }
            match raw.to_ascii_lowercase().as_str() {
                "true" => Ok(FilterValue::Bool(true)),
                "false" => Ok(FilterValue::Bool(false)),
                _ => Err(FilterError::TypeMismatch {
                    field: field.into(),
                    expected: "true or false",
                }),
            }
        }
        FilterFieldType::U64 => {
            raw.parse::<u64>()
                .map(FilterValue::U64)
                .map_err(|_| FilterError::TypeMismatch {
                    field: field.into(),
                    expected: "unsigned integer",
                })
        }
        FilterFieldType::Timestamp => raw
            .parse::<Timestamp>()
            .map(FilterValue::Timestamp)
            .map_err(|_| FilterError::TypeMismatch {
                field: field.into(),
                expected: "RFC 3339 timestamp",
            }),
        FilterFieldType::Enum(table) => {
            if !matches!(op, CompareOp::Eq | CompareOp::Ne | CompareOp::Has) {
                return Err(FilterError::TypeMismatch {
                    field: field.into(),
                    expected: "enum equality",
                });
            }
            table
                .resolve_filter_value(raw)
                .map(|entry| FilterValue::Enum(entry.number))
                .ok_or_else(|| FilterError::InvalidEnumValue {
                    field: field.into(),
                    value: raw.into(),
                    accepted: table.accepted_values_display(),
                })
        }
    }
}

fn tokenize(input: &str) -> Result<Vec<Token>, FilterError> {
    let chars: Vec<char> = input.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(ch) = chars.get(i).copied() {
        if ch.is_whitespace() {
            i = i.saturating_add(1);
            continue;
        }
        match ch {
            '(' => {
                out.push(Token::LParen);
                i = i.saturating_add(1);
            }
            ')' => {
                out.push(Token::RParen);
                i = i.saturating_add(1);
            }
            ':' => {
                out.push(Token::Op(CompareOp::Has));
                i = i.saturating_add(1);
            }
            '=' => {
                out.push(Token::Op(CompareOp::Eq));
                i = i.saturating_add(1);
            }
            '!' => {
                if chars.get(i.saturating_add(1)) == Some(&'=') {
                    out.push(Token::Op(CompareOp::Ne));
                    i = i.saturating_add(2);
                } else {
                    return Err(FilterError::Syntax("expected '!='".into()));
                }
            }
            '<' => {
                if chars.get(i.saturating_add(1)) == Some(&'=') {
                    out.push(Token::Op(CompareOp::Le));
                    i = i.saturating_add(2);
                } else {
                    out.push(Token::Op(CompareOp::Lt));
                    i = i.saturating_add(1);
                }
            }
            '>' => {
                if chars.get(i.saturating_add(1)) == Some(&'=') {
                    out.push(Token::Op(CompareOp::Ge));
                    i = i.saturating_add(2);
                } else {
                    out.push(Token::Op(CompareOp::Gt));
                    i = i.saturating_add(1);
                }
            }
            '-' => {
                out.push(Token::Minus);
                i = i.saturating_add(1);
            }
            '"' | '\'' => {
                let quote = ch;
                i = i.saturating_add(1);
                let mut val = String::new();
                let mut closed = false;
                while let Some(qch) = chars.get(i).copied() {
                    i = i.saturating_add(1);
                    if qch == '\\' {
                        if let Some(esc) = chars.get(i).copied() {
                            val.push(esc);
                            i = i.saturating_add(1);
                        } else {
                            return Err(FilterError::Syntax("dangling escape in string".into()));
                        }
                    } else if qch == quote {
                        closed = true;
                        break;
                    } else {
                        val.push(qch);
                    }
                }
                if !closed {
                    return Err(FilterError::Syntax("unterminated quoted string".into()));
                }
                out.push(Token::Quoted(val));
            }
            _ => {
                let mut ident = String::new();
                while let Some(ich) = chars.get(i).copied() {
                    if ich.is_whitespace() || matches!(ich, '(' | ')' | '=' | '!' | '<' | '>' | ':')
                    {
                        break;
                    }
                    ident.push(ich);
                    i = i.saturating_add(1);
                }
                match ident.as_str() {
                    "AND" => out.push(Token::And),
                    "OR" => out.push(Token::Or),
                    "NOT" => out.push(Token::Not),
                    _ => out.push(Token::Ident(ident)),
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
