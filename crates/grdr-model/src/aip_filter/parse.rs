// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_schema::limits::FilterLimits;
use jiff::Timestamp;

use super::{CompareOp, FilterError, FilterExpr, FilterFieldSpec, FilterFieldType, FilterValue};

const PRESENCE_OPERAND: &str = "*";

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

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    terms: u32,
    depth: u32,
    limits: &'a FilterLimits,
    allowed: &'a [FilterFieldSpec],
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

        let (raw_val, is_quoted) = match self.advance() {
            Some(Token::Ident(s)) => (s.clone(), false),
            Some(Token::Quoted(s)) => (s.clone(), true),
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

        let typed = parse_typed_value(&field, spec.ty, op, &raw_val, is_quoted)?;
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

fn parse_typed_value(
    field: &str,
    ty: FilterFieldType,
    op: CompareOp,
    raw: &str,
    is_quoted: bool,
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
        FilterFieldType::EnumSet(_) | FilterFieldType::TextSet
            if op == CompareOp::Has && !is_quoted && raw == PRESENCE_OPERAND =>
        {
            Ok(FilterValue::Present)
        }
        FilterFieldType::TextSet => {
            if !matches!(op, CompareOp::Eq | CompareOp::Ne | CompareOp::Has)
                || (op != CompareOp::Has && !is_quoted && raw == PRESENCE_OPERAND)
            {
                return Err(FilterError::TypeMismatch {
                    field: field.into(),
                    expected: "set membership or equality",
                });
            }
            Ok(FilterValue::Text(raw.to_string()))
        }
        FilterFieldType::Enum(table) | FilterFieldType::EnumSet(table) => {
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
