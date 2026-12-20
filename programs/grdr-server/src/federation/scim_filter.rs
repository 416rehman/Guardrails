// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_schema::scim::ScimContract;

use super::scim_protocol::{ScimError, scim_contract};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScimFilterOp {
    Eq,
    Co,
    Sw,
    Pr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimFilterPredicate {
    pub attr: String,
    pub case_exact: bool,
    pub op: ScimFilterOp,
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScimFilterExpr {
    Predicate(ScimFilterPredicate),
    And(Box<ScimFilterExpr>, Box<ScimFilterExpr>),
}

pub trait ScimFilterTarget {
    fn scim_filter_attr(&self, canonical_name: &str) -> Option<&str>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    StringLit(String),
    LParen,
    RParen,
}

struct Parser<'a> {
    contract: &'a ScimContract,
    resource_type: &'a str,
    tokens: &'a [Token],
    pos: usize,
    terms: usize,
}

impl<'a> Parser<'a> {
    fn parse_and(&mut self, depth: usize) -> Result<ScimFilterExpr, ScimError> {
        if depth > self.contract.protocol.max_filter_depth {
            return Err(ScimError::invalid_filter(
                "SCIM filter nesting exceeds maximum depth",
            ));
        }
        let mut expr = self.parse_primary(depth)?;
        while matches!(self.peek(), Some(Token::Word(w)) if self.is_supported_logical(w)) {
            self.pos = self.pos.saturating_add(1);
            let rhs = self.parse_primary(depth)?;
            expr = ScimFilterExpr::And(Box::new(expr), Box::new(rhs));
        }
        Ok(expr)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<ScimFilterExpr, ScimError> {
        match self.next_token() {
            Some(Token::LParen) => {
                let inner = self.parse_and(depth.saturating_add(1))?;
                match self.next_token() {
                    Some(Token::RParen) => Ok(inner),
                    _ => Err(ScimError::invalid_filter(
                        "missing closing parenthesis or unsupported operator in SCIM filter",
                    )),
                }
            }
            Some(Token::Word(raw_attr)) => {
                let next_term = self.terms.saturating_add(1);
                if next_term > self.contract.protocol.max_filter_terms {
                    return Err(ScimError::invalid_filter(
                        "SCIM filter exceeds maximum predicate count",
                    ));
                }
                self.terms = next_term;
                let resolved = self
                    .contract
                    .resolve_filterable_attribute(self.resource_type, raw_attr)
                    .ok_or_else(|| {
                        ScimError::invalid_filter(format!(
                            "attribute `{raw_attr}` is not filterable for {}",
                            self.resource_type
                        ))
                    })?;
                let op_word = match self.next_token() {
                    Some(Token::Word(w)) => w,
                    _ => {
                        return Err(ScimError::invalid_filter(format!(
                            "expected filter operator after `{raw_attr}`"
                        )));
                    }
                };
                let op = self.parse_op(op_word)?;
                let value = if op == ScimFilterOp::Pr {
                    None
                } else {
                    match self.next_token() {
                        Some(Token::StringLit(val)) => Some(val.clone()),
                        _ => {
                            return Err(ScimError::invalid_filter(format!(
                                "operator `{op_word}` requires a quoted string literal"
                            )));
                        }
                    }
                };
                Ok(ScimFilterExpr::Predicate(ScimFilterPredicate {
                    attr: resolved.canonical_name.to_owned(),
                    case_exact: resolved.case_exact,
                    op,
                    value,
                }))
            }
            _ => Err(ScimError::invalid_filter("invalid SCIM filter expression")),
        }
    }

    fn is_supported_logical(&self, word: &str) -> bool {
        self.contract
            .protocol
            .supported_logical_ops
            .iter()
            .any(|op| op.eq_ignore_ascii_case(word))
            && word.eq_ignore_ascii_case("and")
    }

    fn parse_op(&self, raw: &str) -> Result<ScimFilterOp, ScimError> {
        let supported = self
            .contract
            .protocol
            .supported_filter_ops
            .iter()
            .any(|op| op.eq_ignore_ascii_case(raw));
        if !supported {
            return Err(ScimError::invalid_filter(format!(
                "unsupported SCIM filter operator `{raw}`"
            )));
        }
        if raw.eq_ignore_ascii_case("eq") {
            Ok(ScimFilterOp::Eq)
        } else if raw.eq_ignore_ascii_case("co") {
            Ok(ScimFilterOp::Co)
        } else if raw.eq_ignore_ascii_case("sw") {
            Ok(ScimFilterOp::Sw)
        } else if raw.eq_ignore_ascii_case("pr") {
            Ok(ScimFilterOp::Pr)
        } else {
            Err(ScimError::invalid_filter(format!(
                "unsupported SCIM filter operator `{raw}`"
            )))
        }
    }

    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn next_token(&mut self) -> Option<&'a Token> {
        let tok = self.tokens.get(self.pos)?;
        self.pos = self.pos.saturating_add(1);
        Some(tok)
    }
}

pub fn parse_scim_filter(resource_type: &str, raw: &str) -> Result<ScimFilterExpr, ScimError> {
    let contract = scim_contract()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ScimError::invalid_filter("SCIM filter cannot be empty"));
    }
    if trimmed.len() > contract.protocol.max_filter_length {
        return Err(ScimError::invalid_filter(format!(
            "SCIM filter exceeds {} bytes",
            contract.protocol.max_filter_length
        )));
    }
    let tokens = tokenize(trimmed)?;
    let mut parser = Parser {
        contract,
        resource_type,
        tokens: &tokens,
        pos: 0,
        terms: 0,
    };
    let expr = parser.parse_and(1)?;
    if parser.pos != parser.tokens.len() {
        return Err(ScimError::invalid_filter(
            "unexpected trailing token or unsupported logical operator in SCIM filter",
        ));
    }
    Ok(expr)
}

pub fn matches_scim_filter<T: ScimFilterTarget>(expr: &ScimFilterExpr, target: &T) -> bool {
    match expr {
        ScimFilterExpr::Predicate(pred) => {
            let actual = target.scim_filter_attr(&pred.attr);
            eval_predicate(pred, actual)
        }
        ScimFilterExpr::And(lhs, rhs) => {
            matches_scim_filter(lhs, target) && matches_scim_filter(rhs, target)
        }
    }
}

fn eval_predicate(pred: &ScimFilterPredicate, actual: Option<&str>) -> bool {
    let Some(actual) = actual else {
        return false;
    };
    if pred.op == ScimFilterOp::Pr {
        return !actual.is_empty();
    }
    let Some(expected) = pred.value.as_deref() else {
        return false;
    };
    if pred.case_exact {
        match pred.op {
            ScimFilterOp::Eq => actual == expected,
            ScimFilterOp::Co => actual.contains(expected),
            ScimFilterOp::Sw => actual.starts_with(expected),
            ScimFilterOp::Pr => !actual.is_empty(),
        }
    } else {
        let actual_lc = actual.to_lowercase();
        let expected_lc = expected.to_lowercase();
        match pred.op {
            ScimFilterOp::Eq => actual_lc == expected_lc,
            ScimFilterOp::Co => actual_lc.contains(&expected_lc),
            ScimFilterOp::Sw => actual_lc.starts_with(&expected_lc),
            ScimFilterOp::Pr => !actual.is_empty(),
        }
    }
}

fn tokenize(input: &str) -> Result<Vec<Token>, ScimError> {
    let mut tokens = Vec::new();
    let mut chars = input.char_indices().peekable();
    while let Some(&(idx, ch)) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
        } else if ch == '(' {
            tokens.push(Token::LParen);
            chars.next();
        } else if ch == ')' {
            tokens.push(Token::RParen);
            chars.next();
        } else if ch == '[' || ch == ']' {
            return Err(ScimError::invalid_filter(
                "valuePath bracket filters are not supported on resource queries",
            ));
        } else if ch == '"' {
            let (lit, next_end) = scan_json_string(input, idx)?;
            tokens.push(Token::StringLit(lit));
            while let Some(&(pos, _)) = chars.peek() {
                if pos <= next_end {
                    chars.next();
                } else {
                    break;
                }
            }
        } else {
            let start = idx;
            let mut end = idx;
            while let Some(&(pos, c)) = chars.peek() {
                if c.is_ascii_whitespace() || matches!(c, '(' | ')' | '"' | '[' | ']') {
                    break;
                }
                end = pos.saturating_add(c.len_utf8());
                chars.next();
            }
            let word = input
                .get(start..end)
                .ok_or_else(|| ScimError::invalid_filter("invalid SCIM filter token"))?;
            tokens.push(Token::Word(word.to_owned()));
        }
    }
    Ok(tokens)
}

fn scan_json_string(input: &str, start_byte: usize) -> Result<(String, usize), ScimError> {
    let rest = input
        .get(start_byte..)
        .ok_or_else(|| ScimError::invalid_filter("unterminated string literal in filter"))?;
    let mut escaped = false;
    for (offset, ch) in rest.char_indices().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            let slice = rest
                .get(..=offset)
                .ok_or_else(|| ScimError::invalid_filter("invalid string literal"))?;
            let decoded: String = serde_json::from_str(slice)
                .map_err(|_| ScimError::invalid_filter("invalid escaped string in filter"))?;
            return Ok((decoded, start_byte.saturating_add(offset)));
        }
    }
    Err(ScimError::invalid_filter(
        "unterminated string literal in SCIM filter",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestUser {
        user_name: String,
        external_id: Option<String>,
        display_name: Option<String>,
    }

    impl ScimFilterTarget for TestUser {
        fn scim_filter_attr(&self, canonical_name: &str) -> Option<&str> {
            match canonical_name {
                "userName" => Some(self.user_name.as_str()),
                "externalId" => self.external_id.as_deref(),
                "displayName" => self.display_name.as_deref(),
                _ => None,
            }
        }
    }

    #[test]
    fn supports_eq_co_sw_pr_and_rejects_or_and_unknown_attrs() {
        let user = TestUser {
            user_name: "Alice.Smith@Acme.Example".into(),
            external_id: Some("ExT-42".into()),
            display_name: Some("Alice Smith".into()),
        };

        let eq =
            parse_scim_filter("User", r#"userName eq "alice.smith@acme.example""#).expect("eq");
        assert!(matches_scim_filter(&eq, &user));

        let co = parse_scim_filter("User", r#"displayName co "smith""#).expect("co");
        assert!(matches_scim_filter(&co, &user));

        let sw = parse_scim_filter("User", r#"userName sw "alice""#).expect("sw");
        assert!(matches_scim_filter(&sw, &user));

        let pr_and = parse_scim_filter("User", r#"(externalId pr) and (externalId eq "ExT-42")"#)
            .expect("and");
        assert!(matches_scim_filter(&pr_and, &user));

        let wrong_case_ext =
            parse_scim_filter("User", r#"externalId eq "ext-42""#).expect("case-exact");
        assert!(!matches_scim_filter(&wrong_case_ext, &user));

        assert!(parse_scim_filter("User", r#"userName eq "a" or userName eq "b""#).is_err());
        assert!(parse_scim_filter("User", r#"emails.value eq "a@b.c""#).is_err());
        assert!(parse_scim_filter("User", r#"userName ne "a""#).is_err());
        assert!(parse_scim_filter("User", r#"userName pr "extra""#).is_err());
        assert!(parse_scim_filter("Group", r#"userName eq "a""#).is_err());
    }
}
