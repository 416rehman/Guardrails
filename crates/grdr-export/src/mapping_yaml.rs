// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The block-style YAML subset the mapping files use: nested `key: value` maps by indentation,
//! `#` comments, and plain or quoted scalars. Lists and flow style are not part of the format.

use std::collections::BTreeMap;

use crate::ExportError;

const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Node {
    Scalar(String),
    Map(Map),
}

pub(crate) type Map = BTreeMap<String, Node>;

struct Line {
    indent: usize,
    key: String,
    value: String,
}

impl Node {
    pub(crate) fn as_map(&self) -> Option<&Map> {
        match self {
            Self::Map(map) => Some(map),
            Self::Scalar(_) => None,
        }
    }

    pub(crate) fn as_scalar(&self) -> Option<&str> {
        match self {
            Self::Scalar(text) => Some(text),
            Self::Map(_) => None,
        }
    }
}

pub(crate) fn parse(raw: &str) -> Result<Map, ExportError> {
    let lines = raw
        .lines()
        .filter_map(read_line)
        .collect::<Result<Vec<_>, _>>()?;
    let mut position = 0;
    let root = parse_block(&lines, &mut position, 0, 0)?;
    match lines.get(position) {
        None => Ok(root),
        Some(stray) => Err(malformed(&stray.key, "unexpected indentation")),
    }
}

fn read_line(raw_line: &str) -> Option<Result<Line, ExportError>> {
    let content = strip_comment(raw_line).trim_end();
    let body = content.trim_start();
    if body.is_empty() {
        return None;
    }
    let indent = content.len().saturating_sub(body.len());
    let (key_raw, value_raw) = match split_key_value(body) {
        Ok(pair) => pair,
        Err(err) => return Some(Err(err)),
    };
    let key = match unquote(key_raw.trim()) {
        Ok(k) => k,
        Err(err) => return Some(Err(err)),
    };
    Some(Ok(Line {
        indent,
        key,
        value: value_raw.trim().to_owned(),
    }))
}

fn split_key_value(body: &str) -> Result<(&str, &str), ExportError> {
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = body.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '\\' if in_double => {
                let _ = chars.next();
            }
            '\'' if !in_double => {
                if in_single && chars.peek().is_some_and(|(_, next)| *next == '\'') {
                    let _ = chars.next();
                } else {
                    in_single = !in_single;
                }
            }
            '"' if !in_single => in_double = !in_double,
            ':' if !in_single && !in_double => {
                let key = body.get(..idx).unwrap_or("");
                let rest = body.get(idx.saturating_add(1)..).unwrap_or("");
                return Ok((key, rest));
            }
            _ => {}
        }
    }
    Err(malformed(body, "expected `key: value`"))
}

fn parse_block(
    lines: &[Line],
    position: &mut usize,
    indent: usize,
    depth: usize,
) -> Result<Map, ExportError> {
    if depth > MAX_DEPTH {
        return Err(malformed("mapping", "nesting exceeds maximum depth"));
    }
    let mut map = Map::new();
    while let Some(line) = lines.get(*position) {
        if line.indent < indent {
            break;
        }
        if line.indent > indent {
            return Err(malformed(&line.key, "unexpected indentation"));
        }
        *position = position.saturating_add(1);
        let node = match lines.get(*position) {
            Some(child) if line.value.is_empty() && child.indent > indent => Node::Map(
                parse_block(lines, position, child.indent, depth.saturating_add(1))?,
            ),
            _ => Node::Scalar(unquote(&line.value)?),
        };
        if map.insert(line.key.clone(), node).is_some() {
            return Err(malformed(&line.key, "duplicate key"));
        }
    }
    Ok(map)
}

fn malformed(near: &str, reason: &str) -> ExportError {
    ExportError::Mapping(format!("mapping file near `{near}`: {reason}"))
}

fn strip_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = line.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '\\' if in_double => {
                let _ = chars.next();
            }
            '\'' if !in_double => {
                if in_single && chars.peek().is_some_and(|(_, next)| *next == '\'') {
                    let _ = chars.next();
                } else {
                    in_single = !in_single;
                }
            }
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return line.get(..idx).unwrap_or(""),
            _ => {}
        }
    }
    line
}

fn unquote(raw: &str) -> Result<String, ExportError> {
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return unescape_double(inner);
    }
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Ok(inner.replace("''", "'"));
    }
    Ok(raw.to_owned())
}

fn unescape_double(inner: &str) -> Result<String, ExportError> {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some(other) => {
                return Err(malformed(inner, &format!("unsupported escape `\\{other}`")));
            }
            None => return Err(malformed(inner, "trailing backslash in quoted value")),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_maps_comments_and_quotes_parse() {
        let tree = parse("a: 1  # note\nb:\n  c: \"x: y\"\n  d:\n    e: z\n").expect("parse");
        assert_eq!(tree["a"].as_scalar(), Some("1"));
        let b = tree["b"].as_map().expect("map");
        assert_eq!(b["c"].as_scalar(), Some("x: y"));
        assert_eq!(b["d"].as_map().expect("map")["e"].as_scalar(), Some("z"));
    }

    #[test]
    fn quoted_keys_with_colons_and_escaped_quotes_parse() {
        let tree = parse("\"a:b\": \"hi \\\"#\\\" world\" # trailing\n'it''s:k': 'v''1'\n")
            .expect("parse");
        assert_eq!(tree["a:b"].as_scalar(), Some("hi \"#\" world"));
        assert_eq!(tree["it's:k"].as_scalar(), Some("v'1"));
    }

    #[test]
    fn duplicate_keys_bad_indentation_and_deep_nesting_are_rejected() {
        assert!(parse("a: 1\na: 2\n").is_err());
        assert!(parse("a: 1\n  b: 2\n").is_err());
        assert!(parse("just text\n").is_err());
        let mut deep = String::new();
        for level in 0..=MAX_DEPTH.saturating_add(2) {
            deep.push_str(&"  ".repeat(level));
            deep.push_str(&format!("k{level}:\n"));
        }
        deep.push_str(&"  ".repeat(MAX_DEPTH.saturating_add(3)));
        deep.push_str("leaf: 1\n");
        assert!(parse(&deep).is_err());
    }
}
