// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The block-style YAML subset the mapping files use: nested `key: value` maps by indentation,
//! `#` comments, and plain or quoted scalars. Lists and flow style are not part of the format.

use std::collections::BTreeMap;

use crate::ExportError;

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
    let root = parse_block(&lines, &mut position, 0)?;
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
    let Some((key, value)) = body.split_once(':') else {
        return Some(Err(malformed(body, "expected `key: value`")));
    };
    Some(Ok(Line {
        indent,
        key: unquote(key.trim()),
        value: value.trim().to_owned(),
    }))
}

fn parse_block(lines: &[Line], position: &mut usize, indent: usize) -> Result<Map, ExportError> {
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
            Some(child) if line.value.is_empty() && child.indent > indent => {
                Node::Map(parse_block(lines, position, child.indent)?)
            }
            _ => Node::Scalar(unquote(&line.value)),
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
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return line.get(..idx).unwrap_or(""),
            _ => {}
        }
    }
    line
}

fn unquote(raw: &str) -> String {
    ['"', '\'']
        .iter()
        .find_map(|quote| {
            raw.strip_prefix(*quote)
                .and_then(|inner| inner.strip_suffix(*quote))
        })
        .unwrap_or(raw)
        .to_owned()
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
    fn duplicate_keys_and_bad_indentation_are_rejected() {
        assert!(parse("a: 1\na: 2\n").is_err());
        assert!(parse("a: 1\n  b: 2\n").is_err());
        assert!(parse("just text\n").is_err());
    }
}
