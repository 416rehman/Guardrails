// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Scalar and array values of the support contract's TOML subset.

use crate::codes::CompatError;

pub(crate) fn parse_err(line_no: usize, detail: &str) -> CompatError {
    CompatError::InvalidSupportContract(format!("line {line_no}: {detail}"))
}

pub(crate) fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return line.get(..idx).unwrap_or(line),
            _ => {}
        }
    }
    line
}

pub(crate) fn array_brackets_balanced(val: &str) -> bool {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut depth: usize = 0;
    for ch in val.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '[' if !in_double && !in_single => depth = depth.saturating_add(1),
            ']' if !in_double && !in_single => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    !in_double && !in_single && depth == 0
}

pub(crate) fn parse_str(raw: &str, line_no: usize) -> Result<String, CompatError> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        return Err(parse_err(
                            line_no,
                            &format!("unsupported escape `\\{other}`"),
                        ));
                    }
                    None => return Err(parse_err(line_no, "trailing backslash in string")),
                },
                '"' => return Err(parse_err(line_no, "unescaped interior quote")),
                other => out.push(other),
            }
        }
        return Ok(out);
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        && !inner.contains('\'')
    {
        return Ok(inner.to_owned());
    }
    Err(parse_err(line_no, "expected quoted string"))
}

pub(crate) fn parse_u32(raw: &str, line_no: usize) -> Result<u32, CompatError> {
    let t = raw.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(parse_err(line_no, "expected unsigned u32 integer"));
    }
    t.parse::<u32>()
        .map_err(|_| parse_err(line_no, "integer out of range"))
}

pub(crate) fn parse_bool(raw: &str, line_no: usize) -> Result<bool, CompatError> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(parse_err(line_no, "expected boolean")),
    }
}

pub(crate) fn parse_str_array(raw: &str, line_no: usize) -> Result<Vec<String>, CompatError> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)
    else {
        return Err(parse_err(line_no, "expected string array"));
    };
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut elem_start: usize = 0;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            ',' if !in_double && !in_single => {
                let piece = inner.get(elem_start..idx).unwrap_or("").trim();
                if piece.is_empty() {
                    return Err(parse_err(line_no, "empty element in array"));
                }
                out.push(parse_str(piece, line_no)?);
                elem_start = idx.saturating_add(1);
            }
            _ => {}
        }
    }
    let tail = inner.get(elem_start..).unwrap_or("").trim();
    if !tail.is_empty() {
        out.push(parse_str(tail, line_no)?);
    }
    Ok(out)
}
