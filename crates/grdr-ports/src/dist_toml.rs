// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Low-level strict TOML scalar and array readers shared by `dist.toml` and `support.toml` parsers.

use std::collections::BTreeMap;

use grdr_model::CodedError;

use crate::dist::cfg_err;

pub(crate) fn strip_comment(line: &str) -> &str {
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

pub(crate) fn parse_str(raw: &str, line_no: usize) -> Result<String, CodedError> {
    let t = raw.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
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
                        return Err(cfg_err(format!(
                            "dist.toml line {line_no}: unsupported escape `\\{other}`"
                        )));
                    }
                    None => {
                        return Err(cfg_err(format!(
                            "dist.toml line {line_no}: trailing backslash in string"
                        )));
                    }
                },
                '"' => {
                    return Err(cfg_err(format!(
                        "dist.toml line {line_no}: unescaped interior quote"
                    )));
                }
                other => out.push(other),
            }
        }
        return Ok(out);
    }
    if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\''))
        && !inner.contains('\'')
    {
        return Ok(inner.to_owned());
    }
    Err(cfg_err(format!(
        "dist.toml line {line_no}: expected quoted string"
    )))
}

pub(crate) fn parse_bool(raw: &str, line_no: usize) -> Result<bool, CodedError> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(cfg_err(format!("dist.toml line {line_no}: expected bool"))),
    }
}

pub(crate) fn parse_u32(raw: &str, line_no: usize) -> Result<u32, CodedError> {
    let t = raw.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(cfg_err(format!(
            "dist.toml line {line_no}: expected u32 integer"
        )));
    }
    t.parse::<u32>()
        .map_err(|_| cfg_err(format!("dist.toml line {line_no}: integer out of range")))
}

pub(crate) fn parse_str_array(raw: &str, line_no: usize) -> Result<Vec<String>, CodedError> {
    let t = raw.trim();
    let Some(inner) = t
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)
    else {
        return Err(cfg_err(format!(
            "dist.toml line {line_no}: expected string array"
        )));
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
                let part = inner.get(elem_start..idx).unwrap_or("").trim();
                if part.is_empty() {
                    return Err(cfg_err(format!(
                        "dist.toml line {line_no}: empty element in array"
                    )));
                }
                let parsed = parse_str(part, line_no)?;
                if parsed.trim().is_empty() {
                    return Err(cfg_err(format!(
                        "dist.toml line {line_no}: empty string element in array"
                    )));
                }
                out.push(parsed);
                elem_start = idx.saturating_add(1);
            }
            _ => {}
        }
    }
    let tail = inner.get(elem_start..).unwrap_or("").trim();
    if !tail.is_empty() {
        let parsed = parse_str(tail, line_no)?;
        if parsed.trim().is_empty() {
            return Err(cfg_err(format!(
                "dist.toml line {line_no}: empty string element in array"
            )));
        }
        out.push(parsed);
    }
    Ok(out)
}

pub(crate) fn parse_support_bus_map_strict(
    raw: &str,
) -> Result<BTreeMap<String, String>, CodedError> {
    let mut map = BTreeMap::new();
    let mut in_bus = false;
    let mut seen_bus = false;

    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx.saturating_add(1);
        let clean = strip_comment(line).trim();
        if clean.is_empty() {
            continue;
        }
        if clean.starts_with('[') {
            if !clean.ends_with(']') {
                return Err(cfg_err(format!(
                    "support.toml line {line_no}: malformed section header `{clean}`"
                )));
            }
            in_bus = clean == "[platform.bus]";
            if in_bus {
                if seen_bus {
                    return Err(cfg_err(
                        "support.toml contains duplicate [platform.bus] section",
                    ));
                }
                seen_bus = true;
            }
            continue;
        }
        if !in_bus {
            continue;
        }
        let Some((k, v)) = clean.split_once('=') else {
            return Err(cfg_err(format!(
                "support.toml [platform.bus] line {line_no}: expected key = value"
            )));
        };
        let key = k.trim();
        if key.is_empty() {
            return Err(cfg_err(format!(
                "support.toml [platform.bus] line {line_no}: empty key"
            )));
        }
        let parsed = parse_str(v, line_no)?;
        if parsed.trim().is_empty() {
            return Err(cfg_err(format!(
                "support.toml [platform.bus] line {line_no}: empty value for `{key}`"
            )));
        }
        if map.insert(key.to_owned(), parsed).is_some() {
            return Err(cfg_err(format!(
                "support.toml [platform.bus] line {line_no}: duplicate key `{key}`"
            )));
        }
    }
    if !seen_bus {
        return Err(cfg_err("support.toml missing [platform.bus] section"));
    }
    for req_profile in ["embedded", "ha", "distributed"] {
        if !map.contains_key(req_profile) {
            return Err(cfg_err(format!(
                "support.toml [platform.bus] missing `{req_profile}` adapter mapping"
            )));
        }
    }
    Ok(map)
}
