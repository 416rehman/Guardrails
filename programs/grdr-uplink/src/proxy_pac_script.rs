// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Brace-scoped safe `FindProxyForURL` script evaluator (`D-16`, `D-22`).

use std::net::IpAddr;

use crate::error::UplinkError;
use crate::proxy_pac::parse_pac_directive_list;
use crate::proxy_resolver::{ProxyAuthHeader, ResolvedProxy};

const MAX_PAC_BLOCK_DEPTH: usize = 16;

pub(crate) fn evaluate_pac_script_subset(
    script: &str,
    target_host: &str,
    auth: ProxyAuthHeader,
) -> Result<ResolvedProxy, UplinkError> {
    let body = extract_find_proxy_body(script)?;
    let directive =
        eval_pac_block(body, target_host, 0)?.ok_or_else(|| UplinkError::InvalidEndpoint {
            detail: "PAC script produced no return directive".to_string(),
        })?;
    parse_pac_directive_list(&directive, auth)
}

fn extract_find_proxy_body(script: &str) -> Result<&str, UplinkError> {
    let sig_idx = script
        .find("FindProxyForURL")
        .ok_or_else(|| UplinkError::InvalidEndpoint {
            detail: "PAC script missing FindProxyForURL entry point".to_string(),
        })?;
    let tail = script.get(sig_idx..).unwrap_or("");
    let open_brace = tail.find('{').ok_or_else(|| UplinkError::InvalidEndpoint {
        detail: "PAC FindProxyForURL missing body block".to_string(),
    })?;
    let (body, _) = split_delimited_group(tail.get(open_brace..).unwrap_or(""), b'{', b'}')?;
    Ok(body)
}

fn eval_pac_block(
    mut rem: &str,
    target_host: &str,
    depth: usize,
) -> Result<Option<String>, UplinkError> {
    if depth > MAX_PAC_BLOCK_DEPTH {
        return Err(UplinkError::InvalidEndpoint {
            detail: "PAC control flow exceeds maximum nesting depth".to_string(),
        });
    }
    loop {
        rem = skip_ws_and_comments(rem);
        if rem.is_empty() {
            return Ok(None);
        }
        if rem.starts_with('{') {
            let (inner, after) = split_delimited_group(rem, b'{', b'}')?;
            if let Some(dir) = eval_pac_block(inner, target_host, depth.saturating_add(1))? {
                return Ok(Some(dir));
            }
            rem = after;
            continue;
        }
        if let Some(after_if) = strip_keyword_prefix(rem, "if") {
            let cond_src = skip_ws_and_comments(after_if);
            let (cond_inner, after_cond) = split_delimited_group(cond_src, b'(', b')')?;
            let (then_code, after_then) =
                split_pac_branch(skip_ws_and_comments(after_cond), depth.saturating_add(1))?;
            let after_then_ws = skip_ws_and_comments(after_then);
            let (else_opt, rest) = if let Some(after_else) =
                strip_keyword_prefix(after_then_ws, "else")
            {
                let (else_code, after_else_branch) =
                    split_pac_branch(skip_ws_and_comments(after_else), depth.saturating_add(1))?;
                (Some(else_code), after_else_branch)
            } else {
                (None, after_then)
            };

            if eval_pac_condition(cond_inner.trim(), target_host) {
                if let Some(dir) = eval_pac_block(then_code, target_host, depth.saturating_add(1))?
                {
                    return Ok(Some(dir));
                }
            } else if let Some(else_code) = else_opt
                && let Some(dir) = eval_pac_block(else_code, target_host, depth.saturating_add(1))?
            {
                return Ok(Some(dir));
            }
            rem = rest;
            continue;
        }
        if let Some(after_ret) = strip_keyword_prefix(rem, "return") {
            let (stmt, _) = split_single_stmt(after_ret);
            if let Some(directive) = extract_pac_return_literal(stmt) {
                return Ok(Some(directive.to_string()));
            }
            return Err(UplinkError::InvalidEndpoint {
                detail: "PAC return statement must yield a quoted directive string".to_string(),
            });
        }
        let (_, after) = split_single_stmt(rem);
        rem = after;
    }
}

fn split_pac_branch(src: &str, depth: usize) -> Result<(&str, &str), UplinkError> {
    if depth > MAX_PAC_BLOCK_DEPTH {
        return Err(UplinkError::InvalidEndpoint {
            detail: "PAC branch nesting exceeds limit".to_string(),
        });
    }
    let s = skip_ws_and_comments(src);
    if s.starts_with('{') {
        return split_delimited_group(s, b'{', b'}');
    }
    if let Some(after_if) = strip_keyword_prefix(s, "if") {
        let (_, after_cond) = split_delimited_group(skip_ws_and_comments(after_if), b'(', b')')?;
        let (_, after_then) =
            split_pac_branch(skip_ws_and_comments(after_cond), depth.saturating_add(1))?;
        let after_then_ws = skip_ws_and_comments(after_then);
        let tail = if let Some(after_else) = strip_keyword_prefix(after_then_ws, "else") {
            let (_, after_else_branch) =
                split_pac_branch(skip_ws_and_comments(after_else), depth.saturating_add(1))?;
            after_else_branch
        } else {
            after_then
        };
        let branch_len = s.len().saturating_sub(tail.len());
        return Ok((s.get(..branch_len).unwrap_or(""), tail));
    }
    Ok(split_single_stmt(s))
}

fn split_delimited_group(src: &str, open: u8, close: u8) -> Result<(&str, &str), UplinkError> {
    let bytes = src.as_bytes();
    if bytes.first().copied() != Some(open) {
        return Err(UplinkError::InvalidEndpoint {
            detail: "malformed PAC block or condition delimiter".to_string(),
        });
    }
    let (mut depth, mut idx) = (0usize, 0usize);
    while let Some(&b) = bytes.get(idx) {
        if b == b'"' || b == b'\'' {
            idx = advance_quoted(bytes, idx, b);
            continue;
        }
        if b == b'/' && bytes.get(idx.saturating_add(1)).copied() == Some(b'/') {
            idx = bytes
                .get(idx.saturating_add(2)..)
                .and_then(|s| s.iter().position(|&c| c == b'\n'))
                .map_or(bytes.len(), |n| idx.saturating_add(3).saturating_add(n));
            continue;
        }
        if b == b'/' && bytes.get(idx.saturating_add(1)).copied() == Some(b'*') {
            let end_c = src
                .get(idx.saturating_add(2)..)
                .and_then(|s| s.find("*/"))
                .ok_or_else(|| UplinkError::InvalidEndpoint {
                    detail: "unterminated comment in PAC script".to_string(),
                })?;
            idx = idx.saturating_add(4).saturating_add(end_c);
            continue;
        }
        if b == open {
            depth = depth.saturating_add(1);
        } else if b == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Ok((
                    src.get(1..idx).unwrap_or(""),
                    src.get(idx.saturating_add(1)..).unwrap_or(""),
                ));
            }
        }
        idx = idx.saturating_add(1);
    }
    Err(UplinkError::InvalidEndpoint {
        detail: "unbalanced PAC delimiter".to_string(),
    })
}

fn split_single_stmt(src: &str) -> (&str, &str) {
    let bytes = src.as_bytes();
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
        if b == b'"' || b == b'\'' {
            idx = advance_quoted(bytes, idx, b);
        } else if b == b';' || b == b'\n' {
            return (
                src.get(..idx).unwrap_or(""),
                src.get(idx.saturating_add(1)..).unwrap_or(""),
            );
        } else {
            idx = idx.saturating_add(1);
        }
    }
    (src, "")
}

fn advance_quoted(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut idx = start.saturating_add(1);
    while let Some(&b) = bytes.get(idx) {
        if b == b'\\' {
            idx = idx.saturating_add(2);
        } else if b == quote {
            return idx.saturating_add(1);
        } else {
            idx = idx.saturating_add(1);
        }
    }
    bytes.len()
}

fn skip_ws_and_comments(mut src: &str) -> &str {
    loop {
        src = src.trim_start();
        if let Some(after) = src.strip_prefix("//") {
            src = after
                .find('\n')
                .map_or("", |n| after.get(n.saturating_add(1)..).unwrap_or(""));
            continue;
        }
        if let Some(after) = src.strip_prefix("/*") {
            src = after
                .find("*/")
                .map_or("", |n| after.get(n.saturating_add(2)..).unwrap_or(""));
            continue;
        }
        return src;
    }
}

fn strip_keyword_prefix<'a>(src: &'a str, kw: &str) -> Option<&'a str> {
    let rest = src.strip_prefix(kw)?;
    match rest.as_bytes().first().copied() {
        None => Some(rest),
        Some(b) if b.is_ascii_alphanumeric() || b == b'_' => None,
        Some(_) => Some(rest),
    }
}

fn extract_pac_return_literal(stmt: &str) -> Option<&str> {
    let trimmed = stmt.trim().strip_suffix(';').unwrap_or(stmt.trim()).trim();
    trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
}

fn eval_pac_condition(cond: &str, host: &str) -> bool {
    let Some((fn_name, arg_str)) = cond.split_once('(') else {
        return false;
    };
    let args: Vec<&str> = arg_str
        .trim()
        .trim_end_matches(')')
        .split(',')
        .map(|a| a.trim().trim_matches(['"', '\'']))
        .collect();
    match fn_name.trim() {
        "isPlainHostName" => !host.contains('.'),
        "dnsDomainIs" => args.get(1).is_some_and(|domain| {
            let dom_lc = domain.trim_start_matches('.').to_ascii_lowercase();
            let host_lc = host.to_ascii_lowercase();
            host_lc == dom_lc || host_lc.ends_with(&format!(".{dom_lc}"))
        }),
        "shExpMatch" => args
            .get(1)
            .is_some_and(|pattern| glob_match_ascii(pattern, host)),
        "isInNet" => {
            if let (Some(net_str), Some(mask_str), Ok(IpAddr::V4(ip))) =
                (args.get(1), args.get(2), host.parse::<IpAddr>())
                && let (Ok(net_ip), Ok(mask_ip)) = (
                    net_str.parse::<std::net::Ipv4Addr>(),
                    mask_str.parse::<std::net::Ipv4Addr>(),
                )
            {
                return (u32::from(ip) & u32::from(mask_ip))
                    == (u32::from(net_ip) & u32::from(mask_ip));
            }
            false
        }
        _ => false,
    }
}

fn glob_match_ascii(pattern: &str, text: &str) -> bool {
    let p: Vec<u8> = pattern.to_ascii_lowercase().into_bytes();
    let t: Vec<u8> = text.to_ascii_lowercase().into_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        let pb = p.get(pi).copied();
        let tb = t.get(ti).copied();
        if pb == Some(b'?') || pb == tb {
            pi = pi.saturating_add(1);
            ti = ti.saturating_add(1);
        } else if pb == Some(b'*') {
            star_pi = Some(pi);
            pi = pi.saturating_add(1);
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp.saturating_add(1);
            star_ti = star_ti.saturating_add(1);
            ti = star_ti;
        } else {
            return false;
        }
    }
    while p.get(pi).copied() == Some(b'*') {
        pi = pi.saturating_add(1);
    }
    pi == p.len()
}
