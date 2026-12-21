// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Observable and scope normalization helpers for rule suppressions and list tunables (`D-54`).

use grdr_model::SuppressionScope;

#[must_use]
pub fn normalize_observable(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let replaced = trimmed.replace('\\', "/");
    let (prefix, rest) = if let Some(tail) = replaced.strip_prefix("~/") {
        ("~/", tail)
    } else if replaced.starts_with('/') {
        ("/", replaced.trim_start_matches('/'))
    } else if let Some(drive) = replaced.get(..3)
        && let Some(tail) = replaced.get(3..)
        && drive
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
        && drive.as_bytes().get(1) == Some(&b':')
        && drive.as_bytes().get(2) == Some(&b'/')
    {
        (drive, tail)
    } else {
        ("", replaced.as_str())
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.last().is_some_and(|p| *p != "..") {
                parts.pop();
            } else if prefix.is_empty() {
                parts.push(seg);
            }
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return prefix.to_owned();
    }
    format!("{prefix}{}", parts.join("/"))
}

#[must_use]
pub fn normalize_scope(scope: &SuppressionScope) -> SuppressionScope {
    let clean = |v: &Option<String>, is_obs: bool| -> Option<String> {
        let s = v.as_deref()?.trim();
        if s.is_empty() {
            return None;
        }
        if is_obs {
            let norm = normalize_observable(s);
            if norm.is_empty() { None } else { Some(norm) }
        } else {
            Some(s.to_owned())
        }
    };
    SuppressionScope {
        observable: clean(&scope.observable, true),
        agent_type: clean(&scope.agent_type, false),
        group_id: clean(&scope.group_id, false),
        device_id: clean(&scope.device_id, false),
    }
}

fn strip_home_prefix(path: &str) -> Option<&str> {
    for prefix in ["/home/", "/Users/"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            let (user, tail) = rest.split_once('/')?;
            if !user.is_empty() && !tail.is_empty() {
                return Some(tail);
            }
        }
    }
    if let Some(tail) = path.strip_prefix("/root/")
        && !tail.is_empty()
    {
        return Some(tail);
    }
    let bytes = path.as_bytes();
    if bytes.len() > 10
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && path
            .get(2..9)
            .is_some_and(|seg| seg.eq_ignore_ascii_case("/Users/"))
    {
        let rest = path.get(9..)?;
        let (user, tail) = rest.split_once('/')?;
        if !user.is_empty() && !tail.is_empty() {
            return Some(tail);
        }
    }
    None
}

/// True when a `~/`-relative path contains `..` segments that escape above the home directory.
#[must_use]
pub fn has_home_escape(raw: &str) -> bool {
    let replaced = raw.trim().replace('\\', "/");
    let Some(tail) = replaced.strip_prefix("~/") else {
        return false;
    };
    let mut depth: usize = 0;
    for seg in tail.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let Some(next) = depth.checked_sub(1) else {
                return true;
            };
            depth = next;
        } else {
            depth = depth.saturating_add(1);
        }
    }
    false
}

#[must_use]
pub fn observable_matches(scope_observable: &str, event_observable: &str) -> bool {
    if has_home_escape(scope_observable) || has_home_escape(event_observable) {
        return false;
    }
    let scope_norm = normalize_observable(scope_observable);
    let event_norm = normalize_observable(event_observable);
    if scope_norm.is_empty() || event_norm.is_empty() {
        return false;
    }
    if scope_norm == event_norm {
        return true;
    }
    if let Some(suffix) = scope_norm.strip_prefix("~/")
        && !suffix.is_empty()
        && let Some(event_tail) = strip_home_prefix(&event_norm)
    {
        return event_tail == suffix;
    }
    false
}
