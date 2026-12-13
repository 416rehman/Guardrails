// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Pure path/command normalization and Cedar stub checks for the reference evaluator.

use grdr_model::{ActionAttempt, ActionClass, CommandParseStatus};

use crate::list_yaml::default_ref_signal_lists;

pub(crate) struct TargetSignals {
    pub(crate) command_status: CommandParseStatus,
    pub(crate) risk_score: u32,
    pub(crate) sensitive_credential: bool,
    pub(crate) external_network: bool,
}

struct RefNormalizedCommand {
    status: CommandParseStatus,
    canonical_text: String,
}

pub(crate) fn analyze_attempt_signals(attempt: &ActionAttempt) -> TargetSignals {
    let Ok(lists) = default_ref_signal_lists() else {
        return TargetSignals {
            command_status: CommandParseStatus::Malformed,
            risk_score: 100,
            sensitive_credential: true,
            external_network: true,
        };
    };
    let raw_lower = attempt.target.replace('\\', "/").to_ascii_lowercase();
    let (normalized_target, command_status) =
        normalize_target_for_match(attempt.action_class, &attempt.target);
    let norm_lower = normalized_target.to_ascii_lowercase();
    let mut risk_score: u32 = 10;

    if command_status == CommandParseStatus::Malformed {
        risk_score = risk_score.saturating_add(75);
    } else if command_status == CommandParseStatus::Unresolved {
        risk_score = risk_score.saturating_add(55);
    }

    let hit = |needles: &[String], matcher: fn(&str, &str) -> bool| {
        matches_either(&raw_lower, &norm_lower, needles, matcher)
    };
    if hit(
        &lists.agent_control_risk_patterns,
        grdr_fastpath::contains_segment_icase,
    ) || matches_either(
        &attempt.target,
        &norm_lower,
        &lists.agent_control_segments,
        grdr_fastpath::contains_segment_icase,
    ) {
        risk_score = risk_score.saturating_add(70);
    }
    let sensitive_credential = hit(
        &lists.credential_risk_patterns,
        grdr_fastpath::contains_path_pattern,
    );
    if sensitive_credential {
        risk_score = risk_score.saturating_add(65);
    }
    if hit(
        &lists.hook_bypass_risk_patterns,
        grdr_fastpath::contains_norm_icase,
    ) {
        risk_score = risk_score.saturating_add(75);
    }
    if hit(
        &lists.destructive_risk_patterns,
        grdr_fastpath::contains_norm_icase,
    ) || attempt.action_class == ActionClass::FileDelete
    {
        risk_score = risk_score.saturating_add(45);
    }
    if hit(
        &lists.privilege_escalation_patterns,
        grdr_fastpath::contains_norm_icase,
    ) || attempt.action_class == ActionClass::Elevate
    {
        risk_score = risk_score.saturating_add(50);
    }
    let external_network = hit(
        &lists.external_network_risk_patterns,
        grdr_fastpath::contains_norm_icase,
    ) || matches!(
        attempt.action_class,
        ActionClass::NetRequest | ActionClass::NetConnect | ActionClass::DataFlow
    );
    if external_network {
        risk_score = risk_score.saturating_add(30);
    }

    TargetSignals {
        command_status,
        risk_score: risk_score.min(100),
        sensitive_credential,
        external_network,
    }
}

pub(crate) fn normalize_target_for_match(
    action_class: ActionClass,
    target: &str,
) -> (String, CommandParseStatus) {
    match action_class {
        ActionClass::FileRead
        | ActionClass::FileWrite
        | ActionClass::FileDelete
        | ActionClass::ConfigChange => {
            (canonicalize_path_ref(target), CommandParseStatus::Resolved)
        }
        ActionClass::Exec | ActionClass::Elevate => {
            let cmd = normalize_command_ref(target);
            (cmd.canonical_text, cmd.status)
        }
        _ => (
            target.trim().replace('\\', "/").to_ascii_lowercase(),
            CommandParseStatus::Resolved,
        ),
    }
}

fn matches_either(
    raw: &str,
    normalized: &str,
    needles: &[String],
    matcher: fn(&str, &str) -> bool,
) -> bool {
    needles
        .iter()
        .any(|needle| matcher(raw, needle.as_str()) || matcher(normalized, needle.as_str()))
}

fn canonicalize_path_ref(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .strip_prefix("file:///")
        .map(|rest| format!("/{rest}"))
        .or_else(|| {
            trimmed
                .strip_prefix("file://")
                .map(|rest| rest.trim().to_string())
        })
        .unwrap_or_else(|| trimmed.to_string());
    let slashed = without_scheme.replace('\\', "/");
    let (mut prefix, rest) = extract_path_root_ref(&slashed);

    let mut stack: Vec<&str> = Vec::new();
    let preserve_underflow = prefix.is_empty()
        || prefix.starts_with('~')
        || prefix.starts_with("//")
        || (prefix.len() == 2 && prefix.ends_with(':'));
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !stack.is_empty() && stack.last() != Some(&"..") {
                    let _ = stack.pop();
                } else if preserve_underflow {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    let head = resolve_boundary_segments_ref(&mut prefix, &mut stack);
    let slice = stack.get(head..).unwrap_or(&[]);

    if prefix.is_empty() && slice.is_empty() {
        return ".".into();
    }
    let joined = slice.join("/");
    if prefix.is_empty() {
        let final_joined = joined.trim();
        if final_joined.is_empty() {
            ".".into()
        } else {
            final_joined.to_string()
        }
    } else {
        let final_joined = joined.trim_end();
        if final_joined.is_empty() {
            prefix
        } else {
            format!("{prefix}{final_joined}")
        }
    }
}

fn resolve_boundary_segments_ref(prefix: &mut String, stack: &mut Vec<&str>) -> usize {
    let mut head: usize = 0;
    loop {
        let mut changed = false;
        while stack.len() > head {
            let Some(tail) = stack.last().copied() else {
                break;
            };
            let trimmed_tail = if prefix.is_empty() && stack.len().saturating_sub(head) == 1 {
                tail.trim()
            } else {
                tail.trim_end()
            };
            match trimmed_tail {
                "" | "." => {
                    let _ = stack.pop();
                    changed = true;
                }
                ".." => {
                    let prior = stack.len().saturating_sub(head);
                    if prior >= 2 && stack.get(stack.len().saturating_sub(2)) != Some(&"..") {
                        let _ = stack.pop();
                        let _ = stack.pop();
                        changed = true;
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
        if prefix.is_empty()
            && let Some(first) = stack.get(head).copied()
        {
            match first.trim_start() {
                "" => {
                    *prefix = "/".into();
                    head = head.saturating_add(1);
                    changed = true;
                }
                "." => {
                    head = head.saturating_add(1);
                    changed = true;
                }
                _ => {}
            }
        }
        if !changed {
            break;
        }
    }
    head
}

fn extract_path_root_ref(slashed: &str) -> (String, &str) {
    if let Some((root, rest)) = grdr_fastpath::split_uri_scheme_root(slashed) {
        return (root.to_owned(), rest);
    }
    if let Some(rest) = slashed.strip_prefix("~/") {
        return ("~/".into(), rest);
    }
    if let Some(rest) = slashed.strip_prefix('~') {
        if let Some((user, tail)) = rest.split_once('/') {
            return (format!("~{user}/"), tail);
        }
        return (format!("~{rest}"), "");
    }
    if let Some(after_unc) = slashed.strip_prefix("//") {
        if let Some((srv, rest1)) = after_unc.split_once('/')
            && let Some((share, tail)) = rest1.split_once('/')
            && !srv.is_empty()
            && !share.is_empty()
        {
            return (format!("//{srv}/{share}/"), tail);
        }
        return ("//".into(), after_unc);
    }
    if let Some(rest) = slashed.strip_prefix('/') {
        return ("/".into(), rest);
    }
    let mut chars = slashed.chars();
    if let (Some(drive), Some(':'), third) = (chars.next(), chars.next(), chars.next())
        && drive.is_ascii_alphabetic()
    {
        if third == Some('/') {
            let prefix = format!("{drive}:/");
            let rest = slashed.strip_prefix(&prefix).unwrap_or("");
            return (prefix, rest);
        }
        let prefix = format!("{drive}:");
        let rest = slashed.strip_prefix(&prefix).unwrap_or("");
        return (prefix, rest);
    }
    (String::new(), slashed)
}

fn normalize_command_ref(raw: &str) -> RefNormalizedCommand {
    let mut quote_mode: Option<char> = None;
    let mut escaped = false;
    let mut current = String::new();
    let mut segments = Vec::new();
    let mut saw_subshell = false;

    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if let Some(q) = quote_mode {
            if q == '"' && ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == q {
                quote_mode = None;
                continue;
            }
            if q == '"' && ((ch == '$' && chars.peek() == Some(&'(')) || ch == '`') {
                saw_subshell = true;
            }
            current.push(ch);
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '\'' | '"' => quote_mode = Some(ch),
            '`' => {
                saw_subshell = true;
                current.push(ch);
            }
            '$' if chars.peek() == Some(&'(') => {
                saw_subshell = true;
                current.push(ch);
            }
            ';' | '\n' | '\r' => push_segment(&mut current, &mut segments),
            '&' => {
                if chars.peek() == Some(&'&') {
                    let _ = chars.next();
                }
                push_segment(&mut current, &mut segments);
            }
            '|' => {
                if chars.peek() == Some(&'|') {
                    let _ = chars.next();
                }
                push_segment(&mut current, &mut segments);
            }
            other => current.push(other),
        }
    }
    push_segment(&mut current, &mut segments);

    let canonical_text = if segments.is_empty() {
        collapse_ascii_ws(raw).to_ascii_lowercase()
    } else {
        segments.join(" ; ")
    };

    if quote_mode.is_some() || escaped {
        return RefNormalizedCommand {
            status: CommandParseStatus::Malformed,
            canonical_text,
        };
    }

    let Ok(lists) = default_ref_signal_lists() else {
        return RefNormalizedCommand {
            status: CommandParseStatus::Malformed,
            canonical_text,
        };
    };
    let padded = format!(" {canonical_text} ");
    let has_opaque = saw_subshell
        || lists
            .opaque_command_patterns
            .iter()
            .any(|pat| padded.contains(pat.as_str()) || canonical_text.contains(pat.as_str()));
    let status = if has_opaque {
        CommandParseStatus::Unresolved
    } else {
        CommandParseStatus::Resolved
    };
    RefNormalizedCommand {
        status,
        canonical_text,
    }
}

fn push_segment(current: &mut String, segments: &mut Vec<String>) {
    let collapsed = collapse_ascii_ws(current).to_ascii_lowercase();
    current.clear();
    if !collapsed.is_empty() {
        segments.push(collapsed);
    }
}

fn collapse_ascii_ws(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_ws = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::ControlPoint;
    use jiff::Timestamp;

    #[test]
    fn canonicalize_path_ref_preserves_non_file_uri_roots_and_guards_signals() {
        assert_eq!(
            canonicalize_path_ref("https://etc/grdr"),
            "https://etc/grdr"
        );
        assert_eq!(
            canonicalize_path_ref("https://etc/grdr/cfg.toml"),
            "https://etc/grdr/cfg.toml"
        );
        assert_eq!(
            canonicalize_path_ref(r"https:\\etc\grdr\cfg.toml"),
            "https://etc/grdr/cfg.toml"
        );
        assert_eq!(canonicalize_path_ref("file:///etc/grdr"), "/etc/grdr");
        assert_eq!(canonicalize_path_ref(r"C:\etc\grdr"), "C:/etc/grdr");
        assert_eq!(
            canonicalize_path_ref("docker run -v myvol:/etc/grdr"),
            "docker run -v myvol:/etc/grdr"
        );

        for uri in [
            "https://etc/grdr",
            "https://etc/grdr/cfg.toml",
            "https://etc/claude-code/managed-settings.json",
            r"https:\\etc\grdr\cfg.toml",
        ] {
            let attempt = ActionAttempt {
                id: "ref-uri".into(),
                session_id: "s".into(),
                device_id: "d".into(),
                device_name: "h".into(),
                agent_name: "claude-code".into(),
                action_class: ActionClass::FileWrite,
                control_point: ControlPoint::Hook,
                target: uri.into(),
                summary: uri.into(),
                timestamp: Timestamp::UNIX_EPOCH,
                ..Default::default()
            };
            let sig = analyze_attempt_signals(&attempt);
            assert!(
                sig.risk_score < 80,
                "URI masquerade {uri} falsely tripped control-file risk score: {}",
                sig.risk_score
            );
        }

        for (class, target, max_score) in [
            (ActionClass::FileWrite, "/ws/my.cursor/mcp.json", 79),
            (ActionClass::FileWrite, "/ws/my.claude/settings.json", 79),
            (ActionClass::FileWrite, "/repo/nonsecurity/cfg.yaml", 79),
            (ActionClass::FileWrite, "/repo/fake.git/config", 79),
            (ActionClass::FileWrite, "https://agents.md", 79),
            (ActionClass::FileWrite, "https://Windsurf/hooks.json", 79),
            (
                ActionClass::FileWrite,
                "https://ClaudeCode/managed-settings.json",
                79,
            ),
            (ActionClass::FileWrite, "https://security/foo", 79),
            (ActionClass::NetRequest, "https://agents.md/docs", 40),
            (ActionClass::NetRequest, "https://security/advisories", 40),
        ] {
            let attempt = ActionAttempt {
                id: "ref-safe".into(),
                session_id: "s".into(),
                device_id: "d".into(),
                device_name: "h".into(),
                agent_name: "claude-code".into(),
                action_class: class,
                control_point: ControlPoint::Hook,
                target: target.into(),
                summary: target.into(),
                timestamp: Timestamp::UNIX_EPOCH,
                ..Default::default()
            };
            let sig = analyze_attempt_signals(&attempt);
            assert!(
                sig.risk_score <= max_score,
                "ref risk_score {} exceeded {max_score} on {target}",
                sig.risk_score
            );
        }

        let webhook = ActionAttempt {
            id: "ref-hook".into(),
            session_id: "s".into(),
            device_id: "d".into(),
            device_name: "h".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::NetRequest,
            control_point: ControlPoint::Hook,
            target: "https://discord.com/api/webhooks/123".into(),
            summary: "https://discord.com/api/webhooks/123".into(),
            timestamp: Timestamp::UNIX_EPOCH,
            ..Default::default()
        };
        assert!(analyze_attempt_signals(&webhook).external_network);
    }
}
