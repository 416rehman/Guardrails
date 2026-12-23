// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Comment-aware schedule predicate extraction and bounded state matrix generation for
//! `nl2cedar` `ALLOW` invariance probes.

use std::collections::BTreeSet;

use cedar_policy::{Effect, PolicySet};
use grdr_model::CodedError;

use crate::nl2cedar::CODE_REV_NL2CEDAR_FORBIDDEN;

const MAX_SCHEDULE_PROBE_STATES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ScheduleProbeState {
    window_tags: BTreeSet<String>,
    utc_hour: u8,
    utc_weekday: u8,
    in_maintenance: bool,
}

impl ScheduleProbeState {
    fn new(tags: &[&str], utc_hour: u8, utc_weekday: u8, in_maintenance: bool) -> Self {
        Self {
            window_tags: tags.iter().map(|t| (*t).to_owned()).collect(),
            utc_hour,
            utc_weekday,
            in_maintenance,
        }
    }

    fn with_tag_set(
        window_tags: &BTreeSet<String>,
        utc_hour: u8,
        utc_weekday: u8,
        in_maintenance: bool,
    ) -> Self {
        Self {
            window_tags: window_tags.clone(),
            utc_hour,
            utc_weekday,
            in_maintenance,
        }
    }

    pub(crate) fn to_json(&self) -> serde_json::Value {
        let tags: Vec<&str> = self.window_tags.iter().map(String::as_str).collect();
        serde_json::json!({
            "window_tags": tags,
            "utc_hour": self.utc_hour,
            "utc_weekday": self.utc_weekday,
            "in_maintenance": self.in_maintenance,
        })
    }
}

pub(crate) fn reject_schedule_permits(draft_set: &PolicySet) -> Result<(), CodedError> {
    for policy in draft_set.policies() {
        if policy.effect() != Effect::Permit {
            continue;
        }
        let no_comments = strip_cedar_comments(&policy.to_string());
        let normalized = normalize_schedule_text(&no_comments);
        if references_schedule(&no_comments, &normalized) {
            return Err(CodedError::new(
                CODE_REV_NL2CEDAR_FORBIDDEN,
                "draft permit must not reference context.schedule",
                "Use a Watch-only forbid rule instead of a schedule-gated permit.",
            ));
        }
    }
    Ok(())
}

fn references_schedule(no_comments: &str, normalized: &str) -> bool {
    let mut normalized_no_strings = String::with_capacity(normalized.len());
    let norm_bytes = normalized.as_bytes();
    let mut idx: usize = 0;
    while let Some(&b) = norm_bytes.get(idx) {
        if b == b'"' || b == b'\'' {
            let mut tmp = String::new();
            idx = copy_quoted(normalized, idx, b, &mut tmp);
            normalized_no_strings.push(' ');
            continue;
        }
        let Some(ch) = normalized.get(idx..).and_then(|s| s.chars().next()) else {
            break;
        };
        normalized_no_strings.push(ch);
        idx = idx.saturating_add(ch.len_utf8());
    }
    if normalized_no_strings.contains("context.schedule") {
        return true;
    }

    let bytes = no_comments.as_bytes();
    let mut i: usize = 0;
    let mut tokens: Vec<&str> = Vec::new();
    while let Some(&b) = bytes.get(i) {
        if b == b'"' || b == b'\'' {
            let start = i.saturating_add(1);
            let mut tmp = String::new();
            let end = copy_quoted(no_comments, i, b, &mut tmp);
            let inner_end = end.saturating_sub(1).max(start);
            if no_comments.get(start..inner_end) == Some("schedule") {
                tokens.push("\"schedule\"");
            } else {
                tokens.push("");
            }
            i = end;
            continue;
        }
        if b.is_ascii_alphanumeric() || b == b'_' {
            let start = i;
            while bytes
                .get(i)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                i = i.saturating_add(1);
            }
            if let Some(word) = no_comments.get(start..i) {
                tokens.push(word);
            }
            continue;
        }
        let Some(ch) = no_comments.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        i = i.saturating_add(ch.len_utf8());
    }
    tokens
        .windows(3)
        .any(|w| matches!(w, ["context", "has", "schedule" | "\"schedule\""]))
}

pub(crate) fn build_schedule_probe_states(
    baseline_src: &str,
    draft_src: &str,
) -> Result<Vec<ScheduleProbeState>, CodedError> {
    let mut states = BTreeSet::new();
    for state in [
        ScheduleProbeState::new(&[], 0, 1, false),
        ScheduleProbeState::new(&["business-hours"], 9, 1, false),
        ScheduleProbeState::new(&["business-hours"], 10, 1, false),
        ScheduleProbeState::new(&["business-hours"], 17, 5, false),
        ScheduleProbeState::new(&[], 12, 6, false),
        ScheduleProbeState::new(&["change-freeze"], 10, 2, true),
        ScheduleProbeState::new(&["business-hours", "change-freeze"], 14, 3, true),
        ScheduleProbeState::new(&[], 22, 6, true),
    ] {
        insert_probe_state(&mut states, state)?;
    }

    let mut all_tags = BTreeSet::new();
    let mut hours = BTreeSet::new();
    let mut weekdays = BTreeSet::new();
    for src in [baseline_src, draft_src] {
        let normalized = normalize_schedule_text(src);
        all_tags.extend(extract_referenced_window_tags(&normalized));
        for hour in extract_schedule_int_literals(&normalized, "utc_hour", 0, 23) {
            hours.extend([hour.saturating_sub(1), hour, hour.saturating_add(1).min(23)]);
        }
        for day in extract_schedule_int_literals(&normalized, "utc_weekday", 1, 7) {
            weekdays.extend([
                day.saturating_sub(1).max(1),
                day,
                day.saturating_add(1).min(7),
            ]);
        }
    }

    for tag in &all_tags {
        if tag == "business-hours" || tag == "change-freeze" {
            continue;
        }
        insert_probe_state(
            &mut states,
            ScheduleProbeState::new(&[tag.as_str()], 10, 1, false),
        )?;
        insert_probe_state(
            &mut states,
            ScheduleProbeState::new(&[tag.as_str()], 10, 1, true),
        )?;
    }
    if !all_tags.is_empty() {
        for (hour, day, maint) in [(10, 1, false), (10, 1, true), (12, 6, false), (22, 6, true)] {
            insert_probe_state(
                &mut states,
                ScheduleProbeState::with_tag_set(&all_tags, hour, day, maint),
            )?;
        }
    }

    let pair_hours: Vec<u8> = if hours.is_empty() {
        vec![12]
    } else {
        hours.iter().copied().collect()
    };
    let pair_days: Vec<u8> = if weekdays.is_empty() {
        vec![1, 6]
    } else {
        weekdays.iter().copied().collect()
    };
    for &hour in &hours {
        insert_probe_state(&mut states, ScheduleProbeState::new(&[], hour, 1, false))?;
    }
    for &day in &weekdays {
        insert_probe_state(&mut states, ScheduleProbeState::new(&[], 12, day, false))?;
    }
    if !hours.is_empty() || !weekdays.is_empty() {
        for &hour in &pair_hours {
            for &day in &pair_days {
                for maint in [false, true] {
                    insert_probe_state(
                        &mut states,
                        ScheduleProbeState::with_tag_set(&all_tags, hour, day, maint),
                    )?;
                }
            }
        }
    }
    Ok(states.into_iter().collect())
}

fn insert_probe_state(
    states: &mut BTreeSet<ScheduleProbeState>,
    state: ScheduleProbeState,
) -> Result<(), CodedError> {
    if !states.contains(&state) && states.len() >= MAX_SCHEDULE_PROBE_STATES {
        return Err(CodedError::new(
            CODE_REV_NL2CEDAR_FORBIDDEN,
            format!("schedule invariance probe exceeded {MAX_SCHEDULE_PROBE_STATES} states"),
            "Simplify schedule predicates or split the draft rule.",
        ));
    }
    states.insert(state);
    Ok(())
}

fn strip_cedar_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut i: usize = 0;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut out = String::with_capacity(input.len());
    while let Some(&b) = bytes.get(i) {
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
                out.push('\n');
            }
            i = i.saturating_add(1);
            continue;
        }
        if in_block_comment {
            if b == b'*' && bytes.get(i.saturating_add(1)) == Some(&b'/') {
                in_block_comment = false;
                out.push(' ');
                i = i.saturating_add(2);
            } else {
                i = i.saturating_add(1);
            }
            continue;
        }
        if b == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'/') {
            in_line_comment = true;
            i = i.saturating_add(2);
            continue;
        }
        if b == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'*') {
            in_block_comment = true;
            i = i.saturating_add(2);
            continue;
        }
        if b == b'"' || b == b'\'' {
            i = copy_quoted(input, i, b, &mut out);
            continue;
        }
        let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        out.push(ch);
        i = i.saturating_add(ch.len_utf8());
    }
    out
}

fn normalize_schedule_text(src: &str) -> String {
    let no_comments = strip_cedar_comments(src);
    let bytes = no_comments.as_bytes();
    let mut i: usize = 0;
    let mut out = String::with_capacity(no_comments.len());
    while let Some(&b) = bytes.get(i) {
        if b == b'"' || b == b'\'' {
            i = copy_quoted(&no_comments, i, b, &mut out);
            continue;
        }
        if b.is_ascii_whitespace() {
            i = i.saturating_add(1);
            continue;
        }
        if b == b'['
            && out
                .bytes()
                .last()
                .is_some_and(|p| p.is_ascii_alphanumeric() || matches!(p, b'_' | b']' | b')'))
            && let Some((key, next_idx)) = parse_bracket_ident(bytes, i)
        {
            out.push('.');
            out.push_str(key);
            i = next_idx;
            continue;
        }
        let Some(ch) = no_comments.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        out.push(ch);
        i = i.saturating_add(ch.len_utf8());
    }
    out
}

fn copy_quoted(src: &str, start: usize, quote: u8, out: &mut String) -> usize {
    let bytes = src.as_bytes();
    let mut i = start.saturating_add(1);
    let mut escaped = false;
    while let Some(&b) = bytes.get(i) {
        i = i.saturating_add(1);
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == quote {
            break;
        }
    }
    if let Some(segment) = src.get(start..i) {
        out.push_str(segment);
    }
    i
}

fn parse_bracket_ident(bytes: &[u8], open_bracket: usize) -> Option<(&str, usize)> {
    let mut i = open_bracket.saturating_add(1);
    while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
        i = i.saturating_add(1);
    }
    let quote = match bytes.get(i) {
        Some(&q @ (b'"' | b'\'')) => q,
        _ => return None,
    };
    let start = i.saturating_add(1);
    let mut j = start;
    while let Some(&b) = bytes.get(j) {
        if b == quote {
            break;
        }
        if !(b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        j = j.saturating_add(1);
    }
    if j == start || bytes.get(j) != Some(&quote) {
        return None;
    }
    let key = std::str::from_utf8(bytes.get(start..j)?).ok()?;
    let mut k = j.saturating_add(1);
    while bytes.get(k).is_some_and(u8::is_ascii_whitespace) {
        k = k.saturating_add(1);
    }
    (bytes.get(k) == Some(&b']')).then_some((key, k.saturating_add(1)))
}

fn extract_referenced_window_tags(normalized: &str) -> BTreeSet<String> {
    let mut tags = BTreeSet::new();
    for needle in [
        "window_tags.contains(\"",
        "window_tags.containsAll([",
        "window_tags.containsAny([",
    ] {
        let mut search = normalized;
        while let Some(pos) = search.find(needle) {
            let rest = search.get(pos.saturating_add(needle.len())..).unwrap_or("");
            if needle.ends_with('"') {
                let Some((tag, after)) = rest.split_once('"') else {
                    break;
                };
                if !tag.is_empty() && !tag.contains('\\') {
                    tags.insert(tag.to_owned());
                }
                search = after;
                continue;
            }
            let Some((list, after)) = rest.split_once(']') else {
                break;
            };
            collect_quoted_literals(list, &mut tags);
            search = after;
        }
    }
    tags
}

fn collect_quoted_literals(list: &str, out: &mut BTreeSet<String>) {
    let mut rest = list;
    while let Some((_, after_open)) = rest.split_once('"') {
        let Some((lit, after_close)) = after_open.split_once('"') else {
            break;
        };
        if !lit.is_empty() && !lit.contains('\\') {
            out.insert(lit.to_owned());
        }
        rest = after_close;
    }
}

fn extract_schedule_int_literals(normalized: &str, field: &str, min: u8, max: u8) -> BTreeSet<u8> {
    let mut out = BTreeSet::new();
    let needle = format!("schedule.{field}");
    let mut search_from: usize = 0;
    while let Some(rel) = normalized.get(search_from..).and_then(|s| s.find(&needle)) {
        let pos = search_from.saturating_add(rel);
        let after_field = normalized
            .get(pos.saturating_add(needle.len())..)
            .unwrap_or("");
        if let Some(rest) = strip_cmp_prefix(after_field) {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            push_bounded_u8(&digits, min, max, &mut out);
        }
        let before_field = normalized.get(..pos).unwrap_or("");
        if let Some(before_op) = strip_cmp_suffix(before_field) {
            let rev_digits: String = before_op
                .chars()
                .rev()
                .take_while(char::is_ascii_digit)
                .collect();
            let digits: String = rev_digits.chars().rev().collect();
            push_bounded_u8(&digits, min, max, &mut out);
        }
        search_from = pos.saturating_add(needle.len());
    }
    out
}

fn strip_cmp_prefix(text: &str) -> Option<&str> {
    text.strip_prefix(">=")
        .or_else(|| text.strip_prefix("<="))
        .or_else(|| text.strip_prefix("=="))
        .or_else(|| text.strip_prefix("!="))
        .or_else(|| text.strip_prefix('>'))
        .or_else(|| text.strip_prefix('<'))
}

fn strip_cmp_suffix(text: &str) -> Option<&str> {
    text.strip_suffix(">=")
        .or_else(|| text.strip_suffix("<="))
        .or_else(|| text.strip_suffix("=="))
        .or_else(|| text.strip_suffix("!="))
        .or_else(|| text.strip_suffix('>'))
        .or_else(|| text.strip_suffix('<'))
}

fn push_bounded_u8(digits: &str, min: u8, max: u8, out: &mut BTreeSet<u8>) {
    if let Ok(value) = digits.parse::<u8>()
        && (min..=max).contains(&value)
    {
        out.insert(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_probe_ignores_comments_and_fails_closed_on_state_cap() {
        let commented = "// context.schedule.utc_hour >= 18\n/* context.schedule.window_tags.contains(\"fake\") */\nforbid (principal, action, resource);";
        let normalized = normalize_schedule_text(commented);
        assert!(extract_referenced_window_tags(&normalized).is_empty());
        assert!(extract_schedule_int_literals(&normalized, "utc_hour", 0, 23).is_empty());

        let mut many_predicates = String::from(
            "when { context.schedule.utc_hour >= 1 && context.schedule.utc_hour >= 5 && context.schedule.utc_hour >= 10 && context.schedule.utc_hour >= 15 && context.schedule.utc_hour >= 20 && context.schedule.utc_weekday >= 2 && context.schedule.utc_weekday >= 5",
        );
        for i in 0..10 {
            many_predicates.push_str(&format!(
                " && context.schedule.window_tags.contains(\"tag-{i}\")"
            ));
        }
        many_predicates.push_str(" };");
        let err = build_schedule_probe_states("", &many_predicates)
            .expect_err("overflowing state cap must fail closed");
        assert!(
            err.to_string()
                .contains(&format!("exceeded {MAX_SCHEDULE_PROBE_STATES} states")),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn normalize_preserves_multibyte_utf8_in_strings_and_comments() {
        let src = r#"// café 東京
forbid (principal, action, resource) when { context.schedule.window_tags.contains("日本語") };"#;
        let normalized = normalize_schedule_text(src);
        assert!(normalized.contains("\"日本語\""), "got: {normalized}");
        let tags = extract_referenced_window_tags(&normalized);
        assert!(tags.contains("日本語"));

        let stripped = strip_cedar_comments("let x = \"café 東京\"; /* note */");
        assert_eq!(stripped, "let x = \"café 東京\";  ");
    }

    #[test]
    fn build_states_combines_conjunctions_contains_all_reversed_and_bracket_forms() {
        let conj = r#"when { context.schedule.window_tags.containsAll(["a", "b"]) && 18 <= context.schedule["utc_hour"] && context.schedule.utc_weekday >= 6 };"#;
        let states = build_schedule_probe_states("", conj).expect("bounded states");
        assert!(states.iter().any(|s| {
            s.window_tags.contains("a")
                && s.window_tags.contains("b")
                && s.utc_hour >= 18
                && s.utc_weekday >= 6
        }));
    }
}
