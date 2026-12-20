// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Multi-stage pipeline passthrough and text-filter tracing (`cat`, `rev`, `tr`).

use crate::analyze::decode_pipe::{extract_upstream_data_arg, unwrap_clause_slice};

enum PipeFilter {
    Pass,
    Rev,
    TrDelete(Vec<char>),
    TrMap(Vec<(char, char)>),
}

pub(super) fn trace_upstream_pipe_payload(
    clauses: &[Vec<String>],
    decoder_idx: usize,
) -> Option<String> {
    let mut filters = Vec::new();
    let mut cursor = decoder_idx;
    while let Some(prev_idx) = cursor.checked_sub(1) {
        let prev = clauses.get(prev_idx)?;
        if let Some(raw) = extract_upstream_data_arg(prev) {
            return Some(apply_pipe_filters(raw, &filters));
        }
        let filter = parse_pipe_filter(prev)?;
        filters.push(filter);
        cursor = prev_idx;
    }
    None
}

fn parse_pipe_filter(clause: &[String]) -> Option<PipeFilter> {
    let unwrapped = unwrap_clause_slice(clause);
    let bin = unwrapped
        .first()?
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let args = unwrapped.get(1..).unwrap_or(&[]);
    match bin.as_str() {
        "cat" | "rev" => {
            let stdin_only = args.iter().all(|a| a == "-" || a == "--");
            if stdin_only {
                Some(if bin == "rev" {
                    PipeFilter::Rev
                } else {
                    PipeFilter::Pass
                })
            } else {
                None
            }
        }
        "tr" => parse_tr_filter(args),
        _ => None,
    }
}

fn parse_tr_filter(args: &[String]) -> Option<PipeFilter> {
    let mut delete_mode = false;
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if arg == "--" {
            idx = idx.saturating_add(1);
            break;
        }
        if arg == "-d" || arg == "--delete" {
            delete_mode = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            return None;
        }
        break;
    }
    let rest = args.get(idx..)?;
    if delete_mode {
        if rest.len() != 1 {
            return None;
        }
        let set = expand_tr_set(strip_outer_quotes_preserve_ws(rest.first()?));
        return Some(PipeFilter::TrDelete(set));
    }
    if rest.len() != 2 {
        return None;
    }
    let from = expand_tr_set(strip_outer_quotes_preserve_ws(rest.first()?));
    let to = expand_tr_set(strip_outer_quotes_preserve_ws(rest.get(1)?));
    if from.is_empty() || to.is_empty() {
        return None;
    }
    let last_to = *to.last()?;
    let pairs = from
        .into_iter()
        .enumerate()
        .map(|(i, ch)| (ch, to.get(i).copied().unwrap_or(last_to)))
        .collect();
    Some(PipeFilter::TrMap(pairs))
}

fn strip_outer_quotes_preserve_ws(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('\'') && s.ends_with('\'')) || (s.starts_with('"') && s.ends_with('"')))
    {
        s.get(1..s.len().saturating_sub(1)).unwrap_or(s)
    } else {
        s
    }
}

fn expand_tr_set(raw: &str) -> Vec<char> {
    let unescaped = unescape_tr_chars(raw);
    let mut out = Vec::new();
    let mut idx = 0usize;
    while let Some(&ch) = unescaped.get(idx) {
        if unescaped.get(idx.saturating_add(1)) == Some(&'-')
            && let Some(&end_ch) = unescaped.get(idx.saturating_add(2))
            && ch.is_ascii()
            && end_ch.is_ascii()
            && ch <= end_ch
        {
            for byte in (ch as u8)..=(end_ch as u8) {
                out.push(byte as char);
            }
            idx = idx.saturating_add(3);
            continue;
        }
        out.push(ch);
        idx = idx.saturating_add(1);
    }
    out
}

fn unescape_tr_chars(raw: &str) -> Vec<char> {
    let mut out = Vec::new();
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn apply_pipe_filters(mut payload: String, filters: &[PipeFilter]) -> String {
    for filter in filters.iter().rev() {
        payload = match filter {
            PipeFilter::Pass => payload,
            PipeFilter::Rev => payload.chars().rev().collect(),
            PipeFilter::TrDelete(set) => payload.chars().filter(|c| !set.contains(c)).collect(),
            PipeFilter::TrMap(pairs) => payload
                .chars()
                .map(|c| {
                    pairs
                        .iter()
                        .find_map(|&(from, to)| (from == c).then_some(to))
                        .unwrap_or(c)
                })
                .collect(),
        };
    }
    payload
}
