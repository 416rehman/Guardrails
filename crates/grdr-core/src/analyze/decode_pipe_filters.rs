// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Multi-stage pipeline passthrough and text-filter tracing (`cat`, `rev`, `tr`).

use std::collections::{HashMap, HashSet};

use crate::analyze::decode_pipe::{extract_upstream_data_arg, pipe_bin_name, unwrap_clause_slice};

const MAX_PIPE_STAGES: usize = 32;
const MAX_TR_SET_CHARS: usize = 512;

enum PipeFilter {
    Pass,
    Rev,
    TrDelete(HashSet<char>),
    TrMap(HashMap<char, char>),
}

pub(super) fn trace_upstream_pipe_payload(
    clauses: &[Vec<String>],
    decoder_idx: usize,
) -> Option<String> {
    let mut filters = Vec::new();
    let mut cursor = decoder_idx;
    while let Some(prev_idx) = cursor.checked_sub(1) {
        if filters.len() >= MAX_PIPE_STAGES {
            return None;
        }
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
    let bin = pipe_bin_name(unwrapped.first()?);
    let args = unwrapped.get(1..).unwrap_or(&[]);
    match bin.as_str() {
        "cat" => {
            let stdin_only = args.iter().all(|a| matches!(a.as_str(), "-" | "--" | "-u"));
            stdin_only.then_some(PipeFilter::Pass)
        }
        "rev" => {
            let stdin_only = args.iter().all(|a| matches!(a.as_str(), "-" | "--"));
            stdin_only.then_some(PipeFilter::Rev)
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
        let set = expand_tr_set(rest.first()?)?;
        return Some(PipeFilter::TrDelete(set.into_iter().collect()));
    }
    if rest.len() != 2 {
        return None;
    }
    let from = expand_tr_set(rest.first()?)?;
    let to = expand_tr_set(rest.get(1)?)?;
    if from.is_empty() || to.is_empty() {
        return None;
    }
    let last_to = *to.last()?;
    let mut map = HashMap::with_capacity(from.len());
    for (i, ch) in from.into_iter().enumerate() {
        map.insert(ch, to.get(i).copied().unwrap_or(last_to));
    }
    Some(PipeFilter::TrMap(map))
}

fn expand_tr_set(raw: &str) -> Option<Vec<char>> {
    let unescaped = unescape_tr_chars(raw);
    let mut out = Vec::new();
    let mut idx = 0usize;
    while let Some(&ch) = unescaped.get(idx) {
        if let Some((class_chars, consumed)) = expand_posix_class(&unescaped, idx) {
            if out.len().saturating_add(class_chars.len()) > MAX_TR_SET_CHARS {
                return None;
            }
            out.extend(class_chars);
            idx = idx.saturating_add(consumed);
            continue;
        }
        if unescaped.get(idx.saturating_add(1)) == Some(&'-')
            && let Some(&end_ch) = unescaped.get(idx.saturating_add(2))
            && ch.is_ascii()
            && end_ch.is_ascii()
            && ch <= end_ch
        {
            for byte in (ch as u8)..=(end_ch as u8) {
                if out.len() >= MAX_TR_SET_CHARS {
                    return None;
                }
                out.push(byte as char);
            }
            idx = idx.saturating_add(3);
            continue;
        }
        if out.len() >= MAX_TR_SET_CHARS {
            return None;
        }
        out.push(ch);
        idx = idx.saturating_add(1);
    }
    Some(out)
}

fn expand_posix_class(chars: &[char], idx: usize) -> Option<(Vec<char>, usize)> {
    let tail = chars.get(idx..)?;
    if tail.get(..2) != Some(&['[', ':']) {
        return None;
    }
    let end_rel = tail.windows(2).position(|w| w == [':', ']'])?;
    let name: String = tail.get(2..end_rel)?.iter().collect();
    let expanded: Vec<char> = match name.as_str() {
        "space" => vec![' ', '\t', '\n', '\r', '\x0b', '\x0c'],
        "upper" => ('A'..='Z').collect(),
        "lower" => ('a'..='z').collect(),
        "digit" => ('0'..='9').collect(),
        _ => return None,
    };
    Some((expanded, end_rel.saturating_add(2)))
}

fn unescape_tr_chars(raw: &str) -> Vec<char> {
    let mut out = Vec::new();
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('a') => out.push('\x07'),
            Some('b') => out.push('\x08'),
            Some('f') => out.push('\x0c'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('v') => out.push('\x0b'),
            Some('\\') => out.push('\\'),
            Some(d) if ('0'..='7').contains(&d) => {
                let mut val = u32::from(d).saturating_sub(u32::from('0'));
                for _ in 0..2 {
                    if let Some(&next) = chars.peek()
                        && ('0'..='7').contains(&next)
                    {
                        let digit = u32::from(next).saturating_sub(u32::from('0'));
                        let cand = val.saturating_mul(8).saturating_add(digit);
                        if cand <= u32::from(u8::MAX) {
                            val = cand;
                            chars.next();
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                if let Ok(byte) = u8::try_from(val) {
                    out.push(byte as char);
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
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
            PipeFilter::TrMap(map) => payload
                .chars()
                .map(|c| map.get(&c).copied().unwrap_or(c))
                .collect(),
        };
    }
    payload
}
