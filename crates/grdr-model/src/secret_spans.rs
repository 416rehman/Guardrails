// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Span scanners for auth-scheme credentials, key-value assignments, and URL userinfo (`P8`).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeparatorKind {
    EqualsOrColon,
    ColonOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteStyle {
    Plain,
    Escaped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QuoteDelimiter {
    quote_char: char,
    style: QuoteStyle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EscapedSlashState {
    Normal,
    SingleSlash,
    EvenSlashes,
    OddSlashesAfterOne,
}

const QUOTE_DELIMITERS: &[(QuoteDelimiter, &str)] = &[
    (
        QuoteDelimiter {
            quote_char: '"',
            style: QuoteStyle::Escaped,
        },
        "\\\"",
    ),
    (
        QuoteDelimiter {
            quote_char: '\'',
            style: QuoteStyle::Escaped,
        },
        "\\'",
    ),
    (
        QuoteDelimiter {
            quote_char: '"',
            style: QuoteStyle::Plain,
        },
        "\"",
    ),
    (
        QuoteDelimiter {
            quote_char: '\'',
            style: QuoteStyle::Plain,
        },
        "'",
    ),
];

pub(crate) fn append_auth_scheme_spans(
    text: &str,
    lower: &str,
    schemes: &[String],
    min_credential_chars: usize,
    spans: &mut Vec<(usize, usize)>,
) {
    for scheme in schemes {
        for start in word_starts(lower, scheme) {
            let after = start.saturating_add(scheme.len());
            let cred_start = skip_spaces(text, after);
            let cred_end = credential_end(text, cred_start);
            if cred_start > after
                && text
                    .get(cred_start..cred_end)
                    .is_some_and(|c| c.chars().count() >= min_credential_chars)
            {
                let span_start = if preceded_by_flag_dash(lower, start) {
                    cred_start
                } else {
                    start
                };
                spans.push((span_start, cred_end));
            }
        }
    }
}

fn preceded_by_flag_dash(lower: &str, start: usize) -> bool {
    lower
        .get(..start)
        .and_then(|s| s.chars().next_back())
        .is_some_and(|c| c == '-')
}

pub(crate) fn append_key_separator_spans(
    text: &str,
    lower: &str,
    sep: &str,
    replacement: &str,
    spans: &mut Vec<(usize, usize)>,
) {
    let (key, kind) = if let Some(key) = sep.strip_suffix('=') {
        (key, SeparatorKind::EqualsOrColon)
    } else if let Some(key) = sep.strip_suffix(':') {
        (key, SeparatorKind::ColonOnly)
    } else {
        for (start, _) in lower.match_indices(sep) {
            let after = start.saturating_add(sep.len());
            if let Some(span) = scan_value_from(text, after, replacement, false) {
                spans.push(span);
            }
        }
        return;
    };

    for (key_start, _) in lower.match_indices(key) {
        let key_end = key_start.saturating_add(key.len());
        if let Some(span) = match_key_value_at(text, key_start, key_end, kind, replacement) {
            spans.push(span);
        }
    }
}

pub(crate) fn url_userinfo_spans(text: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    text.match_indices("://").filter_map(move |(pos, sep)| {
        let auth_start = pos.saturating_add(sep.len());
        let rest = text.get(auth_start..)?;
        let auth_len = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
            .unwrap_or(rest.len());
        let at = rest.get(..auth_len)?.rfind('@')?;
        Some((auth_start, auth_start.saturating_add(at)))
    })
}

pub(crate) fn merge_spans(mut spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

fn word_starts<'a>(lower: &'a str, word: &'a str) -> impl Iterator<Item = usize> + 'a {
    lower.match_indices(word).filter_map(move |(start, _)| {
        let before_ok = lower
            .get(..start)
            .and_then(|s| s.chars().next_back())
            .is_none_or(|c| !c.is_alphanumeric() && c != '_');
        before_ok.then_some(start)
    })
}

fn skip_spaces(text: &str, from: usize) -> usize {
    let tail = text.get(from..).unwrap_or("");
    let skipped = tail
        .len()
        .saturating_sub(tail.trim_start_matches([' ', '\t']).len());
    from.saturating_add(skipped)
}

fn skip_ascii_whitespace(text: &str, from: usize) -> usize {
    let tail = text.get(from..).unwrap_or("");
    let skipped = tail.len().saturating_sub(
        tail.trim_start_matches(|c: char| c.is_ascii_whitespace())
            .len(),
    );
    from.saturating_add(skipped)
}

fn credential_end(text: &str, from: usize) -> usize {
    let tail = text.get(from..).unwrap_or("");
    let len = tail
        .find(|c: char| {
            !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '+' | '/' | '='))
        })
        .unwrap_or(tail.len());
    from.saturating_add(len)
}

fn match_key_value_at(
    text: &str,
    key_start: usize,
    key_end: usize,
    kind: SeparatorKind,
    replacement: &str,
) -> Option<(usize, usize)> {
    let (key_quoted, after_quote) = match_key_closing_quote(text, key_start, key_end);
    let sep_pos = skip_spaces(text, after_quote);
    let sep_char = text.get(sep_pos..)?.chars().next()?;
    let sep_ok = match kind {
        SeparatorKind::EqualsOrColon => matches!(sep_char, '=' | ':'),
        SeparatorKind::ColonOnly => sep_char == ':',
    };
    if !sep_ok {
        return None;
    }
    let after_sep = sep_pos.saturating_add(1);
    if !key_quoted && is_unclosed_key_literal(text, key_start, after_sep) {
        return None;
    }
    scan_value_from(text, after_sep, replacement, sep_char == ':')
}

fn match_key_closing_quote(text: &str, key_start: usize, key_end: usize) -> (bool, usize) {
    let prefix = text.get(..key_start).unwrap_or("");
    let rest = text.get(key_end..).unwrap_or("");
    let Some((open_delim, _)) = suffix_quote_delimiter(prefix.trim_end_matches(is_key_ident_char))
    else {
        return (false, key_end);
    };
    match prefix_quote_delimiter(rest) {
        Some((close_delim, len)) if close_delim == open_delim => {
            (true, key_end.saturating_add(len))
        }
        _ => (false, key_end),
    }
}

fn is_key_ident_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.')
}

fn is_unclosed_key_literal(text: &str, key_start: usize, after_sep: usize) -> bool {
    let prefix = text.get(..key_start).unwrap_or("");
    let tail = text.get(skip_spaces(text, after_sep)..).unwrap_or("");
    match (suffix_quote_delimiter(prefix), prefix_quote_delimiter(tail)) {
        (Some((open, _)), Some((close, _))) => open == close,
        _ => false,
    }
}

fn prefix_quote_delimiter(text: &str) -> Option<(QuoteDelimiter, usize)> {
    QUOTE_DELIMITERS
        .iter()
        .find(|(_, token)| text.starts_with(token))
        .map(|(delim, token)| (*delim, token.len()))
}

fn suffix_quote_delimiter(text: &str) -> Option<(QuoteDelimiter, usize)> {
    QUOTE_DELIMITERS
        .iter()
        .find(|(_, token)| text.ends_with(token))
        .map(|(delim, token)| (*delim, token.len()))
}

fn scan_value_from(
    text: &str,
    after_sep: usize,
    replacement: &str,
    skip_json_containers: bool,
) -> Option<(usize, usize)> {
    let (value_pos, quote) = value_start_and_quote(text, after_sep);
    if let Some((delim, open_len)) = quote {
        let value_start = value_pos.saturating_add(open_len);
        let value_end = quoted_value_end(text, value_start, delim);
        return (value_end > value_start).then_some((value_start, value_end));
    }
    if skip_json_containers && starts_json_container(text, value_pos, replacement) {
        return None;
    }
    let value_end = unquoted_value_end(text, value_pos, replacement);
    (value_end > value_pos).then_some((value_pos, value_end))
}

fn value_start_and_quote(text: &str, after_sep: usize) -> (usize, Option<(QuoteDelimiter, usize)>) {
    let horiz = skip_spaces(text, after_sep);
    if let Some(delim) = text.get(horiz..).and_then(prefix_quote_delimiter) {
        return (horiz, Some(delim));
    }
    let ws = skip_ascii_whitespace(text, after_sep);
    if ws > horiz
        && let Some(delim) = text.get(ws..).and_then(prefix_quote_delimiter)
    {
        return (ws, Some(delim));
    }
    (horiz, None)
}

fn quoted_value_end(text: &str, value_start: usize, delim: QuoteDelimiter) -> usize {
    let tail = text.get(value_start..).unwrap_or("");
    let rel = match delim.style {
        QuoteStyle::Plain => plain_quote_end(tail, delim.quote_char),
        QuoteStyle::Escaped => escaped_quote_end(tail, delim.quote_char),
    };
    rel.map_or(text.len(), |offset| value_start.saturating_add(offset))
}

fn plain_quote_end(tail: &str, quote_char: char) -> Option<usize> {
    let mut escaped = false;
    for (idx, ch) in tail.char_indices() {
        if ch == '\\' {
            escaped = !escaped;
            continue;
        }
        if ch == quote_char && !escaped {
            return Some(idx);
        }
        escaped = false;
    }
    None
}

fn escaped_quote_end(tail: &str, quote_char: char) -> Option<usize> {
    let mut slash_state = EscapedSlashState::Normal;
    for (idx, ch) in tail.char_indices() {
        if ch == '\\' {
            slash_state = match slash_state {
                EscapedSlashState::Normal => EscapedSlashState::SingleSlash,
                EscapedSlashState::SingleSlash | EscapedSlashState::OddSlashesAfterOne => {
                    EscapedSlashState::EvenSlashes
                }
                EscapedSlashState::EvenSlashes => EscapedSlashState::OddSlashesAfterOne,
            };
            continue;
        }
        if ch == quote_char {
            match slash_state {
                EscapedSlashState::SingleSlash => return Some(idx.saturating_sub(1)),
                EscapedSlashState::Normal | EscapedSlashState::EvenSlashes => return Some(idx),
                EscapedSlashState::OddSlashesAfterOne => {}
            }
        }
        slash_state = EscapedSlashState::Normal;
    }
    None
}

fn starts_json_container(text: &str, from: usize, replacement: &str) -> bool {
    let tail = text.get(from..).unwrap_or("");
    !tail.starts_with(replacement) && tail.starts_with(['{', '['])
}

fn unquoted_value_end(text: &str, from: usize, replacement: &str) -> usize {
    let tail = text.get(from..).unwrap_or("");
    if tail.starts_with(replacement) {
        let after_rep = from.saturating_add(replacement.len());
        let at_boundary = text
            .get(after_rep..)
            .and_then(|s| s.chars().next())
            .is_none_or(is_unquoted_delimiter);
        if at_boundary {
            return after_rep;
        }
        return after_rep.saturating_add(unquoted_delimiter_offset(
            text.get(after_rep..).unwrap_or(""),
        ));
    }
    from.saturating_add(unquoted_delimiter_offset(tail))
}

fn unquoted_delimiter_offset(tail: &str) -> usize {
    tail.find(is_unquoted_delimiter).unwrap_or(tail.len())
}

fn is_unquoted_delimiter(c: char) -> bool {
    c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ',' | ';' | '}' | ']')
}
