// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Linear-time single-pass Markdown image URL scanner for response inspection (`D-16`, `D-28`).

#[cfg(test)]
use std::collections::BTreeSet;

#[cfg(test)]
use grdr_core::analyze::types::AnalyzeLimits;
use grdr_schema::limits::ResponseScanLimits;

use crate::response_markdown_dest::{
    EscapePhase, ParenCapture, ParenStep, StartOrigin, starts_bang_bracket,
};
use crate::response_markdown_refs::{normalize_external_image_url, scan_ref_def_lines};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum RollingPrefixState {
    #[default]
    Clean,
    OpenInlineAlt {
        bracket_depth: usize,
        escape: EscapePhase,
    },
}

#[derive(Debug, Default)]
pub(crate) struct MarkdownWindowScan {
    pub(crate) inline_urls: Vec<String>,
    pub(crate) ref_usages: Vec<String>,
    pub(crate) complete_ref_defs: Vec<(String, String)>,
    pub(crate) trailing_ref_def: Option<(String, String)>,
    pub(crate) open_candidate_start: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AltSpan {
    origin: StartOrigin,
    start: usize,
    end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AltState {
    origin: StartOrigin,
    start: usize,
    bracket_depth: usize,
    escape: EscapePhase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RefLabelState {
    span: AltSpan,
    start: usize,
    escape: EscapePhase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanMode {
    Text,
    InAlt(AltState),
    AfterAlt(AltSpan),
    InParen(ParenCapture),
    InRefLabel(RefLabelState),
}

struct InlineScanner<'a> {
    s: &'a str,
    limits: &'a ResponseScanLimits,
    mode: ScanMode,
    idx: usize,
    inline_urls: Vec<String>,
    ref_usages: Vec<String>,
}

impl<'a> InlineScanner<'a> {
    fn run(s: &'a str, initial: RollingPrefixState, limits: &'a ResponseScanLimits) -> Self {
        let mode = match initial {
            RollingPrefixState::Clean => ScanMode::Text,
            RollingPrefixState::OpenInlineAlt {
                bracket_depth,
                escape,
            } => ScanMode::InAlt(AltState {
                origin: StartOrigin::Carried,
                start: 0,
                bracket_depth,
                escape,
            }),
        };
        let mut scanner = Self {
            s,
            limits,
            mode,
            idx: 0,
            inline_urls: Vec::new(),
            ref_usages: Vec::new(),
        };
        while let Some(ch) = scanner.s.get(scanner.idx..).and_then(|t| t.chars().next()) {
            let next = scanner.idx.saturating_add(ch.len_utf8());
            scanner.step(ch, next);
        }
        scanner
    }

    fn enter_alt(&mut self, origin_pos: usize, after_bang: usize) {
        let after_open = after_bang.saturating_add(1);
        self.mode = ScanMode::InAlt(AltState {
            origin: StartOrigin::Local(origin_pos),
            start: after_open,
            bracket_depth: 0,
            escape: EscapePhase::Normal,
        });
        self.idx = after_open;
    }

    fn step(&mut self, ch: char, next: usize) {
        match self.mode {
            ScanMode::Text => {
                if ch == '!' && starts_bang_bracket(self.s, next) {
                    self.enter_alt(self.idx, next);
                } else {
                    self.idx = next;
                }
            }
            ScanMode::InAlt(mut state) => {
                if self.step_in_alt(&mut state, ch, next) {
                    self.mode = ScanMode::InAlt(state);
                }
            }
            ScanMode::AfterAlt(span) => match ch {
                '(' => {
                    self.mode =
                        ScanMode::InParen(ParenCapture::new(span.origin, span.end, self.idx, next));
                    self.idx = next;
                }
                '[' => {
                    self.mode = ScanMode::InRefLabel(RefLabelState {
                        span,
                        start: next,
                        escape: EscapePhase::Normal,
                    });
                    self.idx = next;
                }
                _ => self.mode = ScanMode::Text,
            },
            ScanMode::InRefLabel(mut state) => {
                if self.step_in_ref_label(&mut state, ch, next) {
                    self.mode = ScanMode::InRefLabel(state);
                }
            }
            ScanMode::InParen(mut cap) => match cap.step(self.limits, self.s, self.idx, ch, next) {
                ParenStep::Continue => {
                    self.mode = ScanMode::InParen(cap);
                    self.idx = next;
                }
                ParenStep::EmitUrl { url_start, url_end } => {
                    self.push_url_slice(url_start, url_end);
                    self.mode = ScanMode::Text;
                    self.idx = next;
                }
                ParenStep::EmitUrlAndEnterAlt { url_start, url_end } => {
                    self.push_url_slice(url_start, url_end);
                    self.enter_alt(self.idx, next);
                }
                ParenStep::AbortAdvance => {
                    self.mode = ScanMode::Text;
                    self.idx = next;
                }
                ParenStep::AbortReplay => {
                    self.mode = ScanMode::Text;
                }
            },
        }
    }

    fn step_in_alt(&mut self, state: &mut AltState, ch: char, next: usize) -> bool {
        if state.escape == EscapePhase::Escaped {
            state.escape = EscapePhase::Normal;
            self.idx = next;
            return true;
        }
        if ch == '\\' {
            state.escape = EscapePhase::Escaped;
            self.idx = next;
            return true;
        }
        if ch == '\n' {
            self.mode = ScanMode::Text;
            self.idx = next;
            return false;
        }
        if ch == '!' && starts_bang_bracket(self.s, next) {
            self.enter_alt(self.idx, next);
            return false;
        }
        match ch {
            '[' => {
                state.bracket_depth = state.bracket_depth.saturating_add(1);
                self.idx = next;
                true
            }
            ']' if state.bracket_depth > 0 => {
                state.bracket_depth = state.bracket_depth.saturating_sub(1);
                self.idx = next;
                true
            }
            ']' => {
                self.mode = ScanMode::AfterAlt(AltSpan {
                    origin: state.origin,
                    start: state.start,
                    end: self.idx,
                });
                self.idx = next;
                false
            }
            _ => {
                self.idx = next;
                true
            }
        }
    }

    fn step_in_ref_label(&mut self, state: &mut RefLabelState, ch: char, next: usize) -> bool {
        if self.idx.saturating_sub(state.start) > self.limits.max_ref_label_len {
            self.mode = ScanMode::Text;
            return false;
        }
        if state.escape == EscapePhase::Escaped {
            state.escape = EscapePhase::Normal;
            self.idx = next;
            return true;
        }
        if ch == '\\' {
            state.escape = EscapePhase::Escaped;
            self.idx = next;
            return true;
        }
        if ch == '\n' || ch == '[' {
            self.mode = ScanMode::Text;
            self.idx = next;
            return false;
        }
        if ch == '!' && starts_bang_bracket(self.s, next) {
            self.enter_alt(self.idx, next);
            return false;
        }
        if ch == ']' {
            let raw = self.s.get(state.start..self.idx).unwrap_or("");
            let effective = if raw.trim().is_empty() {
                match state.span.origin {
                    StartOrigin::Local(_) => {
                        self.s.get(state.span.start..state.span.end).unwrap_or("")
                    }
                    StartOrigin::Carried => "",
                }
            } else {
                raw
            };
            let clean = effective.trim();
            if !clean.is_empty() && clean.len() <= self.limits.max_ref_label_len {
                self.ref_usages.push(clean.to_ascii_lowercase());
            }
            self.mode = ScanMode::Text;
            self.idx = next;
            return false;
        }
        self.idx = next;
        true
    }

    fn push_url_slice(&mut self, start: usize, end: usize) {
        let raw = self.s.get(start..end).unwrap_or("");
        if let Some(norm) = normalize_external_image_url(raw, self.limits.max_parsed_url_len) {
            self.inline_urls.push(norm);
        }
    }
}

/// Scans `text` in a single pass and extracts inline image URLs, reference-style image labels,
/// completed/trailing reference definitions, and any open trailing tag prefix start offset.
#[must_use]
pub(crate) fn scan_markdown_window(
    text: &str,
    initial: RollingPrefixState,
    max_open_keep: usize,
    limits: &ResponseScanLimits,
) -> MarkdownWindowScan {
    let inline = InlineScanner::run(text, initial, limits);
    let inline_open = trailing_inline_open_start(text, inline.mode, max_open_keep);
    let refs = scan_ref_def_lines(text, max_open_keep, limits);
    MarkdownWindowScan {
        inline_urls: inline.inline_urls,
        ref_usages: inline.ref_usages,
        complete_ref_defs: refs.complete,
        trailing_ref_def: refs.trailing,
        open_candidate_start: min_opt(inline_open, refs.open_start),
    }
}

/// Computes the carried `RollingPrefixState` at the end of a drained prefix slice.
#[must_use]
pub(crate) fn scan_prefix_state_through(
    drained_prefix: &str,
    initial: RollingPrefixState,
    limits: &ResponseScanLimits,
) -> RollingPrefixState {
    let out = InlineScanner::run(drained_prefix, initial, limits);
    match out.mode {
        ScanMode::InAlt(state) => RollingPrefixState::OpenInlineAlt {
            bracket_depth: state.bracket_depth,
            escape: state.escape,
        },
        _ => RollingPrefixState::Clean,
    }
}

/// Finds the earliest open candidate offset within `max_open_keep` bytes of `text.len()`.
#[must_use]
pub(crate) fn find_open_candidate_start(
    text: &str,
    initial: RollingPrefixState,
    max_open_keep: usize,
    limits: &ResponseScanLimits,
) -> Option<usize> {
    let inline = InlineScanner::run(text, initial, limits);
    let inline_open = trailing_inline_open_start(text, inline.mode, max_open_keep);
    let refs = scan_ref_def_lines(text, max_open_keep, limits);
    min_opt(inline_open, refs.open_start)
}

#[must_use]
pub(crate) fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx = idx.saturating_sub(1);
    }
    idx
}

#[must_use]
pub(crate) fn next_char_index(s: &str, idx: usize) -> usize {
    match s.get(idx..).and_then(|tail| tail.chars().next()) {
        Some(ch) => idx.saturating_add(ch.len_utf8()),
        None => s.len(),
    }
}

fn min_opt(a: Option<usize>, b: Option<usize>) -> Option<usize> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn trailing_inline_open_start(s: &str, mode: ScanMode, max_open_keep: usize) -> Option<usize> {
    if max_open_keep == 0 {
        return None;
    }
    let len = s.len();
    let cand = match mode {
        ScanMode::Text if s.ends_with('!') => Some(len.saturating_sub(1)),
        ScanMode::Text => None,
        ScanMode::InAlt(AltState {
            origin: StartOrigin::Local(pos),
            ..
        }) => Some(pos),
        ScanMode::InAlt(AltState {
            origin: StartOrigin::Carried,
            ..
        }) => None,
        ScanMode::AfterAlt(span) | ScanMode::InRefLabel(RefLabelState { span, .. }) => {
            Some(span.origin.anchor_or(span.end, len, max_open_keep))
        }
        ScanMode::InParen(cap) => Some(cap.open_anchor(len, max_open_keep)),
    };
    cand.filter(|&pos| len.saturating_sub(pos) <= max_open_keep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_scan::test_support::shipped_scan_limits;

    fn extract_markdown_image_urls(text: &str) -> Vec<String> {
        let max_scan = AnalyzeLimits::from_schema().content_max_scan_bytes;
        let bounded = if text.len() > max_scan {
            let end = floor_char_boundary(text, max_scan);
            text.get(..end).unwrap_or("")
        } else {
            text
        };
        let limits = shipped_scan_limits();
        let scan = scan_markdown_window(
            bounded,
            RollingPrefixState::Clean,
            limits.max_paren_span_len,
            &limits,
        );
        let mut urls = scan.inline_urls;
        if scan.ref_usages.is_empty() {
            return urls;
        }
        let wanted: BTreeSet<String> = scan.ref_usages.into_iter().collect();
        for (label, url) in scan
            .complete_ref_defs
            .into_iter()
            .chain(scan.trailing_ref_def)
        {
            if wanted.contains(&label) {
                urls.push(url);
            }
        }
        urls
    }

    #[test]
    fn extracts_inline_balanced_paren_title_protocol_relative_and_references() {
        let md = concat!(
            "![wiki](https://en.wikipedia.org/wiki/Foo_(bar) \"title\") ",
            "![proto](//cdn.example/img.png) ",
            "![nested [inner] alt](https://deny-me.example/nested.png) ",
            "![ref][r1] ![collapsed][] ",
            "![fake](not_a_url ![real](https://deny-me.example/after-fake.png)\n",
            "[r1]: <https://deny-me.example/ref1.png>\n",
            "[collapsed]: https://deny-me.example/collapsed.png"
        );
        let urls = extract_markdown_image_urls(md);
        assert_eq!(
            urls,
            vec![
                "https://en.wikipedia.org/wiki/Foo_(bar)".to_owned(),
                "https://cdn.example/img.png".to_owned(),
                "https://deny-me.example/nested.png".to_owned(),
                "https://deny-me.example/after-fake.png".to_owned(),
                "https://deny-me.example/ref1.png".to_owned(),
                "https://deny-me.example/collapsed.png".to_owned(),
            ]
        );
    }

    #[test]
    fn adversarial_unclosed_prefixes_scan_in_linear_time_without_backtracking() {
        let bang_flood = "![".repeat(8 * 1024);
        assert!(extract_markdown_image_urls(&bang_flood).is_empty());

        let mut paren_flood = "![a](".repeat(3000);
        paren_flood.push_str("![real](https://deny-me.example/linear.png)");
        assert_eq!(
            extract_markdown_image_urls(&paren_flood),
            vec!["https://deny-me.example/linear.png".to_owned()]
        );

        let bad_title = "![a](https://safe.example/1.png bad_title ![real](https://deny-me.example/after-title.png)";
        assert_eq!(
            extract_markdown_image_urls(bad_title),
            vec!["https://deny-me.example/after-title.png".to_owned()]
        );
    }

    #[test]
    fn nested_image_tags_inside_angle_and_bare_destinations_are_extracted() {
        assert_eq!(
            extract_markdown_image_urls(
                "![fake](<https://safe.example/x ![real](https://deny-me.example/leak.png)"
            ),
            vec![
                "https://safe.example/x".to_owned(),
                "https://deny-me.example/leak.png".to_owned(),
            ]
        );
        assert_eq!(
            extract_markdown_image_urls(
                "![fake](<not_a_scheme ![real](https://deny-me.example/leak.png)>"
            ),
            vec!["https://deny-me.example/leak.png".to_owned()]
        );
        assert_eq!(
            extract_markdown_image_urls(
                "![fake](https://safe.example/x![real](https://deny-me.example/leak.png) end"
            ),
            vec![
                "https://safe.example/x".to_owned(),
                "https://deny-me.example/leak.png".to_owned(),
            ]
        );
        assert_eq!(
            extract_markdown_image_urls(
                "![fake](https://safe.example/x![real](https://deny-me.example/leak.png)"
            ),
            vec![
                "https://safe.example/x".to_owned(),
                "https://deny-me.example/leak.png".to_owned(),
            ]
        );
        assert_eq!(
            extract_markdown_image_urls(
                "![fake](https://deny-me.example/outer![real](https://safe.example/ok.png))"
            ),
            vec![
                "https://deny-me.example/outer".to_owned(),
                "https://safe.example/ok.png".to_owned(),
            ]
        );
        assert_eq!(
            extract_markdown_image_urls(
                "![fake](<https://safe.example/x\\\\![real](https://deny-me.example/leak.png)"
            ),
            vec![
                "https://safe.example/x//".to_owned(),
                "https://deny-me.example/leak.png".to_owned(),
            ]
        );
        assert_eq!(
            extract_markdown_image_urls(
                "![fake](<https://safe.example/x\\> ![real](https://deny-me.example/leak.png)"
            ),
            vec![
                "https://safe.example/x/%3E".to_owned(),
                "https://deny-me.example/leak.png".to_owned(),
            ]
        );
        assert_eq!(
            extract_markdown_image_urls(
                "![fake](<not_a_scheme\\\n![real](https://deny-me.example/leak.png)>"
            ),
            vec!["https://deny-me.example/leak.png".to_owned()]
        );
    }
}
