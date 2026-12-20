// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Linear-time Markdown inline image destination `(...)` and optional title parser (`D-16`, `D-28`).

use grdr_schema::limits::ResponseScanLimits;

use crate::response_markdown_refs::{could_be_external_url_prefix, looks_like_external_scheme};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartOrigin {
    Local(usize),
    Carried,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EscapePhase {
    Normal,
    Escaped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WsLineBreak {
    SameLine,
    OneNewline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TitleLineState {
    Inline,
    AfterNewline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TitleState {
    closer: char,
    escape: EscapePhase,
    line_state: TitleLineState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParenPhase {
    LeadingWs(WsLineBreak),
    AngleUrl(EscapePhase),
    BareUrl,
    AfterUrl(WsLineBreak),
    InTitle(TitleState),
    AfterTitle(WsLineBreak),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParenCapture {
    origin: StartOrigin,
    alt_end: usize,
    paren_start: usize,
    url_start: usize,
    url_end: usize,
    depth: usize,
    phase: ParenPhase,
}

pub(crate) enum ParenStep {
    Continue,
    EmitUrl { url_start: usize, url_end: usize },
    EmitUrlAndEnterAlt { url_start: usize, url_end: usize },
    AbortAdvance,
    AbortReplay,
}

impl StartOrigin {
    pub(crate) fn anchor_or(self, fallback: usize, len: usize, max_open_keep: usize) -> usize {
        match self {
            Self::Local(pos) if len.saturating_sub(pos) <= max_open_keep => pos,
            Self::Local(_) | Self::Carried => fallback,
        }
    }
}

impl ParenCapture {
    pub(crate) fn new(
        origin: StartOrigin,
        alt_end: usize,
        paren_start: usize,
        next: usize,
    ) -> Self {
        Self {
            origin,
            alt_end,
            paren_start,
            url_start: next,
            url_end: next,
            depth: 0,
            phase: ParenPhase::LeadingWs(WsLineBreak::SameLine),
        }
    }

    pub(crate) fn open_anchor(&self, len: usize, max_open_keep: usize) -> usize {
        self.origin.anchor_or(self.alt_end, len, max_open_keep)
    }

    pub(crate) fn step(
        &mut self,
        limits: &ResponseScanLimits,
        s: &str,
        idx: usize,
        ch: char,
        next: usize,
    ) -> ParenStep {
        if idx.saturating_sub(self.paren_start) > limits.max_paren_span_len {
            return ParenStep::AbortReplay;
        }
        match self.phase {
            ParenPhase::LeadingWs(mut lb) => {
                if let Some(step) = step_ws_break(&mut lb, ch) {
                    self.phase = ParenPhase::LeadingWs(lb);
                    return step;
                }
                match ch {
                    '<' => {
                        self.url_start = next;
                        self.phase = ParenPhase::AngleUrl(EscapePhase::Normal);
                        ParenStep::Continue
                    }
                    'h' | 'H' | '/' => {
                        self.url_start = idx;
                        self.phase = ParenPhase::BareUrl;
                        ParenStep::Continue
                    }
                    _ => ParenStep::AbortReplay,
                }
            }
            ParenPhase::AngleUrl(escape) => {
                self.step_angle_url(limits.max_parsed_url_len, s, idx, escape, ch, next)
            }
            ParenPhase::BareUrl => self.step_bare_url(limits.max_parsed_url_len, s, idx, ch, next),
            ParenPhase::AfterUrl(mut lb) => {
                if let Some(step) = step_ws_break(&mut lb, ch) {
                    self.phase = ParenPhase::AfterUrl(lb);
                    return step;
                }
                match ch {
                    ')' => ParenStep::EmitUrl {
                        url_start: self.url_start,
                        url_end: self.url_end,
                    },
                    '"' | '\'' | '(' => {
                        let closer = if ch == '(' { ')' } else { ch };
                        self.phase = ParenPhase::InTitle(TitleState {
                            closer,
                            escape: EscapePhase::Normal,
                            line_state: TitleLineState::Inline,
                        });
                        ParenStep::Continue
                    }
                    _ => ParenStep::AbortReplay,
                }
            }
            ParenPhase::InTitle(title) => self.step_in_title(s, next, title, ch),
            ParenPhase::AfterTitle(mut lb) => {
                if let Some(step) = step_ws_break(&mut lb, ch) {
                    self.phase = ParenPhase::AfterTitle(lb);
                    return step;
                }
                if ch == ')' {
                    ParenStep::EmitUrl {
                        url_start: self.url_start,
                        url_end: self.url_end,
                    }
                } else {
                    ParenStep::AbortReplay
                }
            }
        }
    }

    fn step_angle_url(
        &mut self,
        max_url_len: usize,
        s: &str,
        idx: usize,
        escape: EscapePhase,
        ch: char,
        next: usize,
    ) -> ParenStep {
        if idx.saturating_sub(self.url_start) > max_url_len || ch == '\n' {
            return ParenStep::AbortReplay;
        }
        if escape == EscapePhase::Escaped {
            self.phase = ParenPhase::AngleUrl(EscapePhase::Normal);
            return ParenStep::Continue;
        }
        match ch {
            '\\' => {
                self.phase = ParenPhase::AngleUrl(EscapePhase::Escaped);
                ParenStep::Continue
            }
            '<' => ParenStep::AbortReplay,
            '!' if starts_bang_bracket(s, next) => ParenStep::EmitUrlAndEnterAlt {
                url_start: self.url_start,
                url_end: idx,
            },
            '>' => {
                let raw = s.get(self.url_start..idx).unwrap_or("");
                if !looks_like_external_scheme(raw) {
                    return ParenStep::AbortAdvance;
                }
                self.url_end = idx;
                self.phase = ParenPhase::AfterUrl(WsLineBreak::SameLine);
                ParenStep::Continue
            }
            _ => ParenStep::Continue,
        }
    }

    fn step_bare_url(
        &mut self,
        max_url_len: usize,
        s: &str,
        idx: usize,
        ch: char,
        next: usize,
    ) -> ParenStep {
        match ch {
            '(' => {
                self.depth = self.depth.saturating_add(1);
                ParenStep::Continue
            }
            ')' if self.depth == 0 => ParenStep::EmitUrl {
                url_start: self.url_start,
                url_end: idx,
            },
            ')' => {
                self.depth = self.depth.saturating_sub(1);
                ParenStep::Continue
            }
            ' ' | '\t' | '\r' | '\n' => {
                let raw = s.get(self.url_start..idx).unwrap_or("");
                if self.depth > 0 || !looks_like_external_scheme(raw) {
                    return ParenStep::AbortReplay;
                }
                let lb = if ch == '\n' {
                    WsLineBreak::OneNewline
                } else {
                    WsLineBreak::SameLine
                };
                self.url_end = idx;
                self.phase = ParenPhase::AfterUrl(lb);
                ParenStep::Continue
            }
            '!' if starts_bang_bracket(s, next) => ParenStep::EmitUrlAndEnterAlt {
                url_start: self.url_start,
                url_end: idx,
            },
            _ => {
                let candidate = s.get(self.url_start..next).unwrap_or("");
                if candidate.len() > max_url_len || !could_be_external_url_prefix(candidate) {
                    ParenStep::AbortReplay
                } else {
                    ParenStep::Continue
                }
            }
        }
    }

    fn step_in_title(
        &mut self,
        s: &str,
        next: usize,
        mut title: TitleState,
        ch: char,
    ) -> ParenStep {
        if title.escape == EscapePhase::Escaped {
            title.escape = EscapePhase::Normal;
            title.line_state = TitleLineState::Inline;
            self.phase = ParenPhase::InTitle(title);
            return ParenStep::Continue;
        }
        if ch == '\\' {
            title.escape = EscapePhase::Escaped;
            title.line_state = TitleLineState::Inline;
            self.phase = ParenPhase::InTitle(title);
            return ParenStep::Continue;
        }
        if ch == title.closer {
            self.phase = ParenPhase::AfterTitle(WsLineBreak::SameLine);
            return ParenStep::Continue;
        }
        if ch == '(' && title.closer == ')' {
            return ParenStep::AbortReplay;
        }
        if ch == '!' && starts_bang_bracket(s, next) {
            return ParenStep::EmitUrlAndEnterAlt {
                url_start: self.url_start,
                url_end: self.url_end,
            };
        }
        title.line_state = if ch == '\n' {
            if title.line_state == TitleLineState::AfterNewline {
                return ParenStep::AbortAdvance;
            }
            TitleLineState::AfterNewline
        } else if matches!(ch, ' ' | '\t' | '\r') {
            title.line_state
        } else {
            TitleLineState::Inline
        };
        self.phase = ParenPhase::InTitle(title);
        ParenStep::Continue
    }
}

pub(crate) fn starts_bang_bracket(s: &str, after_bang: usize) -> bool {
    s.get(after_bang..).is_some_and(|t| t.starts_with('['))
}

fn step_ws_break(lb: &mut WsLineBreak, ch: char) -> Option<ParenStep> {
    match ch {
        ' ' | '\t' | '\r' => Some(ParenStep::Continue),
        '\n' if *lb == WsLineBreak::SameLine => {
            *lb = WsLineBreak::OneNewline;
            Some(ParenStep::Continue)
        }
        '\n' => Some(ParenStep::AbortAdvance),
        _ => None,
    }
}
