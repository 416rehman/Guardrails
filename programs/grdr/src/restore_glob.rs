// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded, non-backtracking path glob matcher for `grdr restore --path`.

const MAX_GLOB_BYTES: usize = 512;
const MAX_GLOB_SEGMENTS: usize = 64;
const MAX_CLASS_ITEMS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GlobError {
    pub message: String,
}

impl GlobError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SegToken {
    Star,
    Question,
    Literal(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathSegment {
    AnyDepth,
    Match(Vec<SegToken>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchEnd {
    Exact,
    DirContents,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PathGlob {
    segments: Vec<PathSegment>,
    literal_prefix: Option<String>,
    match_end: MatchEnd,
}

impl PathGlob {
    pub(super) fn parse(raw: &str) -> Result<Self, GlobError> {
        if raw.trim().is_empty() {
            return Err(GlobError::new("path pattern must not be empty"));
        }
        if raw.len() > MAX_GLOB_BYTES {
            return Err(GlobError::new(format!(
                "path pattern exceeds {MAX_GLOB_BYTES} bytes"
            )));
        }
        if raw.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(GlobError::new(
                "path pattern must not contain control characters",
            ));
        }
        if is_absolute_or_drive_prefixed(raw) {
            return Err(GlobError::new(
                "path pattern must be relative to the workspace root",
            ));
        }
        let normalized = if cfg!(windows) {
            raw.replace('\\', "/")
        } else if raw.contains('\\') {
            return Err(GlobError::new(
                "path pattern must use '/' as the path separator",
            ));
        } else {
            raw.to_owned()
        };

        let mut segments = Vec::new();
        let mut literal_parts = Vec::new();
        let mut has_wildcard = false;

        for part in normalized.split('/') {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                return Err(GlobError::new("path pattern must not contain '..'"));
            }
            if segments.len() >= MAX_GLOB_SEGMENTS {
                return Err(GlobError::new(format!(
                    "path pattern exceeds {MAX_GLOB_SEGMENTS} segments"
                )));
            }
            if part == "**" {
                has_wildcard = true;
                if !matches!(segments.last(), Some(PathSegment::AnyDepth)) {
                    segments.push(PathSegment::AnyDepth);
                }
                continue;
            }
            let (tokens, part_wildcard) = parse_segment(part)?;
            if part_wildcard {
                has_wildcard = true;
            } else {
                literal_parts.push(fold_case_str(part));
            }
            segments.push(PathSegment::Match(tokens));
        }

        if segments.is_empty() {
            return Err(GlobError::new("path pattern must name at least one path"));
        }
        let match_end = if normalized.ends_with('/') {
            MatchEnd::DirContents
        } else {
            MatchEnd::Exact
        };
        let literal_prefix = (!has_wildcard).then(|| literal_parts.join("/"));
        Ok(Self {
            segments,
            literal_prefix,
            match_end,
        })
    }

    pub(super) fn matches(&self, rel_path: &str) -> bool {
        if let Some(prefix) = &self.literal_prefix {
            let folded = fold_case_str(rel_path);
            let is_descendant = folded
                .strip_prefix(prefix.as_str())
                .is_some_and(|rest| rest.starts_with('/'));
            return match self.match_end {
                MatchEnd::Exact => folded == *prefix || is_descendant,
                MatchEnd::DirContents => is_descendant,
            };
        }
        let path_segs: Vec<Vec<char>> = rel_path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| fold_case_str(s).chars().collect())
            .collect();
        match_segments(&self.segments, &path_segs, self.match_end)
    }
}

fn is_absolute_or_drive_prefixed(raw: &str) -> bool {
    if raw.starts_with('/') || raw.starts_with('\\') {
        return true;
    }
    let mut chars = raw.chars();
    matches!((chars.next(), chars.next()), (Some(c), Some(':')) if c.is_ascii_alphabetic())
}

fn fold_case_str(raw: &str) -> String {
    if cfg!(any(windows, target_os = "macos")) {
        raw.to_lowercase()
    } else {
        raw.to_owned()
    }
}

fn fold_case_single_char(ch: char) -> Result<char, GlobError> {
    if !cfg!(any(windows, target_os = "macos")) {
        return Ok(ch);
    }
    let mut lower = ch.to_lowercase();
    let Some(first) = lower.next() else {
        return Ok(ch);
    };
    if lower.next().is_some() {
        return Err(GlobError::new(
            "character class does not support characters with multi-character case folding",
        ));
    }
    Ok(first)
}

fn push_folded_literal(tokens: &mut Vec<SegToken>, ch: char) {
    if cfg!(any(windows, target_os = "macos")) {
        for folded in ch.to_lowercase() {
            tokens.push(SegToken::Literal(folded));
        }
    } else {
        tokens.push(SegToken::Literal(ch));
    }
}

fn parse_segment(part: &str) -> Result<(Vec<SegToken>, bool), GlobError> {
    let chars: Vec<char> = part.chars().collect();
    let mut tokens = Vec::new();
    let mut wildcard = false;
    let mut idx = 0;

    while let Some(&ch) = chars.get(idx) {
        idx = idx.saturating_add(1);
        match ch {
            '*' => {
                wildcard = true;
                if !matches!(tokens.last(), Some(SegToken::Star)) {
                    tokens.push(SegToken::Star);
                }
            }
            '?' => {
                wildcard = true;
                tokens.push(SegToken::Question);
            }
            '[' => {
                wildcard = true;
                let (class, next_idx) = parse_char_class(&chars, idx)?;
                tokens.push(class);
                idx = next_idx;
            }
            other => push_folded_literal(&mut tokens, other),
        }
    }
    Ok((tokens, wildcard))
}

fn parse_char_class(chars: &[char], start: usize) -> Result<(SegToken, usize), GlobError> {
    let mut idx = start;
    let negated = match chars.get(idx) {
        Some('!') | Some('^') => {
            idx = idx.saturating_add(1);
            true
        }
        _ => false,
    };
    let mut ranges = Vec::new();
    let mut first = true;

    while let Some(&ch) = chars.get(idx) {
        idx = idx.saturating_add(1);
        if ch == ']' && !first {
            if ranges.is_empty() {
                return Err(GlobError::new("character class must not be empty"));
            }
            return Ok((SegToken::Class { negated, ranges }, idx));
        }
        first = false;
        if ranges.len() >= MAX_CLASS_ITEMS {
            return Err(GlobError::new(format!(
                "character class exceeds {MAX_CLASS_ITEMS} entries"
            )));
        }
        let lo = fold_case_single_char(ch)?;
        if chars.get(idx) == Some(&'-')
            && let Some(&end_raw) = chars.get(idx.saturating_add(1))
            && end_raw != ']'
        {
            idx = idx.saturating_add(2);
            let hi = fold_case_single_char(end_raw)?;
            if lo > hi {
                return Err(GlobError::new("character class range is reversed"));
            }
            ranges.push((lo, hi));
        } else {
            ranges.push((lo, lo));
        }
    }
    Err(GlobError::new("unclosed '[' in path pattern"))
}

fn match_segments(pattern: &[PathSegment], path: &[Vec<char>], match_end: MatchEnd) -> bool {
    let cols = path.len().saturating_add(1);
    let mut dp = vec![false; cols];
    if let Some(first) = dp.get_mut(0) {
        *first = true;
    }

    for (idx, seg) in pattern.iter().enumerate() {
        let mut next = vec![false; cols];
        let is_last = idx.saturating_add(1) == pattern.len();
        match seg {
            PathSegment::AnyDepth => {
                let require_child = is_last && match_end == MatchEnd::Exact;
                let mut seen = false;
                for (j, slot) in next.iter_mut().enumerate() {
                    if !require_child && dp.get(j).copied().unwrap_or(false) {
                        seen = true;
                    }
                    *slot = seen;
                    if require_child && dp.get(j).copied().unwrap_or(false) {
                        seen = true;
                    }
                }
            }
            PathSegment::Match(tokens) => {
                for (j, path_seg) in path.iter().enumerate() {
                    let prev_ok = dp.get(j).copied().unwrap_or(false);
                    if prev_ok
                        && match_segment(tokens, path_seg)
                        && let Some(slot) = next.get_mut(j.saturating_add(1))
                    {
                        *slot = true;
                    }
                }
            }
        }
        dp = next;
    }
    match match_end {
        MatchEnd::Exact => dp.get(path.len()).copied().unwrap_or(false),
        MatchEnd::DirContents => dp
            .get(1..path.len())
            .is_some_and(|prefixes| prefixes.iter().any(|&ok| ok)),
    }
}

fn match_segment(tokens: &[SegToken], text: &[char]) -> bool {
    let mut ti = 0;
    let mut si = 0;
    let mut star_ti: Option<usize> = None;
    let mut star_si = 0;

    while si < text.len() {
        let ch = match text.get(si) {
            Some(&c) => c,
            None => return false,
        };
        match tokens.get(ti) {
            Some(SegToken::Star) => {
                star_ti = Some(ti);
                star_si = si;
                ti = ti.saturating_add(1);
            }
            Some(token) if token_matches(token, ch) => {
                ti = ti.saturating_add(1);
                si = si.saturating_add(1);
            }
            _ => {
                let Some(saved_ti) = star_ti else {
                    return false;
                };
                star_si = star_si.saturating_add(1);
                si = star_si;
                ti = saved_ti.saturating_add(1);
            }
        }
    }
    while matches!(tokens.get(ti), Some(SegToken::Star)) {
        ti = ti.saturating_add(1);
    }
    ti == tokens.len()
}

fn token_matches(token: &SegToken, ch: char) -> bool {
    match token {
        SegToken::Star => true,
        SegToken::Question => true,
        SegToken::Literal(expected) => ch == *expected,
        SegToken::Class { negated, ranges } => {
            let hit = ranges.iter().any(|(lo, hi)| *lo <= ch && ch <= *hi);
            if *negated { !hit } else { hit }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_globs_and_directory_prefixes() {
        let deep = PathGlob::parse("sub/**").unwrap();
        assert!(!deep.matches("sub"));
        assert!(deep.matches("sub/b.txt"));
        assert!(deep.matches("sub/a/b.txt"));
        assert!(!deep.matches("sub2/b.txt"));
        assert!(!deep.matches("a.txt"));

        let trailing_slash = PathGlob::parse("sub/").unwrap();
        assert!(!trailing_slash.matches("sub"));
        assert!(trailing_slash.matches("sub/b.txt"));
        assert!(trailing_slash.matches("sub/a/b.txt"));
        assert!(!trailing_slash.matches("sub2/b.txt"));

        let deep_slash = PathGlob::parse("src/**/").unwrap();
        assert!(!deep_slash.matches("src"));
        assert!(deep_slash.matches("src/lib.rs"));
        assert!(deep_slash.matches("src/a/lib.rs"));

        let wildcard_dir = PathGlob::parse("src/a*/").unwrap();
        assert!(!wildcard_dir.matches("src/alpha"));
        assert!(wildcard_dir.matches("src/alpha/file.rs"));

        let any_file = PathGlob::parse("**").unwrap();
        assert!(any_file.matches("a.txt"));
        assert!(any_file.matches("sub/b.txt"));
        assert!(!any_file.matches(""));

        let ext = PathGlob::parse("**/*.rs").unwrap();
        assert!(ext.matches("main.rs"));
        assert!(ext.matches("src/lib.rs"));
        assert!(ext.matches("a/b/c.rs"));
        assert!(!ext.matches("src/lib.txt"));

        let top = PathGlob::parse("*.txt").unwrap();
        assert!(top.matches("a.txt"));
        assert!(!top.matches("sub/b.txt"));

        let dir = PathGlob::parse("sub").unwrap();
        assert!(dir.matches("sub"));
        assert!(dir.matches("sub/b.txt"));
        assert!(!dir.matches("sub2/b.txt"));

        let mid = PathGlob::parse("a/**/c.txt").unwrap();
        assert!(mid.matches("a/c.txt"));
        assert!(mid.matches("a/b/c.txt"));
        assert!(mid.matches("a/b/d/c.txt"));
        assert!(!mid.matches("a/b/c.rs"));

        let class = PathGlob::parse("[a-c].txt").unwrap();
        assert!(class.matches("b.txt"));
        assert!(!class.matches("d.txt"));

        let neg = PathGlob::parse("[!a].txt").unwrap();
        assert!(!neg.matches("a.txt"));
        assert!(neg.matches("b.txt"));
    }

    #[test]
    fn rejects_traversal_absolute_and_malformed_patterns() {
        for bad in [
            "",
            "   ",
            "/etc/passwd",
            "\\windows\\system32",
            "C:/secret.txt",
            "../outside.txt",
            "sub/../../outside.txt",
            "sub/[abc",
            "sub/[z-a].txt",
            "a\0b",
        ] {
            assert!(PathGlob::parse(bad).is_err(), "should reject `{bad}`");
        }
    }

    #[test]
    fn preserves_full_unicode_case_folding_for_literals_and_classes() {
        let dotted = PathGlob::parse("İ?.txt").unwrap();
        assert!(!dotted.matches("i.txt"));
        assert!(!dotted.matches("ix.txt"));
        if cfg!(any(windows, target_os = "macos")) {
            assert!(dotted.matches("i\u{0307}x.txt"));
            assert!(PathGlob::parse("[İ].txt").is_err());
        } else {
            assert!(dotted.matches("İx.txt"));
            assert!(PathGlob::parse("[İ].txt").unwrap().matches("İ.txt"));
        }
    }
}
