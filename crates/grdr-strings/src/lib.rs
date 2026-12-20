// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod generated;

use thiserror::Error;

pub use generated::{
    BRAND_NAME, BRAND_SHORT_NAME, ICONS, IconRegistryEntry, Locale, MessageKey, PRESENTATIONS,
    PresentationRegistryEntry, english_by_id, format_for_locale, lookup, resolve_mf2_template,
    translated_by_id,
};

/// Errors returned by the localized string catalog (`GRDR-STR-*`).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum StringsError {
    #[error("{code}: unsupported locale '{locale}'")]
    UnsupportedLocale { code: &'static str, locale: String },
}

impl Locale {
    pub fn parse(raw: &str) -> Result<Self, StringsError> {
        Self::parse_tag(raw).ok_or_else(|| StringsError::UnsupportedLocale {
            code: "GRDR-STR-0001",
            locale: raw.to_owned(),
        })
    }
}

/// Renders the token `id` for `locale`, or `None` when no such token exists. For a token named
/// by data (a declared setup step) rather than by a [`MessageKey`].
#[must_use]
pub fn lookup_by_id(locale: Locale, id: &str) -> Option<String> {
    if let Some(translated) = translated_by_id(locale, id) {
        return Some(resolve_mf2_template(translated, None, locale));
    }
    english_by_id(id)
        .map(|english| format_for_locale(locale, &resolve_mf2_template(english, None, locale)))
}

/// True for zero-width, direction-changing and control characters that can make text look like something else.
#[must_use]
pub fn is_hidden_or_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    ) || (ch.is_control() && ch != ' ')
}

/// True when `raw` holds an escape sequence or a character [`is_hidden_or_control`] flags; tab and newline are not flagged.
#[must_use]
pub fn has_hidden_chars(raw: &str) -> bool {
    raw.chars()
        .any(|ch| ch == '\x1b' || (!matches!(ch, '\t' | '\n' | '\r') && is_hidden_or_control(ch)))
}

/// Strips ANSI escape sequences, directional overrides, and C0/C1 control characters.
#[must_use]
pub fn sanitize_untrusted_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek().copied() == Some('\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            out.push(' ');
            continue;
        }
        if is_hidden_or_control(ch) {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pseudo_locales_preserve_semantics_and_isolate_rtl() {
        let rtl = lookup(Locale::ArXb, MessageKey::NavHome);
        assert!(rtl.starts_with('\u{2066}') && rtl.ends_with('\u{2069}'));
        assert!(lookup(Locale::EnXa, MessageKey::NavRules).contains("Rules"));
        assert!(lookup(Locale::JaXc, MessageKey::NavPrivacy).starts_with('「'));
        assert_eq!(Locale::ArXb.direction(), "rtl");
    }

    #[test]
    fn flags_hidden_and_direction_changing_characters() {
        assert!(has_hidden_chars("rm\u{202E}-rf"));
        assert!(has_hidden_chars("a\u{200B}b"));
        assert!(has_hidden_chars("\x1b[31mred"));
        assert!(!has_hidden_chars("git status\n\tls ~/.ssh"));
        assert!(!has_hidden_chars("\u{05E9}\u{05DC}\u{05D5}\u{05DD}"));
    }

    #[test]
    fn sanitizes_bidi_and_control_characters() {
        let dirty = "\x1b[31mrm\x1b[0m\u{202E}-rf\u{061C}\u{200B}\u{200C}\u{200D}\u{2028}\u{2029}\u{2060}\u{2063}\u{FEFF}\x1b]0;title\x07\n~/.ssh";
        let clean = sanitize_untrusted_text(dirty);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains("[31m"));
        assert!(!clean.contains("title"));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains('\u{061C}'));
        assert!(!clean.contains('\u{200B}'));
        assert!(!clean.contains('\u{200C}'));
        assert!(!clean.contains('\u{200D}'));
        assert!(!clean.contains('\u{2028}'));
        assert!(!clean.contains('\u{2029}'));
        assert!(!clean.contains('\u{2060}'));
        assert!(!clean.contains('\u{2063}'));
        assert!(!clean.contains('\u{FEFF}'));
        assert!(!clean.contains('\n'));
        assert!(clean.contains("~/.ssh"));
    }

    #[test]
    fn unknown_locale_returns_error_code() {
        let err = Locale::parse("xx-UNKNOWN").expect_err("expected unsupported locale");
        assert!(err.to_string().contains("GRDR-STR-0001"));
    }
}
