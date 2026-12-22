// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::sync::{OnceLock, RwLock};

use grdr_schema::health::{HealthText, token_id};
use grdr_strings::{BRAND_SHORT_NAME, Locale, MessageKey, lookup, lookup_by_id};
use serde::{Deserialize, Serialize};

static OS_LOCALE_TAG: OnceLock<String> = OnceLock::new();
static ACTIVE_LOCALE: RwLock<Option<Locale>> = RwLock::new(None);

const LOCALE_ENV_ORDER: [&str; 4] = ["GRDR_LOCALE", "LC_ALL", "LC_MESSAGES", "LANG"];
const INPUT_DECLARATION: &str = ".input";
const QUOTED_OPEN: &str = "{{";
const QUOTED_CLOSE: &str = "}}";
const BRAND_INPUT: &str = "brand";
const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 3_600;

/// The names a message declares with `.input`, in either the source (`{$name :type}`) or the
/// resolved (`{name}`) spelling.
fn declared_inputs(rendered: &str) -> BTreeSet<String> {
    rendered
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with(INPUT_DECLARATION))
        .filter_map(|line| {
            let after = line.split_once('{')?.1;
            let name: String = after
                .trim_start_matches('$')
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            (!name.is_empty()).then_some(name)
        })
        .collect()
}

/// Drops the `.input` declarations and the quoted-pattern braces of a MessageFormat 2 message
/// that has no selector, leaving the pattern with its `{name}` placeholders.
fn pattern_of(rendered: &str) -> String {
    let body: Vec<&str> = rendered
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with(INPUT_DECLARATION))
        .collect();
    let joined = body.join("\n");
    let trimmed = joined.trim();
    trimmed
        .strip_prefix(QUOTED_OPEN)
        .and_then(|rest| rest.strip_suffix(QUOTED_CLOSE))
        .unwrap_or(trimmed)
        .to_owned()
}

/// Renders a message in one pass over its pattern. Only a declared input is substituted, and a
/// substituted value is never scanned again, so a value such as `{target}` stays literal. The
/// declared input `brand` is the product short name unless the caller passes one.
#[must_use]
pub fn fill(template: String, args: &[(&str, &str)]) -> String {
    let declared = declared_inputs(&template);
    let pattern = pattern_of(&template);
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern.as_str();
    while let Some(open) = rest.find('{') {
        out.push_str(rest.get(..open).unwrap_or_default());
        let tail = rest.get(open..).unwrap_or_default();
        let name = tail
            .strip_prefix('{')
            .and_then(|after| after.split_once('}'))
            .map(|(name, _)| name);
        match name.filter(|n| declared.contains(*n)) {
            Some(name) => {
                let value = args
                    .iter()
                    .find(|(arg, _)| *arg == name)
                    .map(|(_, value)| *value)
                    .or_else(|| (name == BRAND_INPUT).then_some(BRAND_SHORT_NAME));
                match value {
                    Some(value) => out.push_str(value),
                    None => {
                        out.push('{');
                        out.push_str(name);
                        out.push('}');
                    }
                }
                rest = tail.get(name.len().saturating_add(2)..).unwrap_or_default();
            }
            None => {
                out.push('{');
                rest = tail.get(1..).unwrap_or_default();
            }
        }
    }
    out.push_str(rest);
    out
}

/// A language token and its arguments, kept apart from any rendered text so each reader sees
/// their own locale (D-69).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageRef {
    pub key: MessageKey,
    pub args: Vec<(String, String)>,
}

impl MessageRef {
    #[must_use]
    pub fn new(key: MessageKey, args: &[(&str, &str)]) -> Self {
        Self {
            key,
            args: args
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        }
    }

    #[must_use]
    pub fn render(&self, locale: Locale) -> String {
        let args: Vec<(&str, &str)> = self
            .args
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        say(locale, self.key, &args)
    }
}

#[must_use]
pub fn say(locale: Locale, key: MessageKey, args: &[(&str, &str)]) -> String {
    fill(lookup(locale, key), args)
}

/// One part of the text of a registered health condition or sensor reason code. `None` for a code
/// the registry does not list, so the caller shows the code itself.
#[must_use]
pub fn health_text(locale: Locale, code: &str, part: HealthText) -> Option<String> {
    lookup_by_id(locale, &token_id(code, part))
}

fn counted(locale: Locale, count: u64, one: MessageKey, other: MessageKey) -> String {
    let key = if count == 1 { one } else { other };
    say(locale, key, &[("count", &count.to_string())])
}

/// A length of time such as "10 minutes", in the largest whole unit.
#[must_use]
pub fn format_duration(locale: Locale, seconds: u64) -> String {
    if seconds >= SECONDS_PER_HOUR && seconds.is_multiple_of(SECONDS_PER_HOUR) {
        counted(
            locale,
            seconds / SECONDS_PER_HOUR,
            MessageKey::DurationHoursOne,
            MessageKey::DurationHoursOther,
        )
    } else if seconds >= SECONDS_PER_MINUTE && seconds.is_multiple_of(SECONDS_PER_MINUTE) {
        counted(
            locale,
            seconds / SECONDS_PER_MINUTE,
            MessageKey::DurationMinutesOne,
            MessageKey::DurationMinutesOther,
        )
    } else {
        counted(
            locale,
            seconds,
            MessageKey::DurationSecondsOne,
            MessageKey::DurationSecondsOther,
        )
    }
}

/// A time of day the way the viewer's locale writes it: 12-hour with AM or PM for en-US, 24-hour
/// for the others.
#[must_use]
pub fn format_clock(locale: Locale, hour: i8, minute: i8) -> String {
    let minute = format!("{minute:02}");
    if locale != Locale::EnUs {
        return say(
            locale,
            MessageKey::FormatClock24h,
            &[("hour", &format!("{hour:02}")), ("minute", &minute)],
        );
    }
    let (display_hour, period) = match hour {
        0 => (12, MessageKey::FormatClockAm),
        1..=11 => (hour, MessageKey::FormatClockAm),
        12 => (12, MessageKey::FormatClockPm),
        _ => (hour.saturating_sub(12), MessageKey::FormatClockPm),
    };
    say(
        locale,
        MessageKey::FormatClock12h,
        &[
            ("hour", &display_hour.to_string()),
            ("minute", &minute),
            ("period", &say(locale, period, &[])),
        ],
    )
}

/// Items joined as a list: "a", "a and b", "a, b, and c".
#[must_use]
pub fn format_list(locale: Locale, items: &[String]) -> String {
    match items {
        [] => String::new(),
        [only] => only.clone(),
        [first, second] => say(
            locale,
            MessageKey::ListPair,
            &[("first", first), ("second", second)],
        ),
        [rest @ .., last] => say(
            locale,
            MessageKey::ListTail,
            &[("rest", &rest.join(", ")), ("last", last)],
        ),
    }
}

/// Maps a language tag such as `de_DE.UTF-8` or `fr-CA` to a shipped locale.
#[must_use]
pub fn locale_from_tag(tag: &str) -> Option<Locale> {
    let lang = tag
        .split(['.', '@'])
        .next()
        .unwrap_or_default()
        .replace('_', "-")
        .to_ascii_lowercase();
    match lang.split('-').next().unwrap_or_default() {
        "en" => Some(Locale::EnUs),
        "de" => Some(Locale::DeDe),
        "fr" => Some(Locale::FrFr),
        "es" => Some(Locale::EsEs),
        "ja" => Some(Locale::JaJp),
        "ar" => Some(Locale::Ar),
        _ => None,
    }
}

/// Records the language tag the operating system reports. A program calls this once at start;
/// `detect_locale` falls back to it when no environment variable names a shipped locale.
pub fn set_os_locale_tag(tag: Option<String>) {
    if let Some(tag) = tag {
        let _ = OS_LOCALE_TAG.set(tag);
    }
}

/// Records the language the person picked in this program; it wins over everything else, and
/// every program this one starts is told the same language.
pub fn set_active_locale(locale: Locale) {
    if let Ok(mut guard) = ACTIVE_LOCALE.write() {
        *guard = Some(locale);
    }
}

/// The person's locale: the language picked in this program, then `GRDR_LOCALE`, then the usual POSIX variables, then the operating
/// system's language; English where none names a shipped locale.
#[must_use]
pub fn detect_locale() -> Locale {
    if let Some(active) = ACTIVE_LOCALE.read().ok().and_then(|guard| *guard) {
        return active;
    }
    LOCALE_ENV_ORDER
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .chain(OS_LOCALE_TAG.get().cloned())
        .find_map(|tag| locale_from_tag(&tag))
        .unwrap_or(Locale::EnUs)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DECLARED: &str =
        ".input {$agent :string}\n.input {$target :string}\n{{{$agent} on {$target}}}";

    #[test]
    fn every_registered_health_code_has_text_in_every_shipped_language() {
        let conditions = grdr_schema::health::ALL
            .iter()
            .map(|entry| entry.code().as_str());
        let reasons = grdr_schema::health::SensorReasonCode::ALL
            .iter()
            .map(|reason| reason.as_str());
        for code in conditions.chain(reasons) {
            for part in HealthText::ALL {
                let english = health_text(Locale::EnUs, code, part).expect("english text");
                assert!(!english.is_empty());
                for locale in Locale::SHIPPED {
                    let text = health_text(*locale, code, part).expect("shipped text");
                    assert!(
                        *locale == Locale::EnUs || text != english,
                        "{code} {part:?} is untranslated in {locale:?}"
                    );
                }
            }
        }
        assert_eq!(
            health_text(Locale::DeDe, "no-such-code", HealthText::Fix),
            None
        );
    }

    #[test]
    fn a_value_that_looks_like_a_placeholder_stays_literal() {
        let out = fill(
            DECLARED.replace('$', ""),
            &[("agent", "Bot {target}"), ("target", "/x")],
        );
        assert_eq!(out, "Bot {target} on /x");
    }

    #[test]
    fn an_undeclared_placeholder_is_left_alone() {
        let message = ".input {$agent :string}\n{{{$agent} {other}}}".replace('$', "");
        assert_eq!(
            fill(message, &[("agent", "A"), ("other", "X")]),
            "A {other}"
        );
    }

    #[test]
    fn the_declared_brand_is_the_product_name() {
        let message = ".input {$brand :string}\n{{{$brand} approval}}".replace('$', "");
        assert_eq!(fill(message, &[]), format!("{BRAND_SHORT_NAME} approval"));
    }

    #[test]
    fn durations_use_the_largest_whole_unit() {
        assert_eq!(format_duration(Locale::EnUs, 600), "10 minutes");
        assert_eq!(format_duration(Locale::EnUs, 60), "1 minute");
        assert_eq!(format_duration(Locale::EnUs, 2), "2 seconds");
        assert_eq!(format_duration(Locale::EnUs, 3_600), "1 hour");
    }

    #[test]
    fn lists_join_with_the_list_tokens() {
        let items = |n: usize| -> Vec<String> {
            ["a", "b", "c"]
                .iter()
                .take(n)
                .map(|s| (*s).to_owned())
                .collect()
        };
        assert_eq!(format_list(Locale::EnUs, &items(1)), "a");
        assert_eq!(format_list(Locale::EnUs, &items(2)), "a and b");
        assert_eq!(format_list(Locale::EnUs, &items(3)), "a, b, and c");
    }

    #[test]
    fn locale_tags_map_to_shipped_locales() {
        assert_eq!(locale_from_tag("de_DE.UTF-8"), Some(Locale::DeDe));
        assert_eq!(locale_from_tag("fr-CA"), Some(Locale::FrFr));
        assert_eq!(locale_from_tag("xx"), None);
    }
}
