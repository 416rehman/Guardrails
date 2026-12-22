// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Sensor coverage gaps from the daemon's `Status` reply, shown in the reader's language.

use grdr_schema::health::{HealthCode, HealthText, SENSOR_REDUCED, SENSOR_UNAVAILABLE};
use grdr_strings::{Locale, sanitize_untrusted_text};
use grdr_ui_model::{detect_locale, health_text};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const KEY_WIDTH: usize = crate::cli_term::TERM_KEY_WIDTH;
const LEFT_TO_RIGHT_ISOLATE: char = '\u{2066}';
const POP_ISOLATE: char = '\u{2069}';

#[derive(Deserialize)]
struct SensorReport {
    source: String,
    coverage: Coverage,
}

#[derive(Deserialize)]
#[serde(tag = "state", content = "reason", rename_all = "snake_case")]
enum Coverage {
    Full,
    Reduced(Reason),
    Unavailable(Reason),
}

#[derive(Deserialize)]
struct Reason {
    code: String,
    #[serde(default)]
    baseline: bool,
}

/// A sensor below full coverage: the condition the daemon raised and the reason code behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SensorGap {
    pub(crate) source: String,
    pub(crate) condition: HealthCode,
    pub(crate) reason: String,
    #[serde(skip)]
    pub(crate) baseline: bool,
}

impl SensorReport {
    fn into_gap(self) -> Option<SensorGap> {
        let (condition, reason) = match self.coverage {
            Coverage::Full => return None,
            Coverage::Reduced(reason) => (SENSOR_REDUCED, reason),
            Coverage::Unavailable(reason) => (SENSOR_UNAVAILABLE, reason),
        };
        Some(SensorGap {
            source: self.source,
            condition,
            reason: reason.code,
            baseline: reason.baseline,
        })
    }
}

impl SensorGap {
    /// The reason's own text, then the condition's, then the condition code.
    fn text(&self, locale: Locale, part: HealthText) -> String {
        health_text(locale, &self.reason, part)
            .or_else(|| health_text(locale, self.condition.as_str(), part))
            .unwrap_or_else(|| self.condition.as_str().to_owned())
    }

    fn meaning(&self, locale: Locale) -> String {
        self.text(locale, HealthText::Meaning)
    }

    /// The source and what is wrong with it, on one line.
    pub(crate) fn summary(&self, locale: Locale) -> String {
        format!(
            "{}: {}",
            sanitize_untrusted_text(&self.source),
            self.meaning(locale)
        )
    }

    /// What to do about it.
    pub(crate) fn fix(&self, locale: Locale) -> String {
        self.text(locale, HealthText::Fix)
    }

    fn render(&self, locale: Locale) -> String {
        let source = sanitize_untrusted_text(&self.source);
        let label = format!("{LEFT_TO_RIGHT_ISOLATE}{source}{POP_ISOLATE}");
        let indent = " ".repeat(KEY_WIDTH.saturating_add(1));
        format!(
            "{label:<KEY_WIDTH$} {}\n{indent}{}\n{indent}{}",
            self.meaning(locale),
            self.text(locale, HealthText::Cause),
            self.fix(locale),
        )
    }
}

/// The sensors below full coverage in a `Status` reply's details. A reply that carries no
/// readable sensor list yields none.
pub(crate) fn gaps_from_details(details: &Value) -> Vec<SensorGap> {
    details
        .get("sensors")
        .and_then(|sensors| Vec::<SensorReport>::deserialize(sensors).ok())
        .unwrap_or_default()
        .into_iter()
        .filter_map(SensorReport::into_gap)
        .collect()
}

/// One block per gap, each as meaning, cause and fix in the reader's language.
pub(crate) fn render_gaps(gaps: &[SensorGap]) -> Vec<String> {
    #[cfg(windows)]
    grdr_ui_model::set_os_locale_tag(grdr_peer_os::windows_user_locale_tag());
    let locale = detect_locale();
    gaps.iter().map(|gap| gap.render(locale)).collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn details() -> Value {
        json!({ "sensors": [
            { "source": "linux-ebpf", "coverage": { "state": "unavailable", "reason": {
                "code": "ring_buffer_not_attached", "detail": "private implementation detail"
            } } },
            { "source": "linux-procfs", "coverage": { "state": "reduced", "reason": {
                "code": "procfs_poll_only", "detail": ""
            } } },
            { "source": "etw", "coverage": { "state": "full" } }
        ] })
    }

    #[test]
    fn only_sensors_below_full_coverage_are_gaps() {
        let gaps = gaps_from_details(&details());
        let [unavailable, reduced] = gaps.as_slice() else {
            panic!("expected two gaps, got {gaps:?}");
        };
        assert_eq!(unavailable.condition, SENSOR_UNAVAILABLE);
        assert_eq!(unavailable.reason, "ring_buffer_not_attached");
        assert_eq!(reduced.condition, SENSOR_REDUCED);
        assert!(gaps_from_details(&json!({})).is_empty());
        assert!(gaps_from_details(&json!({ "sensors": "unreadable" })).is_empty());
    }

    #[test]
    fn a_gap_reads_in_the_requested_language_and_never_shows_the_detail() {
        let gap = &gaps_from_details(&details())[0];
        let english = gap.render(Locale::EnUs);
        assert!(
            english.contains("Live activity feed not connected"),
            "{english}"
        );
        assert!(!english.contains("private implementation detail"));
        let german = gap.render(Locale::DeDe);
        assert!(
            german.contains("Live-Aktivitätsquelle nicht verbunden"),
            "{german}"
        );
        assert_ne!(english, german);
        assert_eq!(german.lines().count(), 3);
    }

    #[test]
    fn an_unregistered_reason_falls_back_to_the_condition_and_the_source_is_inert() {
        let gap = SensorGap {
            source: "linux-ebpf".to_owned(),
            condition: SENSOR_UNAVAILABLE,
            reason: "from_a_newer_daemon".to_owned(),
            baseline: false,
        };
        assert_eq!(gap.meaning(Locale::EnUs), "Sensor unavailable");
        let hostile = SensorGap {
            source: "x\u{202e}y".to_owned(),
            condition: SENSOR_REDUCED,
            reason: "\u{1b}[31mred".to_owned(),
            baseline: false,
        };
        assert_eq!(hostile.meaning(Locale::EnUs), "Reduced sensor coverage");
        assert!(!hostile.render(Locale::EnUs).contains('\u{1b}'));
        assert!(!hostile.render(Locale::EnUs).contains('\u{202e}'));
    }

    #[test]
    fn a_gap_is_baseline_only_when_the_daemon_marks_it_so() {
        let sensor = |source: &str, state: &str, code: &str, baseline: bool| {
            json!({
                "source": source,
                "coverage": { "state": state, "reason": { "code": code, "detail": "", "baseline": baseline } },
            })
        };
        let marked = json!({ "sensors": [
            sensor("linux-ebpf", "unavailable", "ring_buffer_not_attached", true),
        ] });
        let gaps = gaps_from_details(&marked);
        assert_eq!(gaps.len(), 1);
        assert!(gaps[0].baseline);

        let mixed = json!({ "sensors": [
            sensor("linux-ebpf", "unavailable", "ring_buffer_not_attached", true),
            sensor("linux-ebpf", "reduced", "a_future_code", false),
        ] });
        assert!(!gaps_from_details(&mixed).iter().all(|gap| gap.baseline));

        let old_daemon = json!({ "sensors": [
            { "source": "s", "coverage": { "state": "reduced", "reason": { "code": "procfs_poll_only" } } },
        ] });
        assert!(!gaps_from_details(&old_daemon)[0].baseline);
    }
}
