// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The ways text leaves a record: secret-key masking, capture-level redaction, bounded
//! multi-line policy source, free-text metadata, and cleaned identifiers. Every export writer
//! reads text through here so no path skips redaction or secret scrubbing.

use grdr_model::{SecretMarkerError, SecretMarkerPack, default_secret_markers};
use grdr_schema::mapping::MappingManifest;
use serde_json::Value;

use crate::ExportError;
use crate::mapping::native_manifest;
use crate::redaction::{
    RedactionPolicy, cedar_rule_max_chars, export_field_max_chars, metadata_redaction_placeholder,
    redact_untrusted_text, strip_control_and_bidi_full, strip_control_and_bidi_multiline_full,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldMode {
    Clean,
    FreeText,
    Redact,
    SecretKey,
    Multiline,
}

pub(crate) struct Scrub {
    policy: RedactionPolicy,
    max_chars: usize,
    cedar_max_chars: Result<usize, String>,
    markers: Result<&'static SecretMarkerPack, SecretMarkerError>,
}

impl Scrub {
    pub(crate) fn new(policy: RedactionPolicy) -> Self {
        Self {
            policy,
            max_chars: export_field_max_chars(),
            cedar_max_chars: cedar_rule_max_chars(),
            markers: default_secret_markers(),
        }
    }

    pub(crate) fn redact(&self, raw: &str) -> String {
        redact_untrusted_text(raw, self.policy)
    }

    pub(crate) fn clean(&self, raw: &str) -> String {
        let cleaned = strip_control_and_bidi_full(raw);
        let scrubbed = match &self.markers {
            Ok(pack) => pack.scrub(&cleaned),
            Err(_) => return metadata_redaction_placeholder(raw),
        };
        scrubbed
            .chars()
            .take(self.max_chars)
            .collect::<String>()
            .trim()
            .to_owned()
    }

    pub(crate) fn clean_free_text(&self, raw: &str) -> String {
        if self.policy == RedactionPolicy::MetadataOnly {
            return metadata_redaction_placeholder(raw);
        }
        self.clean(raw)
    }

    fn clean_multiline(&self, raw: &str) -> String {
        if self.policy == RedactionPolicy::MetadataOnly {
            return metadata_redaction_placeholder(raw);
        }
        match (&self.markers, &self.cedar_max_chars) {
            (Ok(pack), Ok(max)) => {
                let cleaned = strip_control_and_bidi_multiline_full(raw);
                pack.scrub(&cleaned).chars().take(*max).collect()
            }
            _ => metadata_redaction_placeholder(raw),
        }
    }

    fn mask_secret_key(&self, raw: &str) -> String {
        if self.policy == RedactionPolicy::MetadataOnly {
            return metadata_redaction_placeholder(raw);
        }
        match &self.markers {
            Ok(pack) => pack.replacement.clone(),
            Err(_) => metadata_redaction_placeholder(raw),
        }
    }

    /// Scrubs every string of a native record rooted at `root_path`.
    pub(crate) fn sanitize_record_at(
        &self,
        value: &mut Value,
        root_path: &str,
    ) -> Result<(), ExportError> {
        let manifest = native_manifest()?;
        self.sanitize_value(value, manifest, root_path, FieldMode::Clean);
        Ok(())
    }

    fn sanitize_value(
        &self,
        value: &mut Value,
        manifest: &MappingManifest,
        path: &str,
        mode: FieldMode,
    ) {
        match value {
            Value::String(text) => {
                *text = match mode {
                    FieldMode::SecretKey => self.mask_secret_key(text),
                    FieldMode::Redact => self.redact(text),
                    FieldMode::Multiline => self.clean_multiline(text),
                    FieldMode::FreeText => self.clean_free_text(text),
                    FieldMode::Clean => self.clean(text),
                };
            }
            Value::Array(items) => items
                .iter_mut()
                .for_each(|item| self.sanitize_value(item, manifest, path, mode)),
            Value::Object(fields) => {
                for (name, field) in fields.iter_mut() {
                    let child_path = join_path(path, name);
                    let child_mode = self.field_mode(manifest, name, &child_path, field, mode);
                    self.sanitize_value(field, manifest, &child_path, child_mode);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    fn field_mode(
        &self,
        manifest: &MappingManifest,
        name: &str,
        path: &str,
        value: &Value,
        parent_mode: FieldMode,
    ) -> FieldMode {
        if parent_mode == FieldMode::SecretKey
            || self
                .markers
                .as_ref()
                .is_ok_and(|pack| pack.is_secret_key_name(name))
        {
            return FieldMode::SecretKey;
        }
        if contains_ignore_case(&manifest.redacted_text_fields, name) {
            return FieldMode::Redact;
        }
        if value.is_string() && contains_ignore_case(&manifest.multiline_fields, path) {
            return FieldMode::Multiline;
        }
        if contains_ignore_case(&manifest.free_text_fields, name) {
            return FieldMode::FreeText;
        }
        FieldMode::Clean
    }
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}.{name}")
    }
}

fn contains_ignore_case(list: &[String], candidate: &str) -> bool {
    list.iter()
        .any(|entry| entry.eq_ignore_ascii_case(candidate))
}

/// Scrubs a native record in place for export under `policy`.
pub fn sanitize_native_record(
    value: &mut Value,
    policy: RedactionPolicy,
) -> Result<(), ExportError> {
    Scrub::new(policy).sanitize_record_at(value, "")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn listed_fields_are_redacted_and_the_rest_cleaned() {
        let mut record = json!({
            "target": "/home/ada/.ssh/id_rsa",
            "Target": "/home/bob/.ssh/id_rsa",
            "Authorization": "opaque-token-value",
            "title": "Drift\u{202e}\x1b[31mred\x1b[0m",
            "nested": { "summary": "ran as ada", "count": 2 },
        });
        sanitize_native_record(&mut record, RedactionPolicy::MetadataOnly).expect("sanitize");
        assert_eq!(record["target"], "[redacted len=21]");
        assert_eq!(record["Target"], "[redacted len=21]");
        assert_eq!(record["Authorization"], "[redacted len=18]");
        assert_eq!(record["title"], "[redacted len=18]");
        assert_eq!(record["nested"]["summary"], "[redacted len=10]");
        assert_eq!(record["nested"]["count"], 2);
    }

    #[test]
    fn clean_and_secret_key_fields_scrub_secrets_and_ansi_under_strict_p8() {
        let mut record = json!({
            "Authorization": "opaque-header-value",
            "title": "note \x1b[31mred\x1b[0m \x1b]0;spoof\x07 Bearer sk-live-secret-token",
            "cedar": "arbitrary\nline",
            "nested": { "headers": { "x-api-key": "raw-api-key" } },
        });
        sanitize_native_record(&mut record, RedactionPolicy::StrictP8).expect("sanitize");
        let text = record.to_string();
        assert!(!text.contains("opaque-header-value"), "{text}");
        assert!(!text.contains("sk-live-secret-token"), "{text}");
        assert!(!text.contains("raw-api-key"), "{text}");
        assert!(!text.contains("[31m") && !text.contains("spoof"), "{text}");
        assert!(
            record["cedar"].as_str().is_some_and(|s| !s.contains('\n')),
            "bare cedar key must not get multiline mode: {}",
            record["cedar"]
        );
    }

    #[test]
    fn policy_change_cedar_honours_metadata_only_secrets_ansi_and_length_bound() {
        let max = cedar_rule_max_chars().expect("cedar max");
        let rule = format!(
            "forbid (\n  principal\n)\n// \x1b[33mwarn\x1b[0m\x1b]0;title\x1b\\{}\u{202e}\x07",
            "x".repeat(300)
        );
        let expected = format!("forbid (\n  principal\n)\n// warn{}", "x".repeat(300));
        let mut strict = json!({ "policy_change": { "before": { "cedar": rule } } });
        sanitize_native_record(&mut strict, RedactionPolicy::StrictP8).expect("sanitize");
        assert_eq!(strict["policy_change"]["before"]["cedar"], expected);

        let mut meta = json!({ "policy_change": { "before": { "cedar": rule } } });
        sanitize_native_record(&mut meta, RedactionPolicy::MetadataOnly).expect("sanitize");
        assert!(
            meta["policy_change"]["before"]["cedar"]
                .as_str()
                .is_some_and(|s| s.starts_with("[redacted len="))
        );

        let mut secret = json!({
            "policy_change": { "after": { "cedar": "forbid (principal) // Bearer sk-live-secret" } }
        });
        sanitize_native_record(&mut secret, RedactionPolicy::StrictP8).expect("sanitize");
        assert!(!secret.to_string().contains("sk-live-secret"));

        let huge = "a".repeat(max.saturating_add(500));
        let mut bounded = json!({ "policy_change": { "before": { "cedar": huge } } });
        sanitize_native_record(&mut bounded, RedactionPolicy::StrictP8).expect("sanitize");
        assert_eq!(
            bounded["policy_change"]["before"]["cedar"]
                .as_str()
                .map(|s| s.chars().count()),
            Some(max)
        );
    }

    #[test]
    fn secrets_crossing_max_chars_cutoff_and_c1_escapes_never_leak() {
        let single_max = export_field_max_chars();
        let prefix = "x".repeat(single_max.saturating_sub(5));
        let secret_body = "sk-live-secret-across-cutoff";
        let mut single = json!({
            "title": format!("{prefix}Bearer {secret_body} \u{009b}31mred\u{009d}0;spoof\u{009c}"),
        });
        sanitize_native_record(&mut single, RedactionPolicy::StrictP8).expect("sanitize");
        let single_out = single["title"].as_str().expect("string");
        assert!(single_out.chars().count() <= single_max);
        assert!(
            !single_out.contains("Bearer") && !single_out.contains("sk-"),
            "partial secret leaked: {single_out}"
        );

        let cedar_max = cedar_rule_max_chars().expect("cedar max");
        let cedar_prefix = "a".repeat(cedar_max.saturating_sub(5));
        let mut multi = json!({
            "policy_change": {
                "after": {
                    "cedar": format!("{cedar_prefix}Bearer {secret_body}\n\u{009b}31m\u{009d}0;spoof\x07")
                }
            }
        });
        sanitize_native_record(&mut multi, RedactionPolicy::StrictP8).expect("sanitize");
        let multi_out = multi["policy_change"]["after"]["cedar"]
            .as_str()
            .expect("string");
        assert!(multi_out.chars().count() <= cedar_max);
        assert!(
            !multi_out.contains("Bearer") && !multi_out.contains("sk-"),
            "partial secret leaked in cedar: {multi_out}"
        );

        let mut c1 = json!({
            "title": "a \u{009b}31mred\u{009b}0m \u{009d}0;spoof\u{009c}b \u{009d}0;spoof2\x07c",
            "policy_change": {
                "before": {
                    "cedar": "ok\n\u{009b}33mwarn\u{009b}0m \u{009d}0;spoof\u{009c}end"
                }
            }
        });
        sanitize_native_record(&mut c1, RedactionPolicy::StrictP8).expect("sanitize");
        assert_eq!(c1["title"], "a red b c");
        assert_eq!(c1["policy_change"]["before"]["cedar"], "ok\nwarn end");
    }
}
