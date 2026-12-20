// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The two ways text leaves a record: redacted under the organisation's capture level, or
//! cleaned of control and bidirectional characters. Every export writer reads text through here.

use serde_json::Value;

use crate::ExportError;
use crate::mapping::{ExportMappingManifest, native_manifest};
use crate::redaction::{
    RedactionPolicy, export_field_max_chars, redact_untrusted_text, strip_control_and_bidi,
    strip_control_and_bidi_multiline,
};

#[derive(Clone, Copy)]
enum FieldMode {
    Clean,
    Redact,
    Multiline,
}

pub(crate) struct Scrub {
    policy: RedactionPolicy,
    max_chars: usize,
}

impl Scrub {
    pub(crate) fn new(policy: RedactionPolicy) -> Self {
        Self {
            policy,
            max_chars: export_field_max_chars(),
        }
    }

    pub(crate) fn redact(&self, raw: &str) -> String {
        redact_untrusted_text(raw, self.policy)
    }

    pub(crate) fn clean(&self, raw: &str) -> String {
        strip_control_and_bidi(raw, self.max_chars)
    }

    /// Scrubs every string of a native record. Fields listed in the native mapping as redacted or
    /// multi-line follow those rules; the rest are cleaned and bounded.
    pub(crate) fn sanitize_record(&self, value: &mut Value) -> Result<(), ExportError> {
        let manifest = native_manifest()?;
        self.sanitize_value(value, manifest, FieldMode::Clean);
        Ok(())
    }

    fn sanitize_value(&self, value: &mut Value, manifest: &ExportMappingManifest, mode: FieldMode) {
        match value {
            Value::String(text) => {
                *text = match mode {
                    FieldMode::Redact => self.redact(text),
                    FieldMode::Multiline => strip_control_and_bidi_multiline(text),
                    FieldMode::Clean => self.clean(text),
                };
            }
            Value::Array(items) => items
                .iter_mut()
                .for_each(|item| self.sanitize_value(item, manifest, mode)),
            Value::Object(fields) => {
                for (name, field) in fields.iter_mut() {
                    let field_mode = field_mode(manifest, name);
                    self.sanitize_value(field, manifest, field_mode);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

fn field_mode(manifest: &ExportMappingManifest, name: &str) -> FieldMode {
    if manifest
        .redacted_text_fields
        .iter()
        .any(|listed| listed == name)
    {
        FieldMode::Redact
    } else if manifest
        .multiline_fields
        .iter()
        .any(|listed| listed == name)
    {
        FieldMode::Multiline
    } else {
        FieldMode::Clean
    }
}

/// Scrubs a native record in place for export under `policy`.
pub fn sanitize_native_record(
    value: &mut Value,
    policy: RedactionPolicy,
) -> Result<(), ExportError> {
    Scrub::new(policy).sanitize_record(value)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn listed_fields_are_redacted_and_the_rest_cleaned() {
        let mut record = json!({
            "target": "/home/ada/.ssh/id_rsa",
            "title": "Drift\u{202e}",
            "nested": { "summary": "ran as ada", "count": 2 },
        });
        sanitize_native_record(&mut record, RedactionPolicy::MetadataOnly).expect("sanitize");
        assert_eq!(record["target"], "[redacted len=21]");
        assert_eq!(record["title"], "Drift");
        assert_eq!(record["nested"]["summary"], "[redacted len=10]");
        assert_eq!(record["nested"]["count"], 2);
    }

    #[test]
    fn multiline_fields_keep_newlines_and_length_but_drop_bidi_and_control_chars() {
        let rule = format!(
            "forbid (\n  principal\n)\n// {}\u{202e}\x07",
            "x".repeat(300)
        );
        let expected = format!("forbid (\n  principal\n)\n// {}", "x".repeat(300));
        let mut record = json!({ "cedar": rule });
        sanitize_native_record(&mut record, RedactionPolicy::StrictP8).expect("sanitize");
        assert_eq!(record["cedar"], expected);
    }
}
