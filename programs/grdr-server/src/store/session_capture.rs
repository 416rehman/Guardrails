// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The organisation's capture level applied to what a device uploads (`FR2`, `FR3`, design/04
//! section 11). The device filters first; this is the backstop, so a device that is out of date or
//! misbehaving still leaves nothing above the level in the store.

use std::collections::BTreeMap;

use grdr_model::content_capture::{CaptureSite, capture_attempt};
use grdr_model::{ActionAttempt, CodedError};
use grdr_schema::capture::CaptureLevel;
use jiff::Timestamp;

use super::StoreData;
use super::surfaces_comply::ops::activate_due_capture_and_audit;

/// The content a level allows, by attempt id then field path. It leaves the attempt and is
/// stored only sealed under the session's content key.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct SealedContent(BTreeMap<String, BTreeMap<String, String>>);

impl SealedContent {
    pub(super) fn for_attempt(&self, attempt_id: &str) -> Option<&BTreeMap<String, String>> {
        self.0.get(attempt_id)
    }

    fn insert(&mut self, attempt_id: &str, pointer: &str, text: String) {
        self.0
            .entry(attempt_id.to_owned())
            .or_default()
            .insert(field_path(pointer), text);
    }
}

/// The level in force for `org_id`: its compliance level narrowed by the operator ceiling, after
/// a scheduled widening whose notice has run out takes effect (and is audited). An organisation
/// with no compliance record is held to the strictest level.
pub(super) fn capture_level_in_force(
    data: &mut StoreData,
    org_id: &str,
    now: Timestamp,
) -> CaptureLevel {
    activate_due_capture_and_audit(data, org_id, now);
    data.effective_compliance_for(org_id)
        .map_or_else(CaptureLevel::default, |compliance| compliance.capture_level)
}

/// Takes from each attempt what `level` withholds and returns what it allows, to be sealed.
pub(super) fn capture_attempts(
    attempts: &mut [ActionAttempt],
    level: CaptureLevel,
    device_id: &str,
) -> Result<SealedContent, CodedError> {
    let mut sealed = SealedContent::default();
    let mut unredacted = 0_usize;
    for attempt in attempts {
        let (captured, capture) = capture_attempt(attempt, level, CaptureSite::Server)?;
        unredacted = unredacted.saturating_add(capture.unredacted);
        for (pointer, text) in capture.content {
            sealed.insert(&attempt.id, &pointer, text);
        }
        *attempt = captured;
    }
    if unredacted > 0 {
        tracing::warn!(
            device_id,
            level = level.as_str(),
            withheld = unredacted,
            "a device sent content that still held secrets; the server withheld it"
        );
    }
    Ok(sealed)
}

fn field_path(pointer: &str) -> String {
    pointer.trim_start_matches('/').replace('/', ".")
}

#[cfg(test)]
#[path = "session_capture_tests.rs"]
mod tests;
