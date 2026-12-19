// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Outbound P8 capture filter enforcement (`grdr-model::capture_filter`) before any queue insertion.

use std::fmt;

use grdr_kit_schema::{CaptureLevel, KitEvent};
use grdr_model::capture_filter::{CaptureKeys, apply_capture};
use grdr_schema::capture::{CaptureLevelSpec, find_capture_level};

use crate::config::capture_level_name;
use crate::error::KitError;

const KIT_EVENT_PROTO_NAME: &str = "grdr.kit.v1alpha1.KitEvent";

pub(crate) struct CaptureFilter {
    level: CaptureLevel,
    spec: &'static CaptureLevelSpec,
    keys: CaptureKeys,
}

impl CaptureFilter {
    pub(crate) fn new(
        level: CaptureLevel,
        pseudonym_key: &[u8],
        digest_key: &[u8],
    ) -> Result<Self, KitError> {
        let level_name = capture_level_name(level).ok_or_else(|| KitError::ConfigRejected {
            detail: "capture_level cannot be unspecified".to_owned(),
        })?;
        let spec = find_capture_level(level_name).ok_or_else(|| KitError::ConfigRejected {
            detail: format!("unknown capture level `{level_name}`"),
        })?;
        Ok(Self {
            level,
            spec,
            keys: CaptureKeys::new(pseudonym_key.to_vec(), digest_key.to_vec()),
        })
    }

    /// Runs the shared two-stage capture filter on `event`, guaranteeing redaction and
    /// pseudonymisation complete before any subscriber queue sees the event.
    pub(crate) fn apply(&self, mut event: KitEvent) -> Result<KitEvent, KitError> {
        if let Some(env) = event.envelope.as_mut() {
            env.capture_level = self.level as i32;
        }
        let val = serde_json::to_value(&event).map_err(|err| KitError::CaptureFilter {
            detail: format!("failed serializing KitEvent for capture filter: {err}"),
        })?;
        let outcome =
            apply_capture(KIT_EVENT_PROTO_NAME, &val, self.spec, &self.keys).map_err(|err| {
                KitError::CaptureFilter {
                    detail: err.to_string(),
                }
            })?;
        serde_json::from_value::<KitEvent>(outcome.value).map_err(|err| KitError::CaptureFilter {
            detail: format!("failed decoding filtered KitEvent: {err}"),
        })
    }
}

impl fmt::Debug for CaptureFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureFilter")
            .field("level", &self.spec.name)
            .finish()
    }
}
