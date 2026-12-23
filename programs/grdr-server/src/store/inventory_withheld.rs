// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the last check-in of each device left out of its inventory under the privacy list. The
//! record lets the audit log say when that changes instead of at every check-in (`P8`, `D-51`).

use grdr_model::error::CODE_CONFLICT;
use grdr_model::{CodedError, WithheldField};

use super::AppState;
use super::kv::{Expect, KvError};

const INVENTORY_WITHHELD: &str = "inventory_withheld";

/// A change in what a device leaves out of its inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WithheldChange {
    pub(super) summary: String,
}

impl AppState {
    /// What changed since the device's previous check-in, if anything.
    pub(super) fn withheld_change(
        &self,
        device_id: &str,
        withheld: &[WithheldField],
    ) -> Result<Option<WithheldChange>, CodedError> {
        let stored = self
            .kv
            .get::<Vec<WithheldField>>(INVENTORY_WITHHELD, device_id)
            .map_err(coded)?
            .map(|record| record.value)
            .unwrap_or_default();
        if stored == withheld {
            return Ok(None);
        }
        let summary = if withheld.is_empty() {
            format!("Endpoint {device_id} reports its whole inventory again")
        } else {
            format!(
                "Endpoint {device_id} inventory left out: {}",
                describe(withheld)
            )
        };
        Ok(Some(WithheldChange { summary }))
    }

    pub(super) fn remember_withheld(
        &self,
        device_id: &str,
        withheld: &[WithheldField],
    ) -> Result<(), CodedError> {
        if withheld.is_empty() {
            return self.forget_device_withheld(device_id);
        }
        self.kv
            .put(
                INVENTORY_WITHHELD,
                device_id,
                Expect::Any,
                &withheld.to_vec(),
            )
            .map(|_| ())
            .map_err(coded)
    }

    /// Drops a device's record when its credential is revoked.
    pub(crate) fn forget_device_withheld(&self, device_id: &str) -> Result<(), CodedError> {
        self.kv.delete(INVENTORY_WITHHELD, device_id).map_err(coded)
    }
}

fn describe(withheld: &[WithheldField]) -> String {
    withheld
        .iter()
        .map(|entry| {
            format!(
                "{} x{} ({:?})",
                message_and_field(&entry.field),
                entry.count,
                entry.reason
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// `ArtifactEntry.path` from `grdr.common.v1alpha1.ArtifactEntry.path`.
fn message_and_field(path: &str) -> &str {
    path.rmatch_indices('.')
        .nth(1)
        .and_then(|(at, _)| path.get(at.saturating_add(1)..))
        .unwrap_or(path)
}

fn coded(err: KvError) -> CodedError {
    match err {
        KvError::Storage(coded) => coded,
        KvError::Mismatch { .. } => CodedError::new(
            CODE_CONFLICT,
            "The record of left-out inventory fields changed during the update.",
            "Retry.",
        ),
    }
}
