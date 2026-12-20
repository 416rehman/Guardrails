// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The capability behind the `snapshot` must-obligation (docs/design/12 section 4).

use grdr_model::CodedError;

/// Copies the prior content of the files a session is about to change into its workspace
/// snapshot, so a control point can honour the `snapshot` obligation before it allows the action.
pub trait WorkspaceCapturePort: Send + Sync + std::fmt::Debug {
    /// Captures each of `targets` once: a later call for a path already captured changes nothing.
    /// An empty `targets` only requires that `session_id` has a snapshot that is still recording.
    /// An error means the control point must deny the action: the change would not be restorable.
    fn capture_before_write(&self, session_id: &str, targets: &[String]) -> Result<(), CodedError>;
}
