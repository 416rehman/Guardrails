// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the daemon logs when a saved policy change has not fully reached the engine.

/// Logged when a saved policy change has not reached the engine yet.
pub(crate) const ENGINE_POLICY_PENDING: &str = "GRDR-DAEM-0018";
/// Logged when the engine received a policy change but its snapshot for that epoch was not saved.
const ENGINE_SNAPSHOT_UNSAVED: &str = "GRDR-DAEM-0019";

/// Logs a policy change the engine did not confirm. The change is saved and is not undone: the
/// engine gets it from the bundle still waiting on its link, or when supervision restarts it.
pub(crate) fn log_undelivered_policy(delivered: Result<(), String>) {
    if let Err(err) = delivered {
        tracing::warn!(
            code = ENGINE_POLICY_PENDING,
            error = %err,
            "the engine has not confirmed the saved policy change"
        );
    }
}

/// Logs an engine snapshot that was not saved after the engine received a new policy. The engine
/// runs the policy; a restart before the next saved snapshot starts it from the previous snapshot,
/// then sends it the current policy.
pub(crate) fn log_unsaved_snapshot(saved: Result<(), String>) {
    if let Err(err) = saved {
        tracing::warn!(
            code = ENGINE_SNAPSHOT_UNSAVED,
            error = %err,
            "the engine received the policy change but its snapshot was not saved"
        );
    }
}
