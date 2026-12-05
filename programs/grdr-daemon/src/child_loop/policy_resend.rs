// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Recovery for an engine that missed a policy bundle.

use std::sync::TryLockError;

use crate::state::DaemonState;
use crate::supervisor::child_link::ChildLink;

/// Sends the daemon's bundle again to an engine that keeps reporting an older epoch, unless a
/// push is in progress, which delivers it anyway.
pub(super) fn resend_policy_to_lagging_engine(state: &DaemonState, link: &ChildLink) {
    let _in_order = match state.bundle_push.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(TryLockError::WouldBlock) => return,
    };
    let bundle = match state.inner.lock() {
        Ok(data) => crate::receipt_audit::build_bundle_frame(&data),
        Err(_) => return,
    };
    let resent = bundle.and_then(|bundle| link.resend_bundle(bundle).map_err(|e| e.to_string()));
    if let Ok(true) = resent {
        tracing::warn!(
            code = crate::engine_snapshot::ENGINE_POLICY_PENDING,
            "the engine missed a policy bundle; sending it again"
        );
    }
}
