// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pushing the policy bundle to the running engine and keeping the snapshot it exports.

use std::sync::TryLockError;
use std::sync::atomic::Ordering;

use crate::receipt_audit::build_bundle_frame;
use crate::state::DaemonState;
use crate::supervisor::SupervisorError;

impl DaemonState {
    /// Sends the current bundle to the running engine and persists the snapshot it exports. A
    /// bundle refused because the engine is busy still counts as applied: the change is committed,
    /// the link records the refusal, and supervision sends the bundle again at its next check.
    pub fn push_bundle_to_engine_slot(&self) -> Result<(), String> {
        let _in_order = self
            .bundle_push
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(child) = crate::child_loop::live_link(&self.engine) else {
            return Ok(());
        };
        let (bundle, data_dir, state_dir, signing_key, device_id, epoch, dir_trust, in_recovery) = {
            let data = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            (
                build_bundle_frame(&data)?,
                data.data_dir.clone(),
                data.state_dir.clone(),
                data.signing_key.clone(),
                data.device_id.clone(),
                data.epoch,
                data.dir_trust,
                data.lifecycle.is_recovery(),
            )
        };
        match child.send_bundle(bundle) {
            Ok(()) => {}
            Err(SupervisorError::Overloaded { .. }) => {
                tracing::warn!(
                    epoch,
                    "engine busy; supervision sends the policy bundle again"
                );
                return Ok(());
            }
            Err(err) => return Err(err.to_string()),
        }
        if in_recovery {
            return Ok(());
        }
        crate::engine_snapshot::export_and_persist_child_snapshot(
            &child,
            &data_dir,
            &state_dir,
            &signing_key,
            &device_id,
            epoch,
            dir_trust,
        )
    }

    /// Sends the current bundle again on a worker thread, so supervision never waits on the
    /// engine. Returns whether it started one: none starts while another push is under way, since
    /// that push either delivers the current bundle or records its refusal for the next check.
    pub(crate) fn resend_bundle_in_background(&self) -> bool {
        if matches!(self.bundle_push.try_lock(), Err(TryLockError::WouldBlock))
            || self.bundle_resend.swap(true, Ordering::AcqRel)
        {
            return false;
        }
        let state = self.clone();
        let spawned = std::thread::Builder::new()
            .name("engine-bundle-resend".into())
            .spawn(move || {
                if let Err(err) = state.push_bundle_to_engine_slot() {
                    tracing::warn!(error = %err, "engine bundle resend failed; retrying next check");
                }
                state.bundle_resend.store(false, Ordering::Release);
            });
        if let Err(err) = spawned {
            tracing::warn!(error = %err, "could not start the engine bundle resend");
            self.bundle_resend.store(false, Ordering::Release);
            return false;
        }
        true
    }
}
