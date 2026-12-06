// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pushing the policy bundle to the running engine and keeping the snapshot it exports.

use std::sync::{MutexGuard, PoisonError, TryLockError};

use crate::receipt_audit::build_bundle_frame;
use crate::state::DaemonState;

/// The code for a change the daemon saved that the engine has not confirmed: the bundle was not
/// written, or the engine did not export its snapshot after it.
pub(crate) const ENGINE_UPDATE_PENDING: &str = "GRDR-DAEM-0017";

/// Proof that the caller holds `bundle_push`, so pushes reach the engine in epoch order.
pub(crate) type BundleOrder<'a> = MutexGuard<'a, ()>;

impl DaemonState {
    /// Takes the bundle push order. A change that advances the epoch takes it first and pushes
    /// with [`Self::push_bundle_in_order`], so nothing sees the new epoch without a push under way.
    pub(crate) fn bundle_order(&self) -> BundleOrder<'_> {
        self.bundle_push
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Sends the current bundle to the running engine; see [`Self::push_bundle_in_order`].
    pub fn push_bundle_to_engine_slot(&self) -> Result<(), String> {
        let order = self.bundle_order();
        self.push_bundle_in_order(&order)
    }

    /// Sends the current bundle to the running engine and persists the snapshot it exports. The
    /// change is already saved, so a failure to reach the engine is reported as
    /// [`ENGINE_UPDATE_PENDING`] and supervision sends the bundle again until the engine has it
    /// and its snapshot is saved. With no engine running this returns `Ok`: the next engine loads
    /// the current bundle while it starts, before it decides anything.
    pub(crate) fn push_bundle_in_order(&self, _order: &BundleOrder<'_>) -> Result<(), String> {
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
        let unconfirmed = |cause: String| {
            format!(
                "{ENGINE_UPDATE_PENDING}: change saved, not yet confirmed by the engine: {cause}"
            )
        };
        child
            .send_bundle(bundle)
            .map_err(|err| unconfirmed(err.to_string()))?;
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
        .map_err(|err| {
            child.bundle().record_missed();
            unconfirmed(err)
        })
    }

    /// Whether a bundle push holds `bundle_push`; until it ends, the engine trailing the daemon's
    /// epoch is that push in progress, not a missed bundle.
    #[must_use]
    pub(crate) fn bundle_push_in_progress(&self) -> bool {
        matches!(self.bundle_push.try_lock(), Err(TryLockError::WouldBlock))
    }

    /// Sends the current bundle again on a worker thread, so supervision never waits on the
    /// engine. Returns whether it started one: none starts while another push or resend is under
    /// way, since that push either delivers the current bundle or records it as missed.
    pub(crate) fn resend_bundle_in_background(&self) -> bool {
        if self.bundle_push_in_progress() {
            return false;
        }
        let mut worker = self
            .bundle_resend
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if worker
            .as_ref()
            .is_some_and(|running| !running.is_finished())
        {
            return false;
        }
        if let Some(done) = worker.take() {
            let _ = done.join();
        }
        let state = self.clone();
        let spawned = std::thread::Builder::new()
            .name("engine-bundle-resend".into())
            .spawn(move || {
                if let Err(err) = state.push_bundle_to_engine_slot() {
                    tracing::warn!(error = %err, "engine bundle resend failed; retrying next check");
                }
            });
        match spawned {
            Ok(handle) => {
                *worker = Some(handle);
                true
            }
            Err(err) => {
                tracing::warn!(error = %err, "could not start the engine bundle resend");
                false
            }
        }
    }

    /// Waits for the bundle resend under way, if any. Called at shutdown once the engine is
    /// stopped, which ends a resend still waiting on it.
    pub(crate) fn finish_bundle_resend(&self) {
        let worker = self
            .bundle_resend
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if worker.is_some_and(|running| running.join().is_err()) {
            tracing::warn!("engine bundle resend ended abnormally");
        }
    }
}
