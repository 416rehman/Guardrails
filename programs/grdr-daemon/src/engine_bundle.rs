// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pushing the policy bundle (and updated trust keys) to the running engine and saving its
//! exported snapshot.

use std::sync::{MutexGuard, PoisonError, TryLockError};
use std::time::Instant;

use crate::receipt_audit::build_bundle_frame;
use crate::state::DaemonState;

/// The code for a change the daemon saved that the engine has not confirmed: trust keys or the
/// bundle were not delivered, or the engine did not export its snapshot after it.
pub(crate) const ENGINE_UPDATE_PENDING: &str = "GRDR-DAEM-0017";

/// Proof that the caller holds `bundle_push`, so pushes reach the engine in epoch order.
pub(crate) type BundleOrder<'a> = MutexGuard<'a, ()>;

/// Formats an engine-confirmation failure with [`ENGINE_UPDATE_PENDING`].
pub(crate) fn engine_update_pending(cause: String) -> String {
    format!("{ENGINE_UPDATE_PENDING}: change saved, not yet confirmed by the engine: {cause}")
}

impl DaemonState {
    /// Takes the bundle push order. A change that advances the epoch takes it first and pushes
    /// with [`Self::push_bundle_in_order`], so nothing sees the new epoch without a push under way.
    pub(crate) fn bundle_order(&self) -> BundleOrder<'_> {
        self.bundle_push
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the bundle push order if no push is currently running.
    pub(crate) fn try_bundle_order(&self) -> Option<BundleOrder<'_>> {
        match self.bundle_push.try_lock() {
            Ok(order) => Some(order),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    /// Sends the current bundle to the running engine; see [`Self::push_bundle_in_order`].
    pub fn push_bundle_to_engine_slot(&self) -> Result<(), String> {
        let order = self.bundle_order();
        self.push_bundle_in_order(&order)
    }

    /// Marks trust keys as owed on the live engine link and pushes keys, bundle, and snapshot in
    /// order so a failed key sync never sends a bundle signed by keys the engine lacks.
    pub(crate) fn push_checkin_bundle_in_order(
        &self,
        order: &BundleOrder<'_>,
    ) -> Result<(), String> {
        if let Some(child) = crate::child_loop::live_link(&self.engine) {
            child.bundle().record_trust_keys_owed(true);
        }
        self.push_bundle_in_order(order)
    }

    /// Sends any owed trust keys and the current bundle to the running engine and persists the
    /// snapshot it exports. The change is already saved, so a failure to confirm it is reported as
    /// [`ENGINE_UPDATE_PENDING`] and supervision retries with bounded backoff until the engine has
    /// it and its snapshot is saved (or restarts the engine after repeated failures). With no
    /// engine running this returns `Ok`: the next engine loads the current trust keys and bundle
    /// while it starts, before it decides anything.
    pub(crate) fn push_bundle_in_order(&self, _order: &BundleOrder<'_>) -> Result<(), String> {
        let Some(child) = crate::child_loop::live_link(&self.engine) else {
            return Ok(());
        };
        if child.bundle().needs_trust_keys() {
            crate::engine_snapshot::sync_child_trust_keys(&child, self)
                .map_err(engine_update_pending)?;
            child.bundle().record_trust_keys_synced();
        }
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
        if let Err(err) = child.send_bundle(bundle) {
            if !in_recovery {
                child.bundle().record_export_owed();
            }
            return Err(engine_update_pending(err.to_string()));
        }
        if in_recovery {
            child.bundle().record_confirmed();
            return Ok(());
        }
        match crate::engine_snapshot::export_and_persist_child_snapshot(
            &child,
            &data_dir,
            &state_dir,
            &signing_key,
            &device_id,
            epoch,
            dir_trust,
        ) {
            Ok(()) => {
                child.bundle().record_confirmed();
                Ok(())
            }
            Err(err) => {
                child.bundle().record_export_owed();
                Err(engine_update_pending(err))
            }
        }
    }

    pub(crate) fn resend_pending_in_order(&self, order: &BundleOrder<'_>) -> Result<(), String> {
        let Some(child) = crate::child_loop::live_link(&self.engine) else {
            return Ok(());
        };
        if child.bundle().needs_trust_keys() {
            crate::engine_snapshot::sync_child_trust_keys(&child, self)
                .map_err(engine_update_pending)?;
            child.bundle().record_trust_keys_synced();
        }
        let daemon_epoch = self.inner.lock().map_or(0, |g| g.epoch);
        let still_owes = self
            .engine
            .lock()
            .ok()
            .and_then(|g| g.child.as_ref().map(|c| c.owes_bundle(daemon_epoch)))
            .unwrap_or_else(|| child.bundle().missing(daemon_epoch, None));
        if !still_owes {
            child.bundle().record_confirmed();
            return Ok(());
        }
        self.push_bundle_in_order(order)
    }

    /// Whether a bundle push holds `bundle_push`; until it ends, the engine trailing the daemon's
    /// epoch is that push in progress, not a missed bundle.
    #[must_use]
    pub(crate) fn bundle_push_in_progress(&self) -> bool {
        matches!(self.bundle_push.try_lock(), Err(TryLockError::WouldBlock))
    }

    /// Sends the current bundle (and any owed trust keys) again on a worker thread, so supervision
    /// never waits on the engine. Returns whether it started one: none starts while another push
    /// or resend is under way.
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
        join_bundle_resend(worker.take());
        let state = self.clone();
        let spawned = std::thread::Builder::new()
            .name("engine-bundle-resend".into())
            .spawn(move || {
                let order = state.bundle_order();
                if let Some(current) = crate::child_loop::live_link(&state.engine)
                    && let Err(err) = state.resend_pending_in_order(&order)
                {
                    let budget = current.budget();
                    current.bundle().record_resend_failed(
                        budget.bundle_resend_initial_backoff,
                        budget.bundle_resend_max_backoff,
                        budget.bundle_resend_max_attempts,
                        Instant::now(),
                    );
                    tracing::warn!(error = %err, "engine bundle resend failed; retrying after backoff");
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
        join_bundle_resend(worker);
    }
}

fn join_bundle_resend(worker: Option<std::thread::JoinHandle<()>>) {
    if worker.is_some_and(|running| running.join().is_err()) {
        tracing::warn!("engine bundle resend ended abnormally");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, Instant};

    use grdr_model::InstallProfile;

    use crate::state::DaemonState;

    #[derive(Clone, Default)]
    struct CapturedLog(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedLog {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn capture_warn_logs<F, R>(run: F) -> (R, String)
    where
        F: FnOnce() -> R,
    {
        let log_buf = CapturedLog::default();
        let writer = log_buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let result = tracing::subscriber::with_default(subscriber, run);
        let logged =
            String::from_utf8_lossy(&log_buf.0.lock().unwrap_or_else(PoisonError::into_inner))
                .into_owned();
        (result, logged)
    }

    fn finished_panicking_worker() -> std::thread::JoinHandle<()> {
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let handle = std::thread::Builder::new()
            .name("test-resend-panic".into())
            .spawn(move || {
                started_tx.send(()).expect("notify worker started");
                panic!("simulated resend panic");
            })
            .expect("spawn test resend worker");
        started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("test resend worker started");
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(5))
            .expect("deadline");
        while !handle.is_finished() {
            assert!(
                Instant::now() < deadline,
                "panicked test resend worker must finish"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        handle
    }

    #[test]
    fn resend_bundle_in_background_warns_when_reaping_abnormally_ended_worker() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-resend-reap-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            base.join("state"),
            InstallProfile::User,
        )
        .expect("init daemon state");
        *state
            .bundle_resend
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(finished_panicking_worker());

        let (started, reap_logged) = capture_warn_logs(|| state.resend_bundle_in_background());
        assert!(
            started,
            "new resend worker must start after reaping finished worker"
        );
        assert!(
            reap_logged.contains("WARN")
                && reap_logged.contains("engine bundle resend ended abnormally"),
            "expected abnormal termination warning on reap, got: {reap_logged}"
        );

        let ((), finish_logged) = capture_warn_logs(|| state.finish_bundle_resend());
        assert!(
            !finish_logged.contains("engine bundle resend ended abnormally"),
            "abnormal termination should have been surfaced at reap, not shutdown: {finish_logged}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
