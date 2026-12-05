// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pushing the policy bundle to the running engine and keeping the snapshot it exports.

use crate::receipt_audit::build_bundle_frame;
use crate::state::DaemonState;

impl DaemonState {
    /// Sends the current bundle to the running engine and persists the snapshot it exports.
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
        child.send_bundle(bundle).map_err(|e| e.to_string())?;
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
}
