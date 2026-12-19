// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Background supervision step: notice a dead plugin without traffic and restart it on schedule.

use std::sync::Arc;
use std::time::Instant;

use crate::plugin_grpc::GrpcPluginClient;
use crate::plugin_host::{GrpcPluginHost, PluginLifecycleState};
use crate::plugin_host_state::transition_to_restart;

impl GrpcPluginHost {
    /// Detects a crashed plugin, which updates the reported health, and restarts it once its
    /// backoff has passed. A failed restart is recorded by the host and retried on the next tick.
    pub async fn supervise_tick(&self) {
        let now = Instant::now();
        let (_, state, ..) = self.inspect_runtime_health(now).await;
        let restart_due = match state {
            PluginLifecycleState::DegradedRestarting { next_retry_at, .. }
            | PluginLifecycleState::Failing { next_retry_at, .. } => now >= next_retry_at,
            _ => false,
        };
        if restart_due {
            let _ = self.start_or_recover().await;
        }
    }

    pub(crate) async fn inspect_runtime_health(
        &self,
        now: Instant,
    ) -> (
        Option<Arc<GrpcPluginClient>>,
        PluginLifecycleState,
        String,
        u64,
        u64,
        u64,
    ) {
        let Ok(mut inner) = self.lock_inner() else {
            return (
                None,
                PluginLifecycleState::Failing {
                    reason: "plugin host lock poisoned".into(),
                    next_retry_at: now,
                },
                "plugin host lock poisoned".into(),
                0,
                1,
                0,
            );
        };
        if let Some(rt) = inner.runtime.as_mut() {
            let alive = rt.process.is_running().unwrap_or(false) && rt.client.is_alive();
            if !alive {
                inner.error_total = inner.error_total.saturating_add(1);
                transition_to_restart(&mut inner, &self.limits, "plugin process crashed", now);
            }
        }
        self.sync_snapshot_from_inner(&inner);
        let uptime = inner.started_at.map_or(0, |s| s.elapsed().as_secs());
        (
            inner.runtime.as_ref().map(|rt| Arc::clone(&rt.client)),
            inner.state.clone(),
            inner.last_detail.clone(),
            inner.delivered_total,
            inner.error_total,
            uptime,
        )
    }
}
