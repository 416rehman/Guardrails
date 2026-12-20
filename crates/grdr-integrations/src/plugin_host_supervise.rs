// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Background supervision step: notice a dead plugin without traffic and restart it on schedule.

use std::sync::Arc;
use std::time::Instant;

use crate::IntegrationError;
use crate::plugin_grpc::GrpcPluginClient;
use crate::plugin_host::{GrpcPluginHost, PluginLifecycleState};
use crate::plugin_host_state::{
    ActiveRuntime, StartingCancelGuard, kill_runtimes_async, retryable_startup_error, take_runtime,
    transition_to_restart,
};

type StartPrepResult =
    Result<(Option<u64>, Vec<ActiveRuntime>), (IntegrationError, Vec<ActiveRuntime>)>;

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

    pub async fn start_or_recover(&self) -> Result<(), IntegrationError> {
        let _startup_guard = self.startup_lock_ref().lock().await;
        let (target_gen, stale) = match self.prepare_start_locked(Instant::now()) {
            Ok(pair) => pair,
            Err((err, stale)) => {
                kill_runtimes_async(stale, self.kill_timeout()).await;
                return Err(err);
            }
        };
        kill_runtimes_async(stale, self.kill_timeout()).await;
        let Some(target_gen) = target_gen else {
            return Ok(());
        };

        let mut cancel_guard = StartingCancelGuard {
            host: self,
            generation: target_gen,
            armed: true,
        };
        let launch_res = self.launch_and_initialize().await;
        cancel_guard.armed = false;

        match launch_res {
            Ok(mut rt) => {
                let (res, to_kill) = {
                    let mut inner = self.lock_inner()?;
                    if inner.generation != target_gen
                        || inner.state != PluginLifecycleState::Starting
                    {
                        (
                            Err(IntegrationError::PluginSupervisor(
                                "plugin host stopped while startup was completing".into(),
                            )),
                            vec![rt],
                        )
                    } else {
                        rt.generation = target_gen;
                        let replaced = inner.runtime.replace(rt).into_iter().collect();
                        inner.state = PluginLifecycleState::Healthy;
                        inner.last_detail = "plugin verified, connected, and ready".to_owned();
                        if inner.started_at.is_none() {
                            inner.started_at = Some(Instant::now());
                        }
                        self.sync_snapshot_from_inner(&inner);
                        (Ok(()), replaced)
                    }
                };
                kill_runtimes_async(to_kill, self.kill_timeout()).await;
                res
            }
            Err(err) => {
                let stale = {
                    let mut inner = self.lock_inner()?;
                    if inner.generation == target_gen {
                        inner.error_total = inner.error_total.saturating_add(1);
                        let killed = if matches!(
                            err,
                            IntegrationError::PluginBinaryUntrusted(_)
                                | IntegrationError::InvalidManifest(_)
                        ) {
                            let rt = take_runtime(&mut inner);
                            let msg = self.clean_text(&err.to_string());
                            inner.state = PluginLifecycleState::Misconfigured {
                                reason: msg.clone(),
                            };
                            inner.last_detail = msg;
                            rt
                        } else {
                            transition_to_restart(
                                &mut inner,
                                &self.limits,
                                &self.clean_text(&err.to_string()),
                                Instant::now(),
                            )
                        };
                        self.sync_snapshot_from_inner(&inner);
                        killed.into_iter().collect()
                    } else {
                        Vec::new()
                    }
                };
                kill_runtimes_async(stale, self.kill_timeout()).await;
                Err(retryable_startup_error(err))
            }
        }
    }

    fn prepare_start_locked(&self, now_inst: Instant) -> StartPrepResult {
        let mut inner = self.lock_inner().map_err(|e| (e, Vec::new()))?;
        let live_ok = match inner.runtime.as_mut() {
            Some(rt) => rt.process.is_running().unwrap_or(false) && rt.client.is_alive(),
            None => false,
        };
        if live_ok && inner.state == PluginLifecycleState::Healthy {
            return Ok((None, Vec::new()));
        }
        let mut stale = Vec::new();
        if !live_ok && inner.runtime.is_some() {
            if let Some(rt) = transition_to_restart(
                &mut inner,
                &self.limits,
                "plugin process exited unexpectedly",
                now_inst,
            ) {
                stale.push(rt);
            }
            inner.error_total = inner.error_total.saturating_add(1);
        }
        match &inner.state {
            PluginLifecycleState::Misconfigured { reason } => {
                let msg = reason.clone();
                if let Some(rt) = take_runtime(&mut inner) {
                    stale.push(rt);
                }
                return Err((IntegrationError::PluginBinaryUntrusted(msg), stale));
            }
            PluginLifecycleState::Failing {
                reason,
                next_retry_at,
            } if now_inst < *next_retry_at => {
                return Err((IntegrationError::Transient(reason.clone()), stale));
            }
            PluginLifecycleState::DegradedRestarting {
                next_retry_at,
                reason,
                ..
            } if now_inst < *next_retry_at => {
                let msg = format!(
                    "plugin `{}` restarting after backoff ({reason})",
                    self.plugin_id_ref()
                );
                return Err((IntegrationError::Transient(msg), stale));
            }
            _ => {}
        }
        if let Some(rt) = take_runtime(&mut inner) {
            stale.push(rt);
        }
        inner.generation = inner.generation.saturating_add(1);
        inner.state = PluginLifecycleState::Starting;
        inner.last_detail = "starting plugin host".to_owned();
        self.sync_snapshot_from_inner(&inner);
        Ok((Some(inner.generation), stale))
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
        let (snapshot, stale) = {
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
            let mut stale = None;
            if let Some(rt) = inner.runtime.as_mut() {
                let alive = rt.process.is_running().unwrap_or(false) && rt.client.is_alive();
                if !alive {
                    inner.error_total = inner.error_total.saturating_add(1);
                    stale = transition_to_restart(
                        &mut inner,
                        &self.limits,
                        "plugin process crashed",
                        now,
                    );
                }
            }
            self.sync_snapshot_from_inner(&inner);
            let uptime = inner.started_at.map_or(0, |s| s.elapsed().as_secs());
            (
                (
                    inner.runtime.as_ref().map(|rt| Arc::clone(&rt.client)),
                    inner.state.clone(),
                    inner.last_detail.clone(),
                    inner.delivered_total,
                    inner.error_total,
                    uptime,
                ),
                stale,
            )
        };
        if let Some(rt) = stale {
            kill_runtimes_async(vec![rt], self.kill_timeout()).await;
        }
        snapshot
    }
}
