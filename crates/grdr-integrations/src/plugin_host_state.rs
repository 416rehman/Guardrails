// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Plugin host lifecycle state machine, runtime cleanup guards, and exponential backoff helpers.

use std::sync::Arc;
use std::time::{Duration, Instant};

use grdr_proto::canonical::plugin::DescribeResponse;
use grdr_schema::limits::ServerIntegrationsLimits;

use crate::IntegrationError;
use crate::adapter::AdapterHealthStatus;
use crate::manifest::ConnectorHealth;
use crate::plugin_creds::MintedShortLivedCredential;
use crate::plugin_grpc::{GrpcPluginClient, sanitize_plugin_text};
use crate::plugin_host::{GrpcPluginHost, PluginProcessHandle};
use crate::plugin_host_adapter::lifecycle_to_connector_health;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginLifecycleState {
    Stopped,
    Starting,
    Healthy,
    DegradedRestarting {
        attempt: u32,
        next_retry_at: Instant,
        reason: String,
    },
    /// Restart budget spent. The host retries once `next_retry_at` passes, at the maximum backoff.
    Failing {
        reason: String,
        next_retry_at: Instant,
    },
    Misconfigured {
        reason: String,
    },
}

pub(crate) struct ActiveRuntime {
    pub(crate) process: Box<dyn PluginProcessHandle>,
    pub(crate) client: Arc<GrpcPluginClient>,
    pub(crate) describe: DescribeResponse,
    pub(crate) active_credential: Option<MintedShortLivedCredential>,
    pub(crate) generation: u64,
}

pub(crate) struct HostInner {
    pub(crate) state: PluginLifecycleState,
    pub(crate) restart_attempts: u32,
    pub(crate) generation: u64,
    pub(crate) runtime: Option<ActiveRuntime>,
    pub(crate) last_detail: String,
    pub(crate) delivered_total: u64,
    pub(crate) error_total: u64,
    pub(crate) started_at: Option<Instant>,
    /// Last Health probe result that was not healthy. It outlives the periodic snapshot rebuild
    /// and is cleared with the runtime it described.
    pub(crate) probe_health: Option<ConnectorHealth>,
    /// Set when host-side credential refresh fails while the current lease is still valid so a
    /// plugin self-reporting Healthy does not hide the degraded refresh state.
    pub(crate) credential_refresh_error: Option<String>,
}

pub(crate) struct ChildKillGuard(pub(crate) Option<Box<dyn PluginProcessHandle>>);

pub(crate) struct StartingCancelGuard<'a> {
    pub(crate) host: &'a GrpcPluginHost,
    pub(crate) generation: u64,
    pub(crate) armed: bool,
}

impl ChildKillGuard {
    pub(crate) fn defuse(&mut self) -> Result<Box<dyn PluginProcessHandle>, IntegrationError> {
        self.0.take().ok_or_else(|| {
            IntegrationError::PluginSupervisor("missing spawned process handle".into())
        })
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        if let Some(mut process) = self.0.take() {
            let _ = process.kill();
        }
    }
}

impl Drop for StartingCancelGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.host.abort_cancelled_startup(self.generation);
    }
}

pub(crate) fn take_runtime(inner: &mut HostInner) -> Option<ActiveRuntime> {
    inner.probe_health = None;
    inner.credential_refresh_error = None;
    inner.runtime.take()
}

pub(crate) async fn kill_runtimes_async(mut runtimes: Vec<ActiveRuntime>, timeout: Duration) {
    if runtimes.is_empty() {
        return;
    }
    let handle = tokio::task::spawn_blocking(move || {
        for rt in &mut runtimes {
            let _ = rt.process.kill();
        }
    });
    let _ = tokio::time::timeout(timeout, handle).await;
}

pub(crate) fn kill_runtime_blocking(mut rt: ActiveRuntime) {
    let _ = rt.process.kill();
}

pub(crate) fn build_status_snapshot(inner: &HostInner) -> AdapterHealthStatus {
    let probe = inner
        .probe_health
        .filter(|_| inner.state == PluginLifecycleState::Healthy);
    AdapterHealthStatus {
        state: probe.unwrap_or_else(|| lifecycle_to_connector_health(&inner.state)),
        detail: inner.last_detail.clone(),
        uptime_secs: inner.started_at.map_or(0, |s| s.elapsed().as_secs()),
        delivered_total: inner.delivered_total,
        error_total: inner.error_total,
    }
}

pub(crate) fn record_error_locked(
    inner: &mut HostInner,
    limits: &ServerIntegrationsLimits,
    err: &IntegrationError,
    degrade_on_rpc_error: bool,
) -> Option<ActiveRuntime> {
    inner.error_total = inner.error_total.saturating_add(1);
    let dead = match inner.runtime.as_mut() {
        Some(rt) => !rt.process.is_running().unwrap_or(false) || !rt.client.is_alive(),
        None => true,
    };
    let reason = sanitize_plugin_text(&err.to_string(), limits.plugin_error_max_chars.max(32));
    if dead
        || matches!(err, IntegrationError::PluginTransport(_))
        || (degrade_on_rpc_error && inner.state == PluginLifecycleState::Healthy)
    {
        transition_to_restart(inner, limits, &reason, Instant::now())
    } else {
        inner.last_detail = reason;
        None
    }
}

pub(crate) fn transition_to_restart(
    inner: &mut HostInner,
    limits: &ServerIntegrationsLimits,
    reason: &str,
    now: Instant,
) -> Option<ActiveRuntime> {
    // Caller must drop the host mutex before killing the returned runtime.
    let stale = take_runtime(inner);
    let next_attempt = inner.restart_attempts.saturating_add(1);
    inner.restart_attempts = next_attempt;
    if next_attempt > limits.plugin_restart_max_attempts {
        let msg = format!(
            "plugin exceeded max restart attempts ({}): {reason}",
            limits.plugin_restart_max_attempts
        );
        let cooldown_ms = limits.plugin_restart_max_backoff_ms.max(1);
        inner.state = PluginLifecycleState::Failing {
            reason: msg.clone(),
            next_retry_at: now
                .checked_add(Duration::from_millis(cooldown_ms))
                .unwrap_or(now),
        };
        inner.last_detail = msg;
        return stale;
    }
    let exp = next_attempt.saturating_sub(1);
    let factor = 1_u64.checked_shl(exp).unwrap_or(u64::MAX);
    let max_backoff = limits.plugin_restart_max_backoff_ms.max(1);
    let base_ms = limits
        .plugin_restart_initial_backoff_ms
        .saturating_mul(factor)
        .min(max_backoff);
    let jittered_ms = apply_backoff_jitter(base_ms, limits.plugin_restart_jitter_pct, max_backoff);
    let next_retry_at = now
        .checked_add(Duration::from_millis(jittered_ms))
        .unwrap_or(now);
    inner.state = PluginLifecycleState::DegradedRestarting {
        attempt: next_attempt,
        next_retry_at,
        reason: reason.to_owned(),
    };
    inner.last_detail = format!("degraded (restart {next_attempt} queued): {reason}");
    stale
}

pub(crate) fn apply_backoff_jitter(base_ms: u64, jitter_pct: u64, max_backoff_ms: u64) -> u64 {
    let pct = jitter_pct.min(50);
    let delta = base_ms.saturating_mul(pct) / 100;
    if delta == 0 {
        return base_ms.clamp(1, max_backoff_ms);
    }
    let span = delta.saturating_mul(2).saturating_add(1);
    let sample = grdr_crypto::random_bytes_16()
        .ok()
        .and_then(|bytes| {
            bytes
                .get(..8)
                .and_then(|s| s.try_into().ok())
                .map(u64::from_le_bytes)
        })
        .unwrap_or(delta);
    let offset = sample.checked_rem(span).unwrap_or(delta);
    base_ms
        .saturating_sub(delta)
        .saturating_add(offset)
        .clamp(1, max_backoff_ms)
}

/// A failed launch is retried on the restart schedule, so only an untrusted or misconfigured
/// plugin is a final answer. Everything else reaches the outbox as a retry, not a dead letter.
pub(crate) fn retryable_startup_error(err: IntegrationError) -> IntegrationError {
    match err {
        IntegrationError::PluginRpc(msg) | IntegrationError::PluginSupervisor(msg) => {
            IntegrationError::Transient(msg)
        }
        other => other,
    }
}
