// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Supervised out-of-process gRPC plugin host lifecycle, pre-launch verification, and backoff.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use grdr_egress::EgressPolicy;
use grdr_proto::canonical::plugin::{DescribeResponse, PluginHealthState as ProtoHealthState};
use grdr_schema::limits::{ServerIntegrationsLimits, load_embedded_limits};
use jiff::Timestamp;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex as AsyncMutex;

use crate::IntegrationError;
use crate::adapter::{AdapterFuture, AdapterHealthStatus};
use crate::manifest::{CaptureCeiling, ConnectorHealth};
pub use crate::plugin_binary::{
    PinnedPluginBinary, PlatformAttestationPin, PluginBinaryPolicy, detached_sig_path,
    parse_binary_policy, verify_plugin_binary_file,
};
use crate::plugin_creds::{PluginRegistration, PluginRootCredential};
use crate::plugin_grpc::{GrpcPluginClient, sanitize_plugin_text};
pub use crate::plugin_host_adapter::lifecycle_to_connector_health;
pub use crate::plugin_host_state::PluginLifecycleState;
#[cfg(test)]
pub(crate) use crate::plugin_host_state::apply_backoff_jitter;
use crate::plugin_host_state::{
    ActiveRuntime, HostInner, build_status_snapshot, kill_runtime_blocking, kill_runtimes_async,
    record_error_locked, take_runtime, transition_to_restart,
};

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}

pub trait PluginProcessHandle: Send + Sync {
    fn child_pid(&self) -> u32;
    fn is_running(&mut self) -> Result<bool, IntegrationError>;
    fn kill(&mut self) -> Result<(), IntegrationError>;
}

pub struct SpawnedPluginProcess {
    pub process: Box<dyn PluginProcessHandle>,
    pub stream: Box<dyn AsyncReadWrite>,
}

pub trait PluginPlatform: Send + Sync {
    fn verify_binary(
        &self,
        path: &Path,
        expected_sha256: &str,
        expected_signing_identity: &str,
    ) -> Result<PinnedPluginBinary, IntegrationError>;

    fn spawn_and_connect(
        &self,
        binary: &PinnedPluginBinary,
        ipc_endpoint: &str,
        startup_timeout: Duration,
    ) -> AdapterFuture<'_, SpawnedPluginProcess>;
}

#[derive(Clone)]
pub struct GrpcPluginConfig {
    pub instance_id: String,
    pub organisation_id: String,
    pub registration: PluginRegistration,
    pub binary_path: PathBuf,
    pub settings: BTreeMap<String, String>,
    pub capture_ceiling: CaptureCeiling,
    pub root_credential: Option<PluginRootCredential>,
    pub credential_ttl_secs: i64,
    pub egress: EgressPolicy,
}

pub struct GrpcPluginHost {
    pub(crate) config: GrpcPluginConfig,
    pub(crate) limits: ServerIntegrationsLimits,
    pub(crate) platform: Arc<dyn PluginPlatform>,
    inner: StdMutex<HostInner>,
    startup_lock: AsyncMutex<()>,
    credential_lock: AsyncMutex<()>,
    status_snapshot: StdMutex<AdapterHealthStatus>,
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

impl GrpcPluginConfig {
    pub fn binary_policy(&self) -> Result<PluginBinaryPolicy, IntegrationError> {
        parse_binary_policy(&self.registration.signing_identity)
    }
}

impl GrpcPluginHost {
    pub fn new(
        config: GrpcPluginConfig,
        platform: Arc<dyn PluginPlatform>,
    ) -> Result<Self, IntegrationError> {
        let limits = load_embedded_limits()
            .map_err(|e| IntegrationError::PluginSupervisor(e.to_string()))?
            .server
            .integrations;
        Ok(Self {
            config,
            limits,
            platform,
            inner: StdMutex::new(HostInner {
                state: PluginLifecycleState::Stopped,
                restart_attempts: 0,
                generation: 0,
                runtime: None,
                last_detail: "plugin host stopped".to_owned(),
                delivered_total: 0,
                error_total: 0,
                started_at: None,
                probe_health: None,
                credential_refresh_error: None,
            }),
            startup_lock: AsyncMutex::new(()),
            credential_lock: AsyncMutex::new(()),
            status_snapshot: StdMutex::new(AdapterHealthStatus {
                state: ConnectorHealth::Paused,
                detail: "plugin host stopped".to_owned(),
                uptime_secs: 0,
                delivered_total: 0,
                error_total: 0,
            }),
        })
    }

    #[cfg(test)]
    pub(crate) fn set_test_limits(&mut self, limits: ServerIntegrationsLimits) {
        self.limits = limits;
    }

    #[cfg(test)]
    pub(crate) fn restart_attempts_for_test(&self) -> u32 {
        self.inner.lock().map(|g| g.restart_attempts).unwrap_or(0)
    }

    pub(crate) fn lock_inner(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, HostInner>, IntegrationError> {
        self.inner
            .lock()
            .map_err(|_| IntegrationError::PluginSupervisor("plugin host lock poisoned".into()))
    }

    #[must_use]
    pub fn snapshot_health(&self) -> AdapterHealthStatus {
        self.status_snapshot
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| AdapterHealthStatus {
                state: ConnectorHealth::Degraded,
                detail: "plugin health snapshot lock unavailable".to_owned(),
                uptime_secs: 0,
                delivered_total: 0,
                error_total: 1,
            })
    }

    pub(crate) fn update_status_snapshot(&self, status: AdapterHealthStatus) {
        if let Ok(mut guard) = self.status_snapshot.lock() {
            *guard = status;
        }
    }

    #[must_use]
    pub(crate) fn instance_id_ref(&self) -> &str {
        &self.config.instance_id
    }

    #[must_use]
    pub(crate) fn organisation_id_ref(&self) -> &str {
        &self.config.organisation_id
    }

    #[must_use]
    pub(crate) fn error_max_chars(&self) -> usize {
        self.limits.plugin_error_max_chars.max(32)
    }

    pub(crate) fn abort_cancelled_startup(&self, generation: u64) {
        let stale = if let Ok(mut inner) = self.inner.lock()
            && inner.generation == generation
            && inner.state == PluginLifecycleState::Starting
        {
            inner.error_total = inner.error_total.saturating_add(1);
            let rt = transition_to_restart(
                &mut inner,
                &self.limits,
                "plugin startup cancelled or timed out",
                Instant::now(),
            );
            self.sync_snapshot_from_inner(&inner);
            rt
        } else {
            None
        };
        if let Some(rt) = stale {
            kill_runtime_blocking(rt);
        }
    }

    pub(crate) async fn record_deliver_counts(&self, accepted: u32, rejected: u32) {
        if let Ok(mut inner) = self.lock_inner() {
            inner.delivered_total = inner.delivered_total.saturating_add(u64::from(accepted));
            inner.error_total = inner.error_total.saturating_add(u64::from(rejected));
            if accepted > 0 && inner.state == PluginLifecycleState::Healthy {
                inner.restart_attempts = 0;
            }
            self.sync_snapshot_from_inner(&inner);
        }
    }

    pub(crate) async fn record_verified_work(&self) {
        if let Ok(mut inner) = self.lock_inner() {
            if inner.state == PluginLifecycleState::Healthy {
                inner.restart_attempts = 0;
            }
            self.sync_snapshot_from_inner(&inner);
        }
    }

    pub(crate) async fn record_remote_health(
        &self,
        remote_state: i32,
        mut status: AdapterHealthStatus,
    ) -> AdapterHealthStatus {
        if let Ok(mut inner) = self.lock_inner() {
            if let Some(reason) = inner.credential_refresh_error.clone()
                && status.state == ConnectorHealth::Healthy
            {
                status.state = ConnectorHealth::Degraded;
                status.detail = reason;
            }
            if remote_state == ProtoHealthState::Healthy as i32
                && inner.state == PluginLifecycleState::Healthy
                && inner.credential_refresh_error.is_none()
            {
                inner.restart_attempts = 0;
            }
            inner.last_detail = status.detail.clone();
            inner.probe_health = (status.state != ConnectorHealth::Healthy).then_some(status.state);
            self.update_status_snapshot(status.clone());
        }
        status
    }

    pub(crate) fn plugin_id_ref(&self) -> &str {
        &self.config.registration.plugin_id
    }

    pub(crate) fn startup_lock_ref(&self) -> &AsyncMutex<()> {
        &self.startup_lock
    }

    fn clean_text_inner(&self, text: &str) -> String {
        sanitize_plugin_text(text, self.limits.plugin_error_max_chars.max(32))
    }

    pub(crate) fn clean_text(&self, text: &str) -> String {
        self.clean_text_inner(text)
    }

    pub(crate) fn sync_snapshot_from_inner(&self, inner: &HostInner) {
        self.update_status_snapshot(build_status_snapshot(inner));
    }

    pub async fn lifecycle_state(&self) -> PluginLifecycleState {
        self.lock_inner()
            .map(|g| g.state.clone())
            .unwrap_or_else(|e| PluginLifecycleState::Failing {
                reason: e.to_string(),
                next_retry_at: Instant::now(),
            })
    }

    pub async fn describe_info(&self) -> Option<DescribeResponse> {
        self.lock_inner()
            .ok()
            .and_then(|g| g.runtime.as_ref().map(|rt| rt.describe.clone()))
    }

    pub(crate) fn kill_timeout(&self) -> Duration {
        Duration::from_millis(self.limits.plugin_rpc_timeout_ms.max(1))
    }

    pub async fn stop(&self) -> Result<(), IntegrationError> {
        let stale = self.take_and_mark_stopped()?;
        if let Some(rt) = stale {
            kill_runtimes_async(vec![rt], self.kill_timeout()).await;
        }
        Ok(())
    }

    pub fn stop_sync(&self) -> Result<(), IntegrationError> {
        if let Some(rt) = self.take_and_mark_stopped()? {
            kill_runtime_blocking(rt);
        }
        Ok(())
    }

    fn take_and_mark_stopped(&self) -> Result<Option<ActiveRuntime>, IntegrationError> {
        let mut inner = self.lock_inner()?;
        inner.generation = inner.generation.saturating_add(1);
        let stale = take_runtime(&mut inner);
        inner.state = PluginLifecycleState::Stopped;
        inner.restart_attempts = 0;
        inner.last_detail = "plugin host stopped".to_owned();
        self.sync_snapshot_from_inner(&inner);
        Ok(stale)
    }

    pub(crate) async fn ensure_client(&self) -> Result<Arc<GrpcPluginClient>, IntegrationError> {
        self.start_or_recover().await?;
        let _cred_guard = self.credential_lock.lock().await;
        let (client, rt_gen, needs_mint, lease_still_valid) = {
            let inner = self.lock_inner()?;
            let Some(rt) = inner.runtime.as_ref() else {
                return Err(IntegrationError::PluginSupervisor(
                    "plugin runtime missing after startup".into(),
                ));
            };
            let divisor = self.limits.plugin_credential_refresh_divisor.max(1);
            let refresh_margin = self
                .limits
                .plugin_credential_min_ttl_secs
                .checked_div(divisor)
                .unwrap_or(self.limits.plugin_credential_min_ttl_secs)
                .max(1);
            let now_sec = Timestamp::now().as_second();
            let (needs_mint, lease_still_valid) = if self.config.root_credential.is_none() {
                (false, true)
            } else {
                match &rt.active_credential {
                    Some(existing) => (
                        existing.expires_at.as_second().saturating_sub(now_sec) <= refresh_margin,
                        existing.expires_at.as_second() > now_sec,
                    ),
                    None => (true, false),
                }
            };
            (
                Arc::clone(&rt.client),
                rt.generation,
                needs_mint,
                lease_still_valid,
            )
        };
        if needs_mint {
            let minted = match self.mint_and_push_credential(&client).await {
                Ok(minted) => minted,
                Err(err) => {
                    let restart = !lease_still_valid;
                    if lease_still_valid && let Ok(mut inner) = self.lock_inner() {
                        inner.credential_refresh_error = Some(self.clean_text(&err.to_string()));
                    }
                    let _ = self.handle_health_error(&err, restart).await;
                    return Err(err);
                }
            };
            let mut inner = self.lock_inner()?;
            if let Some(rt) = inner.runtime.as_mut()
                && rt.generation == rt_gen
            {
                rt.active_credential = minted;
                if inner.credential_refresh_error.take().is_some() {
                    inner.probe_health = None;
                }
            }
        }
        Ok(client)
    }

    pub(crate) async fn handle_call_error(&self, err: &IntegrationError) {
        let stale = if let Ok(mut inner) = self.lock_inner() {
            let rt = record_error_locked(&mut inner, &self.limits, err, false);
            self.sync_snapshot_from_inner(&inner);
            rt
        } else {
            None
        };
        if let Some(rt) = stale {
            kill_runtimes_async(vec![rt], self.kill_timeout()).await;
        }
    }

    /// Records a health failure. A live plugin is restarted only when `restart` is set; a failed
    /// Health RPC alone reports degraded and keeps the process.
    pub(crate) async fn handle_health_error(
        &self,
        err: &IntegrationError,
        restart: bool,
    ) -> AdapterHealthStatus {
        let (status, stale) = {
            let Ok(mut inner) = self.lock_inner() else {
                return AdapterHealthStatus {
                    state: ConnectorHealth::Degraded,
                    detail: err.to_string(),
                    uptime_secs: 0,
                    delivered_total: 0,
                    error_total: 1,
                };
            };
            let rt = record_error_locked(&mut inner, &self.limits, err, restart);
            if inner.state == PluginLifecycleState::Healthy {
                inner.probe_health = Some(ConnectorHealth::Degraded);
            }
            let status = build_status_snapshot(&inner);
            self.update_status_snapshot(status.clone());
            (status, rt)
        };
        if let Some(rt) = stale {
            kill_runtimes_async(vec![rt], self.kill_timeout()).await;
        }
        status
    }
}
