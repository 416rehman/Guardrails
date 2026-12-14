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
use crate::manifest::ConnectorHealth;
pub use crate::plugin_binary::{
    PinnedPluginBinary, PlatformAttestationPin, PluginBinaryPolicy, detached_sig_path,
    parse_binary_policy, verify_plugin_binary_file,
};
use crate::plugin_creds::{PluginRegistration, PluginRootCredential};
use crate::plugin_grpc::GrpcPluginClient;
pub use crate::plugin_host_adapter::lifecycle_to_connector_health;
pub use crate::plugin_host_state::PluginLifecycleState;
#[cfg(test)]
pub(crate) use crate::plugin_host_state::apply_backoff_jitter;
use crate::plugin_host_state::{
    HostInner, StartingCancelGuard, build_status_snapshot, kill_runtime, record_error_locked,
    transition_to_restart,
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
    pub capture_ceiling: String,
    pub root_credential: Option<PluginRootCredential>,
    pub credential_ttl_secs: i64,
    pub egress: EgressPolicy,
    pub extra_args: Vec<String>,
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

    fn lock_inner(&self) -> Result<std::sync::MutexGuard<'_, HostInner>, IntegrationError> {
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
        if let Ok(mut inner) = self.inner.lock()
            && inner.generation == generation
            && inner.state == PluginLifecycleState::Starting
        {
            inner.error_total = inner.error_total.saturating_add(1);
            transition_to_restart(
                &mut inner,
                &self.limits,
                "plugin startup cancelled or timed out",
                Instant::now(),
            );
            self.sync_snapshot_from_inner(&inner);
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
        status: AdapterHealthStatus,
    ) {
        if let Ok(mut inner) = self.lock_inner() {
            if remote_state == ProtoHealthState::Healthy as i32
                && inner.state == PluginLifecycleState::Healthy
            {
                inner.restart_attempts = 0;
            }
            inner.last_detail = status.detail.clone();
            self.update_status_snapshot(status);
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

    fn sync_snapshot_from_inner(&self, inner: &HostInner) {
        self.update_status_snapshot(build_status_snapshot(inner));
    }

    pub async fn lifecycle_state(&self) -> PluginLifecycleState {
        self.lock_inner()
            .map(|g| g.state.clone())
            .unwrap_or_else(|e| PluginLifecycleState::Failing {
                reason: e.to_string(),
            })
    }

    pub async fn describe_info(&self) -> Option<DescribeResponse> {
        self.lock_inner()
            .ok()
            .and_then(|g| g.runtime.as_ref().map(|rt| rt.describe.clone()))
    }

    pub async fn stop(&self) -> Result<(), IntegrationError> {
        self.stop_sync()
    }

    pub fn stop_sync(&self) -> Result<(), IntegrationError> {
        let mut inner = self.lock_inner()?;
        inner.generation = inner.generation.saturating_add(1);
        if let Some(mut rt) = inner.runtime.take() {
            let _ = rt.process.kill();
        }
        inner.state = PluginLifecycleState::Stopped;
        inner.restart_attempts = 0;
        inner.last_detail = "plugin host stopped".to_owned();
        self.sync_snapshot_from_inner(&inner);
        Ok(())
    }

    pub async fn start_or_recover(&self) -> Result<(), IntegrationError> {
        let _startup_guard = self.startup_lock.lock().await;
        let now_inst = Instant::now();
        let target_gen = {
            let mut inner = self.lock_inner()?;
            let live_ok = match inner.runtime.as_mut() {
                Some(rt) => rt.process.is_running().unwrap_or(false) && rt.client.is_alive(),
                None => false,
            };
            if live_ok && inner.state == PluginLifecycleState::Healthy {
                return Ok(());
            }
            if !live_ok && inner.runtime.is_some() {
                kill_runtime(&mut inner);
                inner.error_total = inner.error_total.saturating_add(1);
                transition_to_restart(
                    &mut inner,
                    &self.limits,
                    "plugin process exited unexpectedly",
                    now_inst,
                );
            }
            match &inner.state {
                PluginLifecycleState::Misconfigured { reason } => {
                    let msg = reason.clone();
                    kill_runtime(&mut inner);
                    return Err(IntegrationError::PluginBinaryUntrusted(msg));
                }
                PluginLifecycleState::Failing { reason } => {
                    let msg = reason.clone();
                    kill_runtime(&mut inner);
                    return Err(IntegrationError::PluginSupervisor(msg));
                }
                PluginLifecycleState::DegradedRestarting {
                    next_retry_at,
                    reason,
                    ..
                } => {
                    if now_inst < *next_retry_at {
                        return Err(IntegrationError::Transient(format!(
                            "plugin `{}` restarting after backoff ({reason})",
                            self.config.registration.plugin_id
                        )));
                    }
                }
                PluginLifecycleState::Stopped
                | PluginLifecycleState::Starting
                | PluginLifecycleState::Healthy => {}
            }
            kill_runtime(&mut inner);
            inner.generation = inner.generation.saturating_add(1);
            inner.state = PluginLifecycleState::Starting;
            inner.last_detail = "starting plugin host".to_owned();
            self.sync_snapshot_from_inner(&inner);
            inner.generation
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
                let mut inner = self.lock_inner()?;
                if inner.generation != target_gen || inner.state != PluginLifecycleState::Starting {
                    let _ = rt.process.kill();
                    return Err(IntegrationError::PluginSupervisor(
                        "plugin host stopped while startup was completing".into(),
                    ));
                }
                rt.generation = target_gen;
                if let Some(mut old) = inner.runtime.replace(rt) {
                    let _ = old.process.kill();
                }
                inner.state = PluginLifecycleState::Healthy;
                inner.last_detail = "plugin verified, connected, and ready".to_owned();
                if inner.started_at.is_none() {
                    inner.started_at = Some(Instant::now());
                }
                self.sync_snapshot_from_inner(&inner);
                Ok(())
            }
            Err(err) => {
                let mut inner = self.lock_inner()?;
                if inner.generation == target_gen {
                    inner.error_total = inner.error_total.saturating_add(1);
                    if matches!(
                        err,
                        IntegrationError::PluginBinaryUntrusted(_)
                            | IntegrationError::InvalidManifest(_)
                    ) {
                        kill_runtime(&mut inner);
                        let msg = err.to_string();
                        inner.state = PluginLifecycleState::Misconfigured {
                            reason: msg.clone(),
                        };
                        inner.last_detail = msg;
                    } else {
                        transition_to_restart(
                            &mut inner,
                            &self.limits,
                            &err.to_string(),
                            Instant::now(),
                        );
                    }
                    self.sync_snapshot_from_inner(&inner);
                }
                Err(err)
            }
        }
    }

    pub(crate) async fn ensure_client(&self) -> Result<Arc<GrpcPluginClient>, IntegrationError> {
        self.start_or_recover().await?;
        let _cred_guard = self.credential_lock.lock().await;
        let (client, rt_gen, needs_mint) = {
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
            let needs_mint = if self.config.root_credential.is_none() {
                false
            } else {
                match &rt.active_credential {
                    Some(existing) => {
                        existing
                            .expires_at
                            .as_second()
                            .saturating_sub(Timestamp::now().as_second())
                            <= refresh_margin
                    }
                    None => true,
                }
            };
            (Arc::clone(&rt.client), rt.generation, needs_mint)
        };
        if needs_mint {
            let minted = match self.mint_and_push_credential(&client).await {
                Ok(minted) => minted,
                Err(err) => {
                    self.handle_call_error(&err).await;
                    return Err(err);
                }
            };
            let mut inner = self.lock_inner()?;
            if let Some(rt) = inner.runtime.as_mut()
                && rt.generation == rt_gen
            {
                rt.active_credential = minted;
            }
        }
        Ok(client)
    }

    pub(crate) async fn handle_call_error(&self, err: &IntegrationError) {
        if let Ok(mut inner) = self.lock_inner() {
            record_error_locked(&mut inner, &self.limits, err, false);
            self.sync_snapshot_from_inner(&inner);
        }
    }

    pub(crate) async fn handle_health_error(&self, err: &IntegrationError) -> AdapterHealthStatus {
        let Ok(mut inner) = self.lock_inner() else {
            return AdapterHealthStatus {
                state: ConnectorHealth::Degraded,
                detail: err.to_string(),
                uptime_secs: 0,
                delivered_total: 0,
                error_total: 1,
            };
        };
        record_error_locked(&mut inner, &self.limits, err, true);
        self.sync_snapshot_from_inner(&inner);
        self.snapshot_health()
    }
}
