// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Supervised out-of-process gRPC plugin host lifecycle, pre-launch verification, and backoff.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use grdr_egress::EgressPolicy;
use grdr_proto::canonical::plugin::{
    ConfigEntry, ConfigureRequest, DescribeRequest, DescribeResponse,
    PluginHealthState as ProtoHealthState,
};
use grdr_schema::limits::{ServerIntegrationsLimits, load_embedded_limits};
use jiff::Timestamp;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex as AsyncMutex;

use crate::IntegrationError;
use crate::adapter::{AdapterFuture, AdapterHealthStatus};
use crate::manifest::ConnectorHealth;
pub use crate::plugin_binary::{
    PinnedPluginBinary, PluginBinaryPolicy, detached_sig_path, parse_binary_policy,
    verify_plugin_binary_file,
};
use crate::plugin_creds::{
    MintedShortLivedCredential, PluginRegistration, PluginRootCredential,
    exchange_short_lived_plugin_credential,
};
use crate::plugin_grpc::{GrpcPluginClient, sanitize_plugin_text};
pub use crate::plugin_host_adapter::{lifecycle_to_connector_health, validate_describe_response};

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
    Failing {
        reason: String,
    },
    Misconfigured {
        reason: String,
    },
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

struct ActiveRuntime {
    process: Box<dyn PluginProcessHandle>,
    client: Arc<GrpcPluginClient>,
    describe: DescribeResponse,
    active_credential: Option<MintedShortLivedCredential>,
    generation: u64,
}

struct HostInner {
    state: PluginLifecycleState,
    restart_attempts: u32,
    generation: u64,
    runtime: Option<ActiveRuntime>,
    last_detail: String,
    delivered_total: u64,
    error_total: u64,
    started_at: Option<Instant>,
}

struct ChildKillGuard(Option<Box<dyn PluginProcessHandle>>);

struct StartingCancelGuard<'a> {
    host: &'a GrpcPluginHost,
    generation: u64,
    armed: bool,
}

pub struct GrpcPluginHost {
    config: GrpcPluginConfig,
    limits: ServerIntegrationsLimits,
    platform: Arc<dyn PluginPlatform>,
    inner: StdMutex<HostInner>,
    startup_lock: AsyncMutex<()>,
    credential_lock: AsyncMutex<()>,
    status_snapshot: StdMutex<AdapterHealthStatus>,
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

impl ChildKillGuard {
    fn defuse(&mut self) -> Result<Box<dyn PluginProcessHandle>, IntegrationError> {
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
        if let Ok(mut inner) = self.host.inner.lock()
            && inner.generation == self.generation
            && inner.state == PluginLifecycleState::Starting
        {
            inner.error_total = inner.error_total.saturating_add(1);
            GrpcPluginHost::transition_to_restart(
                &mut inner,
                &self.host.limits,
                "plugin startup cancelled or timed out",
                Instant::now(),
            );
            self.host.sync_snapshot_from_inner(&inner);
        }
    }
}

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
                let _ = rt.process.kill();
                inner.runtime = None;
                inner.error_total = inner.error_total.saturating_add(1);
                Self::transition_to_restart(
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
            inner.runtime.as_ref().map(|rt| Arc::clone(&rt.client)),
            inner.state.clone(),
            inner.last_detail.clone(),
            inner.delivered_total,
            inner.error_total,
            uptime,
        )
    }

    fn sync_snapshot_from_inner(&self, inner: &HostInner) {
        self.update_status_snapshot(AdapterHealthStatus {
            state: lifecycle_to_connector_health(&inner.state),
            detail: inner.last_detail.clone(),
            uptime_secs: inner.started_at.map_or(0, |s| s.elapsed().as_secs()),
            delivered_total: inner.delivered_total,
            error_total: inner.error_total,
        });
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
            if !live_ok && let Some(mut old) = inner.runtime.take() {
                let _ = old.process.kill();
                inner.error_total = inner.error_total.saturating_add(1);
                Self::transition_to_restart(
                    &mut inner,
                    &self.limits,
                    "plugin process exited unexpectedly",
                    now_inst,
                );
            }
            match &inner.state {
                PluginLifecycleState::Misconfigured { reason } => {
                    return Err(IntegrationError::PluginBinaryUntrusted(reason.clone()));
                }
                PluginLifecycleState::Failing { reason } => {
                    return Err(IntegrationError::PluginSupervisor(reason.clone()));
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
                        let msg = err.to_string();
                        inner.state = PluginLifecycleState::Misconfigured {
                            reason: msg.clone(),
                        };
                        inner.last_detail = msg;
                    } else {
                        Self::transition_to_restart(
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

    async fn launch_and_initialize(&self) -> Result<ActiveRuntime, IntegrationError> {
        let pinned = self.platform.verify_binary(
            &self.config.binary_path,
            &self.config.registration.binary_sha256,
            &self.config.registration.signing_identity,
        )?;
        let startup_timeout = Duration::from_millis(self.limits.plugin_startup_timeout_ms.max(1));
        let rpc_timeout = Duration::from_millis(self.limits.plugin_rpc_timeout_ms.max(1));
        let spawned = self
            .platform
            .spawn_and_connect(
                &pinned,
                &self.config.registration.unix_socket_path,
                startup_timeout,
            )
            .await?;
        let mut kill_guard = ChildKillGuard(Some(spawned.process));
        let client = Arc::new(
            GrpcPluginClient::connect(
                spawned.stream,
                self.limits.plugin_max_message_bytes,
                rpc_timeout,
            )
            .await?,
        );
        let describe = client
            .describe(DescribeRequest {
                host_version: env!("CARGO_PKG_VERSION").to_owned(),
            })
            .await?;
        validate_describe_response(&describe, &self.config)?;

        let settings = self
            .config
            .settings
            .iter()
            .map(|(k, v)| ConfigEntry {
                key: k.clone(),
                value: v.clone(),
            })
            .collect();
        let cfg_resp = client
            .configure(ConfigureRequest {
                instance_id: self.config.instance_id.clone(),
                organisation_id: self.config.organisation_id.clone(),
                settings,
                capture_ceiling: self.config.capture_ceiling.clone(),
            })
            .await?;
        if !cfg_resp.accepted {
            let reason = sanitize_plugin_text(&cfg_resp.message, self.error_max_chars());
            return Err(IntegrationError::InvalidManifest(format!(
                "plugin rejected configuration: {reason}"
            )));
        }
        let initial_cred = self.mint_and_push_credential(&client).await?;
        let process = kill_guard.defuse()?;
        Ok(ActiveRuntime {
            process,
            client,
            describe,
            active_credential: initial_cred,
            generation: 0,
        })
    }

    async fn mint_and_push_credential(
        &self,
        client: &GrpcPluginClient,
    ) -> Result<Option<MintedShortLivedCredential>, IntegrationError> {
        let Some(root) = &self.config.root_credential else {
            return Ok(None);
        };
        let now = Timestamp::now();
        let minted = exchange_short_lived_plugin_credential(
            &self.config.registration,
            root,
            self.config.credential_ttl_secs,
            &self.config.egress,
            now,
        )
        .await?;
        let cred_resp = client.credential(minted.into_proto_request()).await?;
        if !cred_resp.accepted {
            let reason = sanitize_plugin_text(&cred_resp.message, self.error_max_chars());
            return Err(IntegrationError::PluginCredentialExchange(format!(
                "plugin rejected short-lived credential: {reason}"
            )));
        }
        Ok(Some(minted))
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
            let minted = self.mint_and_push_credential(&client).await?;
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
            Self::record_error_locked(&mut inner, &self.limits, err, false);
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
        Self::record_error_locked(&mut inner, &self.limits, err, true);
        self.sync_snapshot_from_inner(&inner);
        self.snapshot_health()
    }

    fn record_error_locked(
        inner: &mut HostInner,
        limits: &ServerIntegrationsLimits,
        err: &IntegrationError,
        degrade_on_rpc_error: bool,
    ) {
        inner.error_total = inner.error_total.saturating_add(1);
        let dead = match inner.runtime.as_mut() {
            Some(rt) => !rt.process.is_running().unwrap_or(false) || !rt.client.is_alive(),
            None => true,
        };
        let reason = sanitize_plugin_text(&err.to_string(), limits.plugin_error_max_chars.max(32));
        if dead || matches!(err, IntegrationError::PluginTransport(_)) {
            if let Some(mut rt) = inner.runtime.take() {
                let _ = rt.process.kill();
            }
            Self::transition_to_restart(inner, limits, &reason, Instant::now());
        } else if degrade_on_rpc_error && inner.state == PluginLifecycleState::Healthy {
            Self::transition_to_restart(inner, limits, &reason, Instant::now());
        } else {
            inner.last_detail = reason;
        }
    }

    fn transition_to_restart(
        inner: &mut HostInner,
        limits: &ServerIntegrationsLimits,
        reason: &str,
        now: Instant,
    ) {
        let next_attempt = inner.restart_attempts.saturating_add(1);
        inner.restart_attempts = next_attempt;
        if next_attempt > limits.plugin_restart_max_attempts {
            let msg = format!(
                "plugin exceeded max restart attempts ({}): {reason}",
                limits.plugin_restart_max_attempts
            );
            inner.state = PluginLifecycleState::Failing {
                reason: msg.clone(),
            };
            inner.last_detail = msg;
            return;
        }
        let exp = next_attempt.saturating_sub(1);
        let factor = 1_u64.checked_shl(exp).unwrap_or(u64::MAX);
        let max_backoff = limits.plugin_restart_max_backoff_ms.max(1);
        let base_ms = limits
            .plugin_restart_initial_backoff_ms
            .saturating_mul(factor)
            .min(max_backoff);
        let jittered_ms =
            apply_backoff_jitter(base_ms, limits.plugin_restart_jitter_pct, max_backoff);
        let next_retry_at = now
            .checked_add(Duration::from_millis(jittered_ms))
            .unwrap_or(now);
        inner.state = PluginLifecycleState::DegradedRestarting {
            attempt: next_attempt,
            next_retry_at,
            reason: reason.to_owned(),
        };
        inner.last_detail = format!("degraded (restart {next_attempt} queued): {reason}");
    }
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
