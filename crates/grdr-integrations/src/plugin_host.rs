// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Supervised out-of-process gRPC plugin host lifecycle, pre-launch verification, and backoff.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use grdr_egress::EgressPolicy;
use grdr_proto::canonical::plugin::{
    ConfigEntry, ConfigureRequest, DescribeRequest, DescribeResponse,
};
use grdr_schema::limits::{ServerIntegrationsLimits, load_embedded_limits};
use jiff::Timestamp;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;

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
use crate::plugin_grpc::GrpcPluginClient;
pub use crate::plugin_host_adapter::lifecycle_to_connector_health;

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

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
}

struct HostInner {
    state: PluginLifecycleState,
    restart_attempts: u32,
    runtime: Option<ActiveRuntime>,
    last_detail: String,
    delivered_total: u64,
    error_total: u64,
    started_at: Option<Instant>,
}

pub struct GrpcPluginHost {
    config: GrpcPluginConfig,
    limits: ServerIntegrationsLimits,
    platform: Arc<dyn PluginPlatform>,
    inner: Mutex<HostInner>,
    status_snapshot: std::sync::Mutex<AdapterHealthStatus>,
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
            inner: Mutex::new(HostInner {
                state: PluginLifecycleState::Stopped,
                restart_attempts: 0,
                runtime: None,
                last_detail: "plugin host stopped".to_owned(),
                delivered_total: 0,
                error_total: 0,
                started_at: None,
            }),
            status_snapshot: std::sync::Mutex::new(AdapterHealthStatus {
                state: ConnectorHealth::Paused,
                detail: "plugin host stopped".to_owned(),
                uptime_secs: 0,
                delivered_total: 0,
                error_total: 0,
            }),
        })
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

    pub(crate) async fn record_deliver_counts(&self, accepted: u32, rejected: u32) {
        let mut inner = self.inner.lock().await;
        inner.delivered_total = inner.delivered_total.saturating_add(u64::from(accepted));
        inner.error_total = inner.error_total.saturating_add(u64::from(rejected));
        self.sync_snapshot_from_inner(&inner);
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
        let mut inner = self.inner.lock().await;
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
        self.inner.lock().await.state.clone()
    }

    pub async fn describe_info(&self) -> Option<DescribeResponse> {
        self.inner
            .lock()
            .await
            .runtime
            .as_ref()
            .map(|rt| rt.describe.clone())
    }

    pub async fn stop(&self) -> Result<(), IntegrationError> {
        let mut inner = self.inner.lock().await;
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
        let now_inst = Instant::now();
        {
            let mut inner = self.inner.lock().await;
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
            inner.state = PluginLifecycleState::Starting;
            self.sync_snapshot_from_inner(&inner);
        }

        match self.launch_and_initialize().await {
            Ok(rt) => {
                let mut inner = self.inner.lock().await;
                inner.runtime = Some(rt);
                inner.state = PluginLifecycleState::Healthy;
                inner.restart_attempts = 0;
                inner.last_detail = "plugin verified, connected, and ready".to_owned();
                if inner.started_at.is_none() {
                    inner.started_at = Some(Instant::now());
                }
                self.sync_snapshot_from_inner(&inner);
                Ok(())
            }
            Err(err) => {
                let mut inner = self.inner.lock().await;
                inner.error_total = inner.error_total.saturating_add(1);
                if matches!(err, IntegrationError::PluginBinaryUntrusted(_)) {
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
        let mut spawned = self
            .platform
            .spawn_and_connect(
                &pinned,
                &self.config.registration.unix_socket_path,
                startup_timeout,
            )
            .await?;
        let client = match GrpcPluginClient::connect(
            spawned.stream,
            self.limits.plugin_max_message_bytes,
            rpc_timeout,
        )
        .await
        {
            Ok(c) => Arc::new(c),
            Err(err) => {
                let _ = spawned.process.kill();
                return Err(err);
            }
        };

        let describe = match client
            .describe(DescribeRequest {
                host_version: env!("CARGO_PKG_VERSION").to_owned(),
            })
            .await
        {
            Ok(d) => d,
            Err(err) => {
                let _ = spawned.process.kill();
                return Err(err);
            }
        };
        if describe.plugin_id != self.config.registration.plugin_id {
            let _ = spawned.process.kill();
            return Err(IntegrationError::PluginBinaryUntrusted(format!(
                "plugin reported id `{}` != configured `{}`",
                describe.plugin_id, self.config.registration.plugin_id
            )));
        }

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
            let _ = spawned.process.kill();
            return Err(IntegrationError::InvalidManifest(format!(
                "plugin rejected configuration: {}",
                cfg_resp.message
            )));
        }

        let mut rt = ActiveRuntime {
            process: spawned.process,
            client,
            describe,
            active_credential: None,
        };
        self.refresh_credential_if_needed(&mut rt).await?;
        Ok(rt)
    }

    async fn refresh_credential_if_needed(
        &self,
        rt: &mut ActiveRuntime,
    ) -> Result<(), IntegrationError> {
        let Some(root) = &self.config.root_credential else {
            return Ok(());
        };
        let now = Timestamp::now();
        let refresh_margin = (self.limits.plugin_credential_min_ttl_secs / 4).max(1);
        let needs_mint = match &rt.active_credential {
            Some(existing) => {
                existing
                    .expires_at
                    .as_second()
                    .saturating_sub(now.as_second())
                    <= refresh_margin
            }
            None => true,
        };
        if !needs_mint {
            return Ok(());
        }
        let minted = exchange_short_lived_plugin_credential(
            &self.config.registration,
            root,
            self.config.credential_ttl_secs,
            &self.config.egress,
            now,
        )
        .await?;
        let cred_resp = rt.client.credential(minted.into_proto_request()).await?;
        if !cred_resp.accepted {
            return Err(IntegrationError::PluginCredentialExchange(format!(
                "plugin rejected short-lived credential: {}",
                cred_resp.message
            )));
        }
        rt.active_credential = Some(minted);
        Ok(())
    }

    pub(crate) async fn ensure_client(&self) -> Result<Arc<GrpcPluginClient>, IntegrationError> {
        self.start_or_recover().await?;
        let mut inner = self.inner.lock().await;
        let Some(rt) = inner.runtime.as_mut() else {
            return Err(IntegrationError::PluginSupervisor(
                "plugin runtime missing after startup".into(),
            ));
        };
        self.refresh_credential_if_needed(rt).await?;
        Ok(Arc::clone(&rt.client))
    }

    pub(crate) async fn handle_call_error(&self, err: &IntegrationError) {
        let mut inner = self.inner.lock().await;
        inner.error_total = inner.error_total.saturating_add(1);
        let dead = match inner.runtime.as_mut() {
            Some(rt) => !rt.process.is_running().unwrap_or(false) || !rt.client.is_alive(),
            None => true,
        };
        if dead || matches!(err, IntegrationError::PluginTransport(_)) {
            if let Some(mut rt) = inner.runtime.take() {
                let _ = rt.process.kill();
            }
            Self::transition_to_restart(&mut inner, &self.limits, &err.to_string(), Instant::now());
        }
        self.sync_snapshot_from_inner(&inner);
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
        let backoff_ms = limits
            .plugin_restart_initial_backoff_ms
            .saturating_mul(factor)
            .min(limits.plugin_restart_max_backoff_ms.max(1));
        let next_retry_at = now
            .checked_add(Duration::from_millis(backoff_ms))
            .unwrap_or(now);
        inner.state = PluginLifecycleState::DegradedRestarting {
            attempt: next_attempt,
            next_retry_at,
            reason: reason.to_owned(),
        };
        inner.last_detail = format!("degraded (restart {next_attempt} queued): {reason}");
    }
}
