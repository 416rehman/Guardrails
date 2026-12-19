// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared out-of-process reference `grdr.plugin.v1alpha1.PluginService` server runner and Windows
//! overlapped named-pipe duplex bridge for `grpc_plugin_e2e`.

use std::collections::BTreeMap;
use std::path::PathBuf;
#[cfg(windows)]
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;
#[cfg(windows)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::task::{Context, Poll};
#[cfg(windows)]
use std::time::Duration;
use std::time::Instant;

use grdr_integrations::plugin_grpc::{GrpcPluginHandler, RpcFuture, serve_plugin_connection};
#[cfg(windows)]
use grdr_integrations::plugin_host::AsyncReadWrite;
use grdr_proto::canonical::common_types::{ProtoDuration, ProtoTimestamp};
use grdr_proto::canonical::plugin::{
    ActRequest, ActResponse, ConfigureRequest, ConfigureResponse, CredentialRequest,
    CredentialResponse, DeliverRequest, DeliverResponse, DescribeRequest, DescribeResponse,
    HealthRequest, HealthResponse, PluginCredentialKind, PluginHealthState, PollRequest,
    PollResponse, PolledEvent,
};
use grdr_schema::limits::load_embedded_limits;
use serde::Serialize;
#[cfg(windows)]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::Mutex;

const DEFAULT_PLUGIN_ID: &str = "reference-siem";
const DEFAULT_VERSION: &str = "0.1.0";

#[cfg(windows)]
pub struct DuplexStopGuard {
    pub stream: DuplexStream,
    pub stop: Arc<AtomicBool>,
    pub link: Arc<grdr_ipc_os::windows_pipe::WindowsNamedPipeLink>,
}

#[cfg(windows)]
impl Drop for DuplexStopGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.link.cancel_pending_io();
    }
}

#[cfg(windows)]
impl AsyncRead for DuplexStopGuard {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

#[cfg(windows)]
impl AsyncWrite for DuplexStopGuard {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.stop.store(true, Ordering::Release);
        self.link.cancel_pending_io();
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(windows)]
pub fn bridge_windows_pipe_async(
    link: Arc<grdr_ipc_os::windows_pipe::WindowsNamedPipeLink>,
) -> Result<Box<dyn AsyncReadWrite>, grdr_integrations::IntegrationError> {
    use grdr_ipc_os::transport::IpcDeadline;
    let limits = load_embedded_limits()
        .map_err(|e| grdr_integrations::IntegrationError::PluginTransport(e.to_string()))?
        .server
        .integrations;
    let (client_end, bridge_end) =
        tokio::io::duplex(limits.plugin_ipc_duplex_buffer_bytes.max(4_096));
    let stop = Arc::new(AtomicBool::new(false));
    let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge_end);
    let chunk_bytes = limits.plugin_ipc_io_chunk_bytes.max(1);
    let chunk_dl = IpcDeadline::from_millis_capped(
        limits.plugin_ipc_connect_attempt_timeout_ms,
        limits.plugin_startup_timeout_ms,
    );
    let write_dl = IpcDeadline::from_millis_capped(
        limits.plugin_ipc_pipe_write_timeout_ms,
        limits.plugin_rpc_timeout_ms.saturating_mul(2),
    );
    let link_r = Arc::clone(&link);
    let stop_r = Arc::clone(&stop);
    tokio::task::spawn_blocking(move || {
        let handle = tokio::runtime::Handle::current();
        let mut buf = vec![0u8; chunk_bytes];
        while !stop_r.load(Ordering::Acquire) {
            match link_r.read_chunk_overlapped(&mut buf, chunk_dl) {
                Ok(0) => break,
                Ok(n) => {
                    let Some(slice) = buf.get(..n) else {
                        break;
                    };
                    if handle.block_on(bridge_wr.write_all(slice)).is_err() {
                        break;
                    }
                    let _ = handle.block_on(bridge_wr.flush());
                }
                Err(grdr_ipc_os::IpcError::DeadlineExceeded { .. }) => continue,
                Err(_) => break,
            }
        }
    });
    let link_w = Arc::clone(&link);
    let stop_w = Arc::clone(&stop);
    tokio::task::spawn_blocking(move || {
        let handle = tokio::runtime::Handle::current();
        let mut buf = vec![0u8; chunk_bytes];
        while !stop_w.load(Ordering::Acquire) {
            match handle.block_on(bridge_rd.read(&mut buf)) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let Some(slice) = buf.get(..n) else {
                        break;
                    };
                    if link_w.write_all_overlapped(slice, write_dl).is_err() {
                        break;
                    }
                }
            }
        }
    });
    Ok(Box::new(DuplexStopGuard {
        stream: client_end,
        stop,
        link,
    }))
}

#[derive(Default, Serialize)]
struct ObservedPluginState {
    configured_instance: Option<String>,
    settings: BTreeMap<String, String>,
    credentials_received: Vec<String>,
    delivered_keys: Vec<String>,
    actions_executed: Vec<String>,
    env_keys: Vec<String>,
}

struct ReferencePlugin {
    plugin_id: String,
    started: Instant,
    state_file: Option<PathBuf>,
    delivered_total: AtomicU64,
    error_total: AtomicU64,
    observed: Mutex<ObservedPluginState>,
}

impl ReferencePlugin {
    async fn persist_observed(&self, guard: &ObservedPluginState) {
        if let Some(ref path) = self.state_file
            && let Ok(bytes) = serde_json::to_vec_pretty(guard)
        {
            let _ = tokio::fs::write(path, bytes).await;
        }
    }
}

impl GrpcPluginHandler for ReferencePlugin {
    fn describe<'a>(&'a self, _req: DescribeRequest) -> RpcFuture<'a, DescribeResponse> {
        Box::pin(async move {
            Ok(DescribeResponse {
                plugin_id: self.plugin_id.clone(),
                version: DEFAULT_VERSION.to_owned(),
                capabilities: vec![
                    "deliver".to_owned(),
                    "poll".to_owned(),
                    "act".to_owned(),
                    "health".to_owned(),
                    "credential".to_owned(),
                ],
                supported_credentials: vec![
                    PluginCredentialKind::OAuthAccessToken as i32,
                    PluginCredentialKind::AwsStsSession as i32,
                    PluginCredentialKind::KafkaSaslOAuthBearer as i32,
                    PluginCredentialKind::EntraToken as i32,
                ],
                allowed_egress_hosts: vec!["siem.example.test".to_owned()],
            })
        })
    }

    fn configure<'a>(&'a self, req: ConfigureRequest) -> RpcFuture<'a, ConfigureResponse> {
        Box::pin(async move {
            let mut settings = BTreeMap::new();
            for entry in req.settings {
                settings.insert(entry.key, entry.value);
            }
            if settings.get("reject_config").map(String::as_str) == Some("true") {
                return Ok(ConfigureResponse {
                    accepted: false,
                    message: "rejected by configuration setting".to_owned(),
                    state: PluginHealthState::Misconfigured as i32,
                });
            }
            let mut guard = self.observed.lock().await;
            guard.configured_instance = Some(req.instance_id);
            guard.settings = settings;
            let mut env_keys: Vec<String> = std::env::vars().map(|(k, _)| k).collect();
            env_keys.sort();
            guard.env_keys = env_keys;
            self.persist_observed(&guard).await;
            Ok(ConfigureResponse {
                accepted: true,
                message: "configured".to_owned(),
                state: PluginHealthState::Healthy as i32,
            })
        })
    }

    fn credential<'a>(&'a self, req: CredentialRequest) -> RpcFuture<'a, CredentialResponse> {
        Box::pin(async move {
            let has_secret = !req.bearer_token.trim().is_empty()
                || (req.access_key_id.is_some()
                    && req.secret_access_key.is_some()
                    && req.session_token.is_some());
            if !has_secret {
                self.error_total.fetch_add(1, Ordering::Relaxed);
                return Ok(CredentialResponse {
                    accepted: false,
                    expires_at: req.expires_at,
                    message: "empty credential material".to_owned(),
                });
            }
            let mut guard = self.observed.lock().await;
            let token_preview = if !req.bearer_token.is_empty() {
                req.bearer_token.clone()
            } else {
                req.session_token.clone().unwrap_or_default()
            };
            guard
                .credentials_received
                .push(format!("{}:{token_preview}", req.credential_id));
            self.persist_observed(&guard).await;
            Ok(CredentialResponse {
                accepted: true,
                expires_at: req.expires_at,
                message: "credential installed".to_owned(),
            })
        })
    }

    fn deliver<'a>(&'a self, req: DeliverRequest) -> RpcFuture<'a, DeliverResponse> {
        Box::pin(async move {
            let accepted = u32::try_from(req.items.len()).unwrap_or(u32::MAX);
            let mut guard = self.observed.lock().await;
            for item in req.items {
                guard.delivered_keys.push(item.dedup_key);
            }
            self.delivered_total
                .fetch_add(u64::from(accepted), Ordering::Relaxed);
            self.persist_observed(&guard).await;
            Ok(DeliverResponse {
                accepted_count: accepted,
                rejected_count: 0,
                rejected_keys: Vec::new(),
                retryable: false,
                error_message: String::new(),
            })
        })
    }

    fn poll<'a>(&'a self, req: PollRequest) -> RpcFuture<'a, PollResponse> {
        Box::pin(async move {
            let limit = req.max_events.min(10);
            let mut events = Vec::new();
            if limit > 0 && req.cursor.is_empty() {
                events.push(PolledEvent {
                    event_id: format!("ev-{}", req.instance_id),
                    source_kind: "reference_audit".to_owned(),
                    observed_at: Some(ProtoTimestamp {
                        seconds: 1_760_000_000,
                        nanos: 0,
                    }),
                    payload_json: br#"{"ok":true}"#.to_vec(),
                });
            }
            Ok(PollResponse {
                events,
                next_cursor: if req.cursor.is_empty() {
                    "cursor-1".to_owned()
                } else {
                    req.cursor
                },
                has_more: false,
            })
        })
    }

    fn act<'a>(&'a self, req: ActRequest) -> RpcFuture<'a, ActResponse> {
        Box::pin(async move {
            let mut guard = self.observed.lock().await;
            guard
                .actions_executed
                .push(format!("{}:{}", req.action_kind, req.target_ref));
            self.persist_observed(&guard).await;
            Ok(ActResponse {
                succeeded: true,
                external_action_id: format!("act-{}", req.idempotency_key),
                summary: format!("acted on {}", req.target_ref),
                retryable: false,
            })
        })
    }

    fn health<'a>(&'a self, _req: HealthRequest) -> RpcFuture<'a, HealthResponse> {
        Box::pin(async move {
            let secs = i64::try_from(self.started.elapsed().as_secs()).unwrap_or(i64::MAX);
            Ok(HealthResponse {
                state: PluginHealthState::Healthy as i32,
                detail: "reference plugin healthy".to_owned(),
                uptime: Some(ProtoDuration {
                    seconds: secs,
                    nanos: 0,
                }),
                delivered_total: self.delivered_total.load(Ordering::Relaxed),
                error_total: self.error_total.load(Ordering::Relaxed),
            })
        })
    }
}

struct CliArgs {
    endpoint: String,
    plugin_id: String,
    state_file: Option<PathBuf>,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut args = std::env::args().skip(1);
    let mut endpoint = None;
    let mut plugin_id = DEFAULT_PLUGIN_ID.to_owned();
    let mut state_file = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--serve-plugin" => {}
            "--endpoint" => {
                endpoint = Some(
                    args.next()
                        .ok_or_else(|| "--endpoint requires value".to_owned())?,
                );
            }
            "--plugin-id" => {
                plugin_id = args
                    .next()
                    .ok_or_else(|| "--plugin-id requires value".to_owned())?;
            }
            "--state-file" => {
                state_file = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| "--state-file requires value".to_owned())?,
                ));
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    let endpoint = endpoint.ok_or_else(|| "--endpoint is required".to_owned())?;
    Ok(CliArgs {
        endpoint,
        plugin_id,
        state_file,
    })
}

#[cfg(unix)]
async fn serve_endpoint(
    endpoint: &str,
    plugin: Arc<ReferencePlugin>,
    max_bytes: usize,
) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    use tokio::net::UnixListener;
    if let Ok(meta) = std::fs::symlink_metadata(endpoint)
        && !meta.is_dir()
    {
        let _ = std::fs::remove_file(endpoint);
    }
    let listener = UnixListener::bind(endpoint).map_err(|e| format!("bind {endpoint}: {e}"))?;
    let _ = std::fs::set_permissions(endpoint, std::fs::Permissions::from_mode(0o600));
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|e| format!("accept {endpoint}: {e}"))?;
        let plugin = Arc::clone(&plugin);
        tokio::spawn(async move {
            let _ = serve_plugin_connection(stream, plugin, max_bytes).await;
        });
    }
}

#[cfg(windows)]
async fn serve_endpoint(
    endpoint: &str,
    plugin: Arc<ReferencePlugin>,
    max_bytes: usize,
) -> Result<(), String> {
    use grdr_ipc_os::IpcError;
    use grdr_ipc_os::windows_pipe_server::WindowsNamedPipeAcceptor;
    use grdr_os_service::pipe_dacl::{
        NamedPipeAccessRight, PipeSecurityProfile, build_named_pipe_dacl,
    };
    let user_sid =
        grdr_peer_os::win_peer::current_process_sid().map_err(|e| format!("current SID: {e}"))?;
    let spec = build_named_pipe_dacl(
        endpoint,
        &PipeSecurityProfile::UserSession { user_sid },
        &[
            NamedPipeAccessRight::FileReadData,
            NamedPipeAccessRight::FileWriteData,
            NamedPipeAccessRight::FileReadAttributes,
            NamedPipeAccessRight::ReadControl,
            NamedPipeAccessRight::Synchronize,
        ],
    )
    .map_err(|e| format!("pipe DACL for {endpoint}: {e}"))?;

    let handle = tokio::runtime::Handle::current();
    let endpoint_owned = endpoint.to_owned();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let mut acceptor = WindowsNamedPipeAcceptor::bind(&endpoint_owned, &spec.sddl)
            .map_err(|e| format!("bind {endpoint_owned}: {e}"))?;
        loop {
            match acceptor.accept(Duration::from_secs(1)) {
                Ok(stream) => {
                    let link = Arc::new(stream.into_link());
                    let plugin = Arc::clone(&plugin);
                    handle.spawn(async move {
                        if let Ok(io) = bridge_windows_pipe_async(link) {
                            let _ = serve_plugin_connection(io, plugin, max_bytes).await;
                        }
                    });
                }
                Err(IpcError::DeadlineExceeded { .. }) => continue,
                Err(IpcError::Stopped) => return Ok(()),
                Err(err) => return Err(format!("accept {endpoint_owned}: {err}")),
            }
        }
    })
    .await
    .map_err(|e| format!("pipe server task join: {e}"))?
}

pub fn run_server_from_args() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("grdr-test-plugin: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let max_bytes = match load_embedded_limits() {
        Ok(l) => l.server.integrations.plugin_max_message_bytes,
        Err(err) => {
            eprintln!("grdr-test-plugin limits error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            eprintln!("grdr-test-plugin runtime error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let plugin = Arc::new(ReferencePlugin {
        plugin_id: args.plugin_id,
        started: Instant::now(),
        state_file: args.state_file,
        delivered_total: AtomicU64::new(0),
        error_total: AtomicU64::new(0),
        observed: Mutex::new(ObservedPluginState::default()),
    });
    rt.block_on(async move {
        if let Err(err) = serve_endpoint(&args.endpoint, plugin, max_bytes).await {
            eprintln!("grdr-test-plugin serve error: {err}");
            return ExitCode::FAILURE;
        }
        ExitCode::SUCCESS
    })
}
