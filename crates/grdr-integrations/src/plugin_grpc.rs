// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Length-prefixed gRPC over HTTP/2 (`h2`) client for `grdr.plugin.v1alpha1.PluginService`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use bytes::Bytes;
use grdr_proto::canonical::plugin::{
    ActRequest, ActResponse, ConfigureRequest, ConfigureResponse, CredentialRequest,
    CredentialResponse, DeliverRequest, DeliverResponse, DescribeRequest, DescribeResponse,
    HealthRequest, HealthResponse, PollRequest, PollResponse,
};
use grdr_schema::limits::load_embedded_limits;
use http::{HeaderValue, Method, Request, StatusCode};
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;

use crate::IntegrationError;
use crate::plugin_grpc_codec::{
    CONTENT_TYPE_GRPC, GRPC_HEADER_LEN, check_grpc_status, parse_grpc_status_checked,
    validate_grpc_content_type,
};
pub use crate::plugin_grpc_codec::{decode_grpc_frame, encode_grpc_frame, sanitize_plugin_text};
pub use crate::plugin_grpc_server::{GrpcPluginHandler, RpcFuture, serve_plugin_connection};
use zeroize::Zeroize as _;

pub const PLUGIN_SERVICE_PATH: &str = "/grdr.plugin.v1alpha1.PluginService";
const H2_MIN_FRAME_BYTES: u32 = 16_384;
const H2_MAX_FRAME_BYTES: u32 = 1_048_576;
const H2_MAX_HEADER_LIST_BYTES: u32 = 16_384;

pub struct GrpcPluginClient {
    send_req: h2::client::SendRequest<Bytes>,
    alive: Arc<AtomicBool>,
    concurrency: Arc<Semaphore>,
    consecutive_timeouts: AtomicU32,
    timeout_restart_threshold: u32,
    max_message_bytes: usize,
    error_max_chars: usize,
    rpc_timeout: Duration,
}

impl GrpcPluginClient {
    pub async fn connect<S>(
        io: S,
        max_message_bytes: usize,
        rpc_timeout: Duration,
    ) -> Result<Self, IntegrationError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let integrations_limits = load_embedded_limits()
            .map_err(|e| IntegrationError::PluginTransport(e.to_string()))?
            .server
            .integrations;
        let max_streams = integrations_limits.plugin_max_concurrent_streams.max(1);
        let error_max_chars = integrations_limits.plugin_error_max_chars.max(32);
        let timeout_restart_threshold = integrations_limits.plugin_restart_max_attempts.max(1);
        let frame_cap = u32::try_from(max_message_bytes.max(16_384))
            .unwrap_or(H2_MAX_FRAME_BYTES)
            .clamp(H2_MIN_FRAME_BYTES, H2_MAX_FRAME_BYTES);
        let window = u32::try_from(
            integrations_limits
                .plugin_ipc_duplex_buffer_bytes
                .max(65_535),
        )
        .unwrap_or(65_535)
        .min(H2_MAX_FRAME_BYTES.saturating_mul(2));
        let mut builder = h2::client::Builder::new();
        builder
            .initial_window_size(window)
            .initial_connection_window_size(window.saturating_mul(2))
            .max_frame_size(frame_cap)
            .max_header_list_size(H2_MAX_HEADER_LIST_BYTES)
            .max_concurrent_reset_streams(max_streams);
        let (send_req, conn) = builder
            .handshake(io)
            .await
            .map_err(|e| IntegrationError::PluginTransport(format!("HTTP/2 handshake: {e}")))?;
        let alive = Arc::new(AtomicBool::new(true));
        let alive_flag = Arc::clone(&alive);
        tokio::spawn(async move {
            let _ = conn.await;
            alive_flag.store(false, Ordering::Release);
        });
        Ok(Self {
            send_req,
            alive,
            concurrency: Arc::new(Semaphore::new(max_streams)),
            consecutive_timeouts: AtomicU32::new(0),
            timeout_restart_threshold,
            max_message_bytes,
            error_max_chars,
            rpc_timeout,
        })
    }

    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub async fn describe(
        &self,
        req: DescribeRequest,
    ) -> Result<DescribeResponse, IntegrationError> {
        self.unary_call("Describe", &req).await
    }

    pub async fn configure(
        &self,
        req: ConfigureRequest,
    ) -> Result<ConfigureResponse, IntegrationError> {
        self.unary_call("Configure", &req).await
    }

    pub async fn credential(
        &self,
        mut req: CredentialRequest,
    ) -> Result<CredentialResponse, IntegrationError> {
        let framed_res = encode_grpc_frame(&req, self.max_message_bytes);
        zeroize_credential_request(&mut req);
        let framed = framed_res?;
        self.unary_call_framed("Credential", framed).await
    }

    pub async fn deliver(&self, req: DeliverRequest) -> Result<DeliverResponse, IntegrationError> {
        self.unary_call("Deliver", &req).await
    }

    pub async fn poll(&self, req: PollRequest) -> Result<PollResponse, IntegrationError> {
        self.unary_call("Poll", &req).await
    }

    pub async fn act(&self, req: ActRequest) -> Result<ActResponse, IntegrationError> {
        self.unary_call("Act", &req).await
    }

    pub async fn health(&self, req: HealthRequest) -> Result<HealthResponse, IntegrationError> {
        self.unary_call("Health", &req).await
    }

    async fn unary_call<Req, Resp>(&self, method: &str, req: &Req) -> Result<Resp, IntegrationError>
    where
        Req: Message,
        Resp: Message + Default,
    {
        let framed = encode_grpc_frame(req, self.max_message_bytes)?;
        self.unary_call_framed(method, framed).await
    }

    async fn unary_call_framed<Resp>(
        &self,
        method: &str,
        framed: Bytes,
    ) -> Result<Resp, IntegrationError>
    where
        Resp: Message + Default,
    {
        if !self.is_alive() {
            return Err(IntegrationError::PluginTransport(
                "plugin IPC HTTP/2 channel closed".into(),
            ));
        }
        let path = format!("{PLUGIN_SERVICE_PATH}/{method}");
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(format!("http://localhost{path}"))
            .body(())
            .map_err(|e| IntegrationError::PluginRpc(format!("build HTTP/2 request: {e}")))?;
        request.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE_GRPC),
        );
        request
            .headers_mut()
            .insert(http::header::TE, HeaderValue::from_static("trailers"));

        let call_res = tokio::time::timeout(self.rpc_timeout, async {
            let _stream_permit = self.concurrency.acquire().await.map_err(|_| {
                IntegrationError::PluginTransport(
                    "plugin stream concurrency semaphore closed".into(),
                )
            })?;
            let mut ready = self.send_req.clone().ready().await.map_err(|e| {
                self.alive.store(false, Ordering::Release);
                IntegrationError::PluginTransport(format!("HTTP/2 client not ready: {e}"))
            })?;
            let (resp_fut, mut send_stream) = ready.send_request(request, false).map_err(|e| {
                self.alive.store(false, Ordering::Release);
                IntegrationError::PluginTransport(format!("HTTP/2 send_request failed: {e}"))
            })?;
            send_stream.send_data(framed, true).map_err(|e| {
                self.alive.store(false, Ordering::Release);
                IntegrationError::PluginTransport(format!("HTTP/2 send_data failed: {e}"))
            })?;

            let response = resp_fut.await.map_err(|e| {
                self.alive.store(false, Ordering::Release);
                IntegrationError::PluginTransport(format!("HTTP/2 response failed: {e}"))
            })?;
            let status = response.status();
            if status != StatusCode::OK {
                return Err(IntegrationError::PluginRpc(format!(
                    "plugin returned HTTP status {status} on {method}"
                )));
            }
            validate_grpc_content_type(response.headers(), "response")?;
            let header_status = parse_grpc_status_checked(response.headers())?;
            if let Some((code, ref msg)) = header_status {
                check_grpc_status(method, code, msg, self.error_max_chars)?;
            }
            let mut body = response.into_body();
            let cap = GRPC_HEADER_LEN.saturating_add(self.max_message_bytes);
            let mut buf = Vec::new();
            while let Some(chunk_res) = body.data().await {
                let chunk = chunk_res.map_err(|e| {
                    IntegrationError::PluginTransport(format!("gRPC response stream error: {e}"))
                })?;
                if buf.len().saturating_add(chunk.len()) > cap {
                    return Err(IntegrationError::PluginRpc(format!(
                        "gRPC response exceeds {} byte cap",
                        self.max_message_bytes
                    )));
                }
                buf.extend_from_slice(&chunk);
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            let trailers = body
                .trailers()
                .await
                .map_err(|e| IntegrationError::PluginTransport(format!("gRPC trailers: {e}")))?;
            let trailer_status = trailers
                .as_ref()
                .map(parse_grpc_status_checked)
                .transpose()?
                .flatten();
            let (code, msg) = trailer_status.or(header_status).ok_or_else(|| {
                IntegrationError::PluginRpc(format!(
                    "missing mandatory grpc-status metadata from {method}"
                ))
            })?;
            check_grpc_status(method, code, &msg, self.error_max_chars)?;
            if buf.is_empty() {
                return Err(IntegrationError::PluginRpc(format!(
                    "empty gRPC payload returned from {method}"
                )));
            }
            decode_grpc_frame(&buf, self.max_message_bytes)
        })
        .await;
        match call_res {
            Ok(inner) => {
                self.consecutive_timeouts.store(0, Ordering::Release);
                inner
            }
            Err(_) => {
                let streak = self
                    .consecutive_timeouts
                    .fetch_add(1, Ordering::AcqRel)
                    .saturating_add(1);
                if streak >= self.timeout_restart_threshold {
                    self.alive.store(false, Ordering::Release);
                }
                Err(IntegrationError::Transient(format!(
                    "plugin RPC {method} timed out after {}ms",
                    self.rpc_timeout.as_millis()
                )))
            }
        }
    }
}

fn zeroize_credential_request(req: &mut CredentialRequest) {
    req.bearer_token.zeroize();
    if let Some(ref mut v) = req.access_key_id {
        v.zeroize();
    }
    if let Some(ref mut v) = req.secret_access_key {
        v.zeroize();
    }
    if let Some(ref mut v) = req.session_token {
        v.zeroize();
    }
}
