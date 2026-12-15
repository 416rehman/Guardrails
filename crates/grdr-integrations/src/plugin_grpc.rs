// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Length-prefixed gRPC over HTTP/2 (`h2`) client and server codec for `grdr.plugin.v1alpha1.PluginService`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use grdr_proto::canonical::plugin::{
    ActRequest, ActResponse, ConfigureRequest, ConfigureResponse, CredentialRequest,
    CredentialResponse, DeliverRequest, DeliverResponse, DescribeRequest, DescribeResponse,
    HealthRequest, HealthResponse, PollRequest, PollResponse,
};
use grdr_schema::limits::load_embedded_limits;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;

use crate::IntegrationError;

pub const PLUGIN_SERVICE_PATH: &str = "/grdr.plugin.v1alpha1.PluginService";
const GRPC_HEADER_LEN: usize = 5;
const CONTENT_TYPE_GRPC: &str = "application/grpc";

pub type RpcFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, IntegrationError>> + Send + 'a>>;

pub trait GrpcPluginHandler: Send + Sync + 'static {
    fn describe<'a>(&'a self, req: DescribeRequest) -> RpcFuture<'a, DescribeResponse>;
    fn configure<'a>(&'a self, req: ConfigureRequest) -> RpcFuture<'a, ConfigureResponse>;
    fn credential<'a>(&'a self, req: CredentialRequest) -> RpcFuture<'a, CredentialResponse>;
    fn deliver<'a>(&'a self, req: DeliverRequest) -> RpcFuture<'a, DeliverResponse>;
    fn poll<'a>(&'a self, req: PollRequest) -> RpcFuture<'a, PollResponse>;
    fn act<'a>(&'a self, req: ActRequest) -> RpcFuture<'a, ActResponse>;
    fn health<'a>(&'a self, req: HealthRequest) -> RpcFuture<'a, HealthResponse>;
}

pub struct GrpcPluginClient {
    send_req: h2::client::SendRequest<Bytes>,
    alive: Arc<AtomicBool>,
    concurrency: Arc<Semaphore>,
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
        let (send_req, conn) = h2::client::handshake(io)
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
        req: CredentialRequest,
    ) -> Result<CredentialResponse, IntegrationError> {
        self.unary_call("Credential", &req).await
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
        if !self.is_alive() {
            return Err(IntegrationError::PluginTransport(
                "plugin IPC HTTP/2 channel closed".into(),
            ));
        }
        let framed = encode_grpc_frame(req, self.max_message_bytes)?;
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

        tokio::time::timeout(self.rpc_timeout, async {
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
        .await
        .map_err(|_| {
            IntegrationError::Transient(format!(
                "plugin RPC {method} timed out after {}ms",
                self.rpc_timeout.as_millis()
            ))
        })?
    }
}

pub async fn serve_plugin_connection<S, H>(
    io: S,
    handler: Arc<H>,
    max_message_bytes: usize,
) -> Result<(), IntegrationError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: GrpcPluginHandler,
{
    let mut conn = h2::server::handshake(io)
        .await
        .map_err(|e| IntegrationError::PluginTransport(format!("h2 server handshake: {e}")))?;
    while let Some(next_req) = conn.accept().await {
        let (req, respond) = match next_req {
            Ok(pair) => pair,
            Err(err) => {
                return Err(IntegrationError::PluginTransport(format!(
                    "h2 server accept: {err}"
                )));
            }
        };
        let handler = Arc::clone(&handler);
        tokio::spawn(async move {
            handle_server_request(req, respond, handler, max_message_bytes).await;
        });
    }
    Ok(())
}

async fn handle_server_request<H: GrpcPluginHandler>(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    handler: Arc<H>,
    max_message_bytes: usize,
) {
    let path = req.uri().path().to_owned();
    let mut body = req.into_body();
    let cap = GRPC_HEADER_LEN.saturating_add(max_message_bytes);
    let mut buf = Vec::new();
    while let Some(chunk_res) = body.data().await {
        let Ok(chunk) = chunk_res else {
            let _ = send_grpc_error(&mut respond, 13, "stream read failed");
            return;
        };
        if buf.len().saturating_add(chunk.len()) > cap {
            let _ = send_grpc_error(&mut respond, 8, "request exceeds max_message_bytes");
            return;
        }
        buf.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(chunk.len());
    }

    let encoded_res = dispatch_method(handler.as_ref(), &path, &buf, max_message_bytes).await;
    match encoded_res {
        Ok(payload) => {
            let mut http_resp = Response::builder()
                .status(StatusCode::OK)
                .body(())
                .unwrap_or_default();
            http_resp.headers_mut().insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static(CONTENT_TYPE_GRPC),
            );
            let Ok(mut stream) = respond.send_response(http_resp, false) else {
                return;
            };
            if stream.send_data(payload, false).is_err() {
                return;
            }
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", HeaderValue::from_static("0"));
            let _ = stream.send_trailers(trailers);
        }
        Err((code, message)) => {
            let _ = send_grpc_error(&mut respond, code, &message);
        }
    }
}

async fn dispatch_method<H: GrpcPluginHandler>(
    handler: &H,
    path: &str,
    raw_frame: &[u8],
    max_bytes: usize,
) -> Result<Bytes, (i32, String)> {
    let Some(method) = path
        .strip_prefix(PLUGIN_SERVICE_PATH)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return Err((12, format!("unimplemented RPC method `{path}`")));
    };
    match method {
        "Describe" => {
            let req: DescribeRequest = decode_for_server(raw_frame, max_bytes)?;
            let resp = handler
                .describe(req)
                .await
                .map_err(|_| (13, "plugin describe handler failed".to_owned()))?;
            encode_for_server(&resp, max_bytes)
        }
        "Configure" => {
            let req: ConfigureRequest = decode_for_server(raw_frame, max_bytes)?;
            let resp = handler
                .configure(req)
                .await
                .map_err(|_| (3, "plugin configure handler failed".to_owned()))?;
            encode_for_server(&resp, max_bytes)
        }
        "Credential" => {
            let req: CredentialRequest = decode_for_server(raw_frame, max_bytes)?;
            let resp = handler
                .credential(req)
                .await
                .map_err(|_| (16, "plugin credential handler failed".to_owned()))?;
            encode_for_server(&resp, max_bytes)
        }
        "Deliver" => {
            let req: DeliverRequest = decode_for_server(raw_frame, max_bytes)?;
            let resp = handler
                .deliver(req)
                .await
                .map_err(|_| (14, "plugin deliver handler failed".to_owned()))?;
            encode_for_server(&resp, max_bytes)
        }
        "Poll" => {
            let req: PollRequest = decode_for_server(raw_frame, max_bytes)?;
            let resp = handler
                .poll(req)
                .await
                .map_err(|_| (14, "plugin poll handler failed".to_owned()))?;
            encode_for_server(&resp, max_bytes)
        }
        "Act" => {
            let req: ActRequest = decode_for_server(raw_frame, max_bytes)?;
            let resp = handler
                .act(req)
                .await
                .map_err(|_| (13, "plugin act handler failed".to_owned()))?;
            encode_for_server(&resp, max_bytes)
        }
        "Health" => {
            let req: HealthRequest = decode_for_server(raw_frame, max_bytes)?;
            let resp = handler
                .health(req)
                .await
                .map_err(|_| (13, "plugin health handler failed".to_owned()))?;
            encode_for_server(&resp, max_bytes)
        }
        _ => Err((12, format!("unimplemented RPC method `{path}`"))),
    }
}

fn decode_for_server<M: Message + Default>(
    raw: &[u8],
    max_bytes: usize,
) -> Result<M, (i32, String)> {
    decode_grpc_frame(raw, max_bytes).map_err(|e| (3, e.to_string()))
}

fn encode_for_server<M: Message>(msg: &M, max_bytes: usize) -> Result<Bytes, (i32, String)> {
    encode_grpc_frame(msg, max_bytes).map_err(|e| (8, e.to_string()))
}

fn send_grpc_error(
    respond: &mut h2::server::SendResponse<Bytes>,
    grpc_status: i32,
    message: &str,
) -> Result<(), h2::Error> {
    let mut http_resp = Response::builder()
        .status(StatusCode::OK)
        .body(())
        .unwrap_or_default();
    http_resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(CONTENT_TYPE_GRPC),
    );
    if let Ok(val) = HeaderValue::from_str(&grpc_status.to_string()) {
        http_resp.headers_mut().insert("grpc-status", val);
    }
    let error_max_chars = load_embedded_limits()
        .map(|l| l.server.integrations.plugin_error_max_chars)
        .unwrap_or(256)
        .max(32);
    let clean_msg = sanitize_plugin_text(message, error_max_chars);
    if let Ok(val) = HeaderValue::from_str(&clean_msg) {
        http_resp.headers_mut().insert("grpc-message", val);
    }
    let _ = respond.send_response(http_resp, true)?;
    Ok(())
}

pub fn sanitize_plugin_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && !is_bidi_or_invisible_format(*c))
        .take(max_chars)
        .collect()
}

const fn is_bidi_or_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
    )
}

pub fn encode_grpc_frame<M: Message>(
    msg: &M,
    max_message_bytes: usize,
) -> Result<Bytes, IntegrationError> {
    let encoded_len = msg.encoded_len();
    if encoded_len > max_message_bytes {
        return Err(IntegrationError::PluginRpc(format!(
            "encoded message size {encoded_len} exceeds limit {max_message_bytes}"
        )));
    }
    let len_u32 = u32::try_from(encoded_len)
        .map_err(|_| IntegrationError::PluginRpc("encoded message length overflow".into()))?;
    let total = GRPC_HEADER_LEN
        .checked_add(encoded_len)
        .ok_or_else(|| IntegrationError::PluginRpc("frame length overflow".into()))?;
    let mut buf = BytesMut::with_capacity(total);
    buf.put_u8(0);
    buf.put_u32(len_u32);
    msg.encode(&mut buf)
        .map_err(|e| IntegrationError::PluginRpc(format!("protobuf encode: {e}")))?;
    Ok(buf.freeze())
}

pub fn decode_grpc_frame<M: Message + Default>(
    frame: &[u8],
    max_message_bytes: usize,
) -> Result<M, IntegrationError> {
    let header = frame
        .get(..GRPC_HEADER_LEN)
        .ok_or_else(|| IntegrationError::PluginRpc("truncated 5-byte gRPC header".into()))?;
    let compressed = header.first().copied().unwrap_or(1);
    if compressed != 0 {
        return Err(IntegrationError::PluginRpc(format!(
            "unsupported gRPC compression flag {compressed}"
        )));
    }
    let len_bytes: [u8; 4] = header
        .get(1..5)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| IntegrationError::PluginRpc("invalid gRPC length prefix".into()))?;
    let payload_len = usize::try_from(u32::from_be_bytes(len_bytes))
        .map_err(|_| IntegrationError::PluginRpc("gRPC length exceeds usize".into()))?;
    if payload_len > max_message_bytes {
        return Err(IntegrationError::PluginRpc(format!(
            "gRPC payload length {payload_len} exceeds limit {max_message_bytes}"
        )));
    }
    let body = frame
        .get(GRPC_HEADER_LEN..)
        .ok_or_else(|| IntegrationError::PluginRpc("truncated gRPC frame body".into()))?;
    if body.len() != payload_len {
        return Err(IntegrationError::PluginRpc(format!(
            "gRPC frame expected {payload_len} bytes, got {}",
            body.len()
        )));
    }
    M::decode(body).map_err(|e| IntegrationError::PluginRpc(format!("protobuf decode: {e}")))
}

fn parse_grpc_status_checked(
    headers: &HeaderMap,
) -> Result<Option<(i32, String)>, IntegrationError> {
    let Some(raw) = headers.get("grpc-status") else {
        return Ok(None);
    };
    let raw_code = raw
        .to_str()
        .map_err(|_| IntegrationError::PluginRpc("non-UTF-8 grpc-status metadata".into()))?
        .trim();
    let code = raw_code
        .parse::<i32>()
        .map_err(|_| IntegrationError::PluginRpc(format!("invalid grpc-status `{raw_code}`")))?;
    let msg = headers
        .get("grpc-message")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    Ok(Some((code, msg)))
}

fn check_grpc_status(
    method: &str,
    code: i32,
    msg: &str,
    error_max_chars: usize,
) -> Result<(), IntegrationError> {
    if code == 0 {
        return Ok(());
    }
    Err(map_grpc_status_error(
        method,
        code,
        &sanitize_plugin_text(msg, error_max_chars),
    ))
}

fn map_grpc_status_error(method: &str, code: i32, msg: &str) -> IntegrationError {
    if matches!(code, 4 | 14) {
        IntegrationError::Transient(format!("plugin RPC {method} grpc-status={code}: {msg}"))
    } else {
        IntegrationError::PluginRpc(format!("plugin RPC {method} grpc-status={code}: {msg}"))
    }
}
