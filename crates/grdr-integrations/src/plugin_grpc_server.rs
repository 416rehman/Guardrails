// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! HTTP/2 server request dispatcher for `grdr.plugin.v1alpha1.PluginService`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use grdr_proto::canonical::plugin::{
    ActRequest, ActResponse, ConfigureRequest, ConfigureResponse, CredentialRequest,
    CredentialResponse, DeliverRequest, DeliverResponse, DescribeRequest, DescribeResponse,
    HealthRequest, HealthResponse, PollRequest, PollResponse,
};
use grdr_schema::limits::load_embedded_limits;
use http::{HeaderMap, HeaderValue, Method, Request, Response};
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;

use crate::IntegrationError;
use crate::plugin_grpc::PLUGIN_SERVICE_PATH;
use crate::plugin_grpc_codec::{
    CONTENT_TYPE_GRPC, GRPC_HEADER_LEN, decode_grpc_frame, encode_grpc_frame, sanitize_plugin_text,
    validate_grpc_content_type,
};

const H2_MIN_FRAME_BYTES: u32 = 16_384;
const H2_MAX_FRAME_BYTES: u32 = 1_048_576;
const H2_MAX_HEADER_LIST_BYTES: u32 = 16_384;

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

pub async fn serve_plugin_connection<S, H>(
    io: S,
    handler: Arc<H>,
    max_message_bytes: usize,
) -> Result<(), IntegrationError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: GrpcPluginHandler,
{
    let limits = load_embedded_limits()
        .map_err(|e| IntegrationError::PluginTransport(e.to_string()))?
        .server
        .integrations;
    let max_streams = limits.plugin_max_concurrent_streams.max(1);
    let max_streams_u32 = u32::try_from(max_streams).unwrap_or(u32::MAX);
    let frame_cap = u32::try_from(max_message_bytes.max(16_384))
        .unwrap_or(H2_MAX_FRAME_BYTES)
        .clamp(H2_MIN_FRAME_BYTES, H2_MAX_FRAME_BYTES);
    let window = u32::try_from(limits.plugin_ipc_duplex_buffer_bytes.max(65_535))
        .unwrap_or(65_535)
        .min(H2_MAX_FRAME_BYTES.saturating_mul(2));
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(max_streams_u32)
        .max_concurrent_reset_streams(max_streams)
        .initial_window_size(window)
        .initial_connection_window_size(window.saturating_mul(2))
        .max_frame_size(frame_cap)
        .max_header_list_size(H2_MAX_HEADER_LIST_BYTES);
    let mut conn = builder
        .handshake(io)
        .await
        .map_err(|e| IntegrationError::PluginTransport(format!("h2 server handshake: {e}")))?;
    let semaphore = Arc::new(Semaphore::new(max_streams));
    while let Some(next_req) = conn.accept().await {
        let (req, mut respond) = match next_req {
            Ok(pair) => pair,
            Err(err) => {
                return Err(IntegrationError::PluginTransport(format!(
                    "h2 server accept: {err}"
                )));
            }
        };
        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
            let _ = send_grpc_error(&mut respond, 8, "too many concurrent plugin streams");
            continue;
        };
        let handler = Arc::clone(&handler);
        tokio::spawn(async move {
            let _permit = permit;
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
    if req.method() != Method::POST {
        let _ = send_grpc_error(&mut respond, 3, "gRPC requests must use HTTP POST");
        return;
    }
    if let Err(err) = validate_grpc_content_type(req.headers(), "request") {
        let _ = send_grpc_error(&mut respond, 3, &err.to_string());
        return;
    }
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
            let mut http_resp = Response::new(());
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
    let mut http_resp = Response::new(());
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
