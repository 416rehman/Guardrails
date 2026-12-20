// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Protocol-neutral MITM request bridge shared by the HTTP/1.1 and HTTP/2 legs (`B4`).
//!
//! Both legs terminate in hyper, so framing, HPACK, flow control and stream state belong to
//! hyper and the `h2` crate. Policy runs on whole requests and responses here.

use std::fmt::Display;
use std::future::Future;
use std::sync::Arc;

use axum::body::Bytes;
use axum::http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header,
};
use futures_util::stream;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;

use grdr_llm_proto::schema::ProviderSchemaRegistry;
use grdr_llm_proto::stream::LlmStreamInspector;
use grdr_strings::sanitize_untrusted_text;

use crate::cred_inject::{PeerSocketProvenance, resolve_tcp_loopback_provenance_for_profile};
use crate::mitm_body::{
    BufferedBody, Direction, buffer_failure_response, decode_charged, read_bounded_incoming,
};
use crate::mitm_budget::{BufferError, SessionBudget};
use crate::mitm_delivery::{DeadlineStart, DeliveryWatch, charged_body};
use crate::mitm_http_resp::{
    MitmStreamFlavor, MitmUnaryRespInput, build_outbound_response,
    inspect_and_forward_unary_response, pump_response_frames,
};
use crate::mitm_policy::{
    MitmEvalRequest, evaluate_and_prepare_mitm_request, verify_host_consistency,
};
use crate::mitm_stream_out::{StreamCharge, StreamOut};
use crate::router::{MAX_PROXY_BODY_BYTES, ProxyGatewayState};
use crate::sr39::SessionRegistration;
use crate::streaming_policy::{parse_response_encodings, request_encodings};
use crate::tls_mitm::TlsRevocationStatus;
use crate::{ProxyDecisionClient, ProxyError};

pub(crate) type MitmBoxBody = http_body_util::combinators::BoxBody<Bytes, ProxyError>;

pub(crate) enum UpstreamSender {
    Http1(Mutex<hyper::client::conn::http1::SendRequest<MitmBoxBody>>),
    Http2(hyper::client::conn::http2::SendRequest<MitmBoxBody>),
}

pub(crate) struct MitmBridgeCtx<C> {
    pub(crate) upstream: UpstreamSender,
    pub(crate) connect_host: String,
    pub(crate) connect_port: u16,
    pub(crate) reg: SessionRegistration,
    pub(crate) revocation: TlsRevocationStatus,
    pub(crate) peer_provenance: PeerSocketProvenance,
    pub(crate) budget: SessionBudget,
    pub(crate) delivery: DeliveryWatch,
    pub(crate) state: Arc<ProxyGatewayState<C>>,
}

impl UpstreamSender {
    async fn send(&self, req: Request<MitmBoxBody>) -> Result<Response<Incoming>, ProxyError> {
        let sent = match self {
            Self::Http1(sender) => {
                let mut sender = sender.lock().await;
                sender.ready().await.map_err(upstream_error)?;
                sender.send_request(req).await
            }
            Self::Http2(sender) => {
                let mut sender = sender.clone();
                sender.ready().await.map_err(upstream_error)?;
                sender.send_request(req).await
            }
        };
        sent.map_err(upstream_error)
    }

    fn build_request(
        &self,
        method: Method,
        path_and_query: &str,
        mut headers: HeaderMap,
        forward_te_trailers: bool,
        body: MitmBoxBody,
    ) -> Result<Request<MitmBoxBody>, ProxyError> {
        let uri = match self {
            Self::Http1(_) => path_and_query
                .parse::<Uri>()
                .map_err(|e| ProxyError::Transport(e.to_string()))?,
            Self::Http2(_) => {
                let authority = headers
                    .remove(header::HOST)
                    .ok_or_else(|| ProxyError::Transport("missing upstream authority".into()))?;
                if forward_te_trailers {
                    headers.insert(header::TE, HeaderValue::from_static("trailers"));
                }
                Uri::builder()
                    .scheme("https")
                    .authority(authority.as_bytes())
                    .path_and_query(path_and_query)
                    .build()
                    .map_err(|e| ProxyError::Transport(e.to_string()))?
            }
        };
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .body(body)
            .map_err(|e| ProxyError::Transport(e.to_string()))?;
        *req.headers_mut() = headers;
        Ok(req)
    }
}

fn upstream_error(err: hyper::Error) -> ProxyError {
    ProxyError::Transport(format!("upstream MITM request failed: {err}"))
}

pub(crate) fn spawn_until_cut<C, F, E>(
    state: Arc<ProxyGatewayState<C>>,
    session_id: String,
    delivery: DeliveryWatch,
    conn: F,
) -> JoinHandle<()>
where
    C: ProxyDecisionClient + 'static,
    F: Future<Output = Result<(), E>> + Send + 'static,
    E: Display + Send,
{
    let mut cut_rx = state.cut_watch.subscribe();
    tokio::spawn(async move {
        tokio::pin!(conn);
        loop {
            tokio::select! {
                res = &mut conn => {
                    if let Err(err) = res {
                        tracing::debug!(error = %err, "upstream MITM connection ended");
                    }
                    break;
                }
                () = delivery.overrun() => {
                    tracing::debug!("upstream MITM connection cut: delivery deadline passed");
                    break;
                }
                changed = cut_rx.changed() => {
                    if changed.is_err() || is_this_session_cut(&state, &session_id).await {
                        break;
                    }
                }
            }
        }
    })
}

pub(crate) async fn serve_until_cut<C, F, E>(
    state: &Arc<ProxyGatewayState<C>>,
    session_id: &str,
    delivery: &DeliveryWatch,
    conn: F,
) -> Result<(), ProxyError>
where
    C: ProxyDecisionClient + 'static,
    F: Future<Output = Result<(), E>>,
    E: Display,
{
    let mut cut_rx = state.cut_watch.subscribe();
    tokio::pin!(conn);
    loop {
        tokio::select! {
            res = &mut conn => {
                return res.map_err(|e| ProxyError::Transport(format!("downstream MITM error: {e}")));
            }
            () = delivery.overrun() => {
                return Err(ProxyError::Transport(
                    "connection cut: a buffered body was not delivered before its deadline".into(),
                ));
            }
            changed = cut_rx.changed() => {
                if changed.is_err() || is_this_session_cut(state, session_id).await {
                    return Err(ProxyError::SessionEgressCut(session_id.to_owned()));
                }
            }
        }
    }
}

pub(crate) async fn is_this_session_cut<C: ProxyDecisionClient>(
    state: &ProxyGatewayState<C>,
    session_id: &str,
) -> bool {
    if state.is_globally_killed() {
        return true;
    }
    if state.registry.lock().await.is_session_cut(session_id) {
        return true;
    }
    state
        .controls
        .lock()
        .await
        .is_session_blocked_by_kill_or_reset(session_id)
        .is_some()
}

pub(crate) async fn serve_http1_mitm<C: ProxyDecisionClient + 'static>(
    client_tls: ServerTlsStream<TcpStream>,
    upstream_tls: ClientTlsStream<TcpStream>,
    connect_host: String,
    connect_port: u16,
    reg: SessionRegistration,
    revocation: TlsRevocationStatus,
    state: Arc<ProxyGatewayState<C>>,
) -> Result<(), ProxyError> {
    let peer_provenance =
        resolve_tcp_loopback_provenance_for_profile(client_tls.get_ref().0, state.profile).await;

    let flow = state.mitm_body_budget.config();
    let (sender, conn) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(flow.delivery_slice_bytes)
        .handshake(TokioIo::new(upstream_tls))
        .await
        .map_err(|e| ProxyError::Transport(format!("upstream HTTP/1.1 handshake failed: {e}")))?;
    let delivery = DeliveryWatch::new();
    let upstream_driver = spawn_until_cut(
        Arc::clone(&state),
        reg.session_id.clone(),
        delivery.clone(),
        conn,
    );

    let session_id = reg.session_id.clone();
    let ctx = Arc::new(MitmBridgeCtx {
        upstream: UpstreamSender::Http1(Mutex::new(sender)),
        connect_host,
        connect_port,
        reg,
        revocation,
        peer_provenance,
        budget: state.mitm_body_budget.session(&session_id),
        delivery: delivery.clone(),
        state: Arc::clone(&state),
    });
    let svc = service_fn(move |req: Request<Incoming>| {
        let ctx = Arc::clone(&ctx);
        async move { handle_intercepted_request(req, ctx).await }
    });
    let server = hyper::server::conn::http1::Builder::new()
        .max_buf_size(flow.delivery_slice_bytes)
        .serve_connection(TokioIo::new(client_tls), svc);
    let served = serve_until_cut(&state, &session_id, &delivery, server).await;
    upstream_driver.abort();
    served
}

pub(crate) async fn handle_intercepted_request<C: ProxyDecisionClient + 'static>(
    req: Request<Incoming>,
    ctx: Arc<MitmBridgeCtx<C>>,
) -> Result<Response<MitmBoxBody>, std::convert::Infallible> {
    let (parts, incoming) = req.into_parts();
    if parts.method == Method::CONNECT {
        return Ok(mitm_denial_response(&ProxyError::PolicyDenied(
            "GRDR-PROXY-0003: nested CONNECT inside an intercepted tunnel is refused".into(),
        )));
    }
    let buffered = match read_bounded_incoming(incoming, MAX_PROXY_BODY_BYTES, &ctx.budget).await {
        Ok(b) => b,
        Err(err) => return Ok(buffer_failure_response(err, Direction::Request)),
    };

    if let Err(err) = verify_host_consistency(
        &ctx.connect_host,
        ctx.connect_port,
        &parts.headers,
        &parts.uri,
    ) {
        return Ok(mitm_denial_response(&err));
    }

    let decoded = match decode_request_body(&ctx, &parts.headers, buffered).await {
        Ok(body) => body,
        Err(err) => return Ok(buffer_failure_response(err, Direction::Request)),
    };
    let BufferedBody {
        bytes: decoded_body,
        reservation,
    } = decoded;

    let path_and_query = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
    let outcome = match evaluate_and_prepare_mitm_request(
        &ctx.state,
        MitmEvalRequest {
            reg: &ctx.reg,
            connect_host: &ctx.connect_host,
            connect_port: ctx.connect_port,
            method: parts.method.as_str(),
            path_and_query,
            inbound_headers: &parts.headers,
            decoded_body,
            revocation: ctx.revocation,
            peer_provenance: ctx.peer_provenance,
        },
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => return Ok(mitm_denial_response(&err)),
    };

    let forward_te_trailers = parts
        .headers
        .get(header::TE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"trailers"));
    let delivery_config = ctx.budget.config();
    let req_body = charged_body(
        outcome.outbound_body,
        reservation,
        delivery_config.delivery_slice_bytes,
        delivery_config.upstream_request_deadline,
        DeadlineStart::OnFirstSlice,
        &ctx.delivery,
    );
    let up_req = match ctx.upstream.build_request(
        parts.method,
        path_and_query,
        outcome.outbound_headers,
        forward_te_trailers,
        req_body,
    ) {
        Ok(r) => r,
        Err(err) => return Ok(mitm_denial_response(&err)),
    };
    let up_resp = match ctx.upstream.send(up_req).await {
        Ok(resp) => resp,
        Err(err) => return Ok(mitm_denial_response(&err)),
    };

    Ok(stream_intercepted_response(
        Arc::clone(&ctx.state),
        ctx.budget.clone(),
        ctx.delivery.clone(),
        ctx.reg.session_id.clone(),
        outcome.route_id,
        outcome.provider_id,
        up_resp,
    )
    .await)
}

/// Decodes a compressed request body against the session's budget. A session already cut is
/// refused first, so no decode work is spent on it.
async fn decode_request_body<C: ProxyDecisionClient + 'static>(
    ctx: &MitmBridgeCtx<C>,
    headers: &HeaderMap,
    buffered: BufferedBody,
) -> Result<BufferedBody, BufferError> {
    let encodings = request_encodings(headers).map_err(BufferError::Rejected)?;
    if encodings.is_empty() {
        return Ok(buffered);
    }
    if is_this_session_cut(&ctx.state, &ctx.reg.session_id).await {
        return Err(BufferError::Rejected(ProxyError::SessionEgressCut(
            ctx.reg.session_id.clone(),
        )));
    }
    decode_charged(buffered, encodings, MAX_PROXY_BODY_BYTES, &ctx.budget).await
}

async fn stream_intercepted_response<C: ProxyDecisionClient + 'static>(
    state: Arc<ProxyGatewayState<C>>,
    budget: SessionBudget,
    delivery: DeliveryWatch,
    session_id: String,
    route_id: String,
    provider_id: String,
    up_resp: Response<Incoming>,
) -> Response<MitmBoxBody> {
    let status = up_resp.status();
    let resp_headers = up_resp.headers().clone();
    let ct = resp_headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let is_sse = ct.contains("text/event-stream");
    let is_aws = ct.contains("application/vnd.amazon.eventstream");

    let encodings = match parse_response_encodings(&resp_headers) {
        Ok(enc) => enc,
        Err(err) => return mitm_denial_response(&err),
    };
    if !encodings.is_empty() && (is_sse || is_aws) {
        return mitm_denial_response(&ProxyError::UpstreamPayloadRejected(
            "compressed SSE or AWS EventStream responses are forbidden".into(),
        ));
    }

    if !is_sse && !is_aws && (ct.contains("json") || !encodings.is_empty()) {
        return inspect_and_forward_unary_response(
            state,
            MitmUnaryRespInput {
                session_id,
                route_id,
                status,
                resp_headers,
                encodings,
                incoming: up_resp.into_body(),
                budget,
                delivery,
            },
        )
        .await;
    }

    let charge = match StreamCharge::start(budget.clone()) {
        Ok(charge) => charge,
        Err(err) => return buffer_failure_response(err, Direction::Response),
    };
    let (tx, rx) = mpsc::channel(budget.config().stream_channel_frames);
    let out = StreamOut::new(tx, charge.clone(), delivery);
    let flavor = if is_sse {
        let insp = ProviderSchemaRegistry::default_embedded()
            .ok()
            .and_then(|reg| LlmStreamInspector::for_provider(&reg, &provider_id))
            .unwrap_or_else(LlmStreamInspector::generic);
        MitmStreamFlavor::Sse {
            inspector: Box::new(insp),
            raw_event_buf: Vec::new(),
            markdown: crate::response_scan::ResponseMarkdownTracker::new(state.response_scan),
        }
    } else if is_aws {
        MitmStreamFlavor::AwsEventStream {
            buf: Vec::new(),
            markdown: crate::response_scan::ResponseMarkdownTracker::new(state.response_scan),
        }
    } else {
        MitmStreamFlavor::SniffPlain { ws_buf: Vec::new() }
    };

    tokio::spawn(pump_response_frames(
        up_resp.into_body(),
        flavor,
        state,
        session_id,
        route_id,
        out,
        charge,
    ));

    let body_stream = stream::unfold(
        rx,
        |mut r| async move { r.recv().await.map(|item| (item, r)) },
    );
    let boxed = StreamBody::new(body_stream).boxed();
    build_outbound_response(status, &resp_headers, boxed, false)
}

pub(crate) fn mitm_denial_response(err: &ProxyError) -> Response<MitmBoxBody> {
    let payload = serde_json::json!({
        "error": sanitize_untrusted_text(&err.to_string()),
        "code": "GRDR-PROXY-0003"
    })
    .to_string();
    let body = http_body_util::Full::new(Bytes::from(payload))
        .map_err(|never| -> ProxyError { match never {} })
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::FORBIDDEN;
    resp.headers_mut().insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("application/json"),
    );
    resp
}
