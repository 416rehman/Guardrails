// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! HTTP/1.1 MITM server/client connection bridge and response stream enforcement (`B4`).

use std::sync::Arc;

use axum::body::Bytes;
use axum::http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use futures_util::stream;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc};
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;

use grdr_llm_proto::schema::ProviderSchemaRegistry;
use grdr_llm_proto::stream::LlmStreamInspector;
use grdr_strings::sanitize_untrusted_text;

use crate::cred_inject::{PeerSocketProvenance, resolve_tcp_loopback_provenance};
use crate::h2_wire::is_this_session_cut;
use crate::mitm_http_resp::{
    MitmStreamFlavor, MitmUnaryRespInput, build_h1_outbound_response,
    inspect_and_forward_unary_h1_response, pump_h1_response_frames,
};
use crate::mitm_policy::{
    MitmEvalRequest, evaluate_and_prepare_mitm_request, verify_host_consistency,
};
use crate::router::{MAX_PROXY_BODY_BYTES, ProxyGatewayState};
use crate::sr39::SessionRegistration;
use crate::streaming_policy::parse_response_encodings;
use crate::tls_mitm::TlsRevocationStatus;
use crate::{ProxyDecisionClient, ProxyError};

pub(crate) type MitmBoxBody = http_body_util::combinators::BoxBody<Bytes, ProxyError>;

struct H1MitmBridgeCtx<C> {
    upstream_sender: Arc<Mutex<hyper::client::conn::http1::SendRequest<MitmBoxBody>>>,
    connect_host: String,
    connect_port: u16,
    reg: SessionRegistration,
    revocation: TlsRevocationStatus,
    peer_provenance: PeerSocketProvenance,
    state: Arc<ProxyGatewayState<C>>,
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
    let peer_provenance = resolve_tcp_loopback_provenance(client_tls.get_ref().0);

    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(upstream_tls))
        .await
        .map_err(|e| ProxyError::Transport(format!("upstream HTTP/1.1 handshake failed: {e}")))?;

    let mut cut_rx = state.cut_watch.subscribe();
    let state_conn = Arc::clone(&state);
    let session_conn = reg.session_id.clone();
    let conn_handle = tokio::spawn(async move {
        tokio::pin!(conn);
        loop {
            tokio::select! {
                res = &mut conn => {
                    if let Err(err) = res {
                        tracing::debug!(error = %err, "upstream HTTP/1.1 MITM connection ended");
                    }
                    break;
                }
                changed = cut_rx.changed() => {
                    if changed.is_err() || is_this_session_cut(&state_conn, &session_conn).await {
                        break;
                    }
                }
            }
        }
    });

    let session_id_for_cut = reg.session_id.clone();
    let state_cut = Arc::clone(&state);
    let mut server_cut = state.cut_watch.subscribe();
    let bridge_ctx = Arc::new(H1MitmBridgeCtx {
        upstream_sender: Arc::new(Mutex::new(sender)),
        connect_host,
        connect_port,
        reg,
        revocation,
        peer_provenance,
        state,
    });

    let svc = service_fn(move |req: Request<Incoming>| {
        let ctx = Arc::clone(&bridge_ctx);
        async move { handle_intercepted_h1_request(req, ctx).await }
    });

    let server_fut =
        hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(client_tls), svc);
    tokio::pin!(server_fut);
    loop {
        tokio::select! {
            res = &mut server_fut => {
                res.map_err(|e| ProxyError::Transport(format!("downstream HTTP/1.1 MITM error: {e}")))?;
                break;
            }
            changed = server_cut.changed() => {
                if changed.is_err() || is_this_session_cut(&state_cut, &session_id_for_cut).await {
                    conn_handle.abort();
                    return Err(ProxyError::SessionEgressCut(session_id_for_cut));
                }
            }
        }
    }
    conn_handle.abort();
    Ok(())
}

async fn handle_intercepted_h1_request<C: ProxyDecisionClient + 'static>(
    req: Request<Incoming>,
    ctx: Arc<H1MitmBridgeCtx<C>>,
) -> Result<Response<MitmBoxBody>, std::convert::Infallible> {
    let (parts, incoming) = req.into_parts();
    let raw_body = match read_bounded_incoming(incoming, MAX_PROXY_BODY_BYTES).await {
        Ok(b) => b,
        Err(err) => return Ok(mitm_denial_response(&err)),
    };

    if let Err(err) = verify_host_consistency(
        &ctx.connect_host,
        ctx.connect_port,
        &parts.headers,
        &parts.uri,
    ) {
        return Ok(mitm_denial_response(&err));
    }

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
            raw_body: &raw_body,
            revocation: ctx.revocation,
            peer_provenance: ctx.peer_provenance,
        },
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => return Ok(mitm_denial_response(&err)),
    };

    let req_body = http_body_util::Full::new(Bytes::from(outcome.outbound_body))
        .map_err(|never| -> ProxyError { match never {} })
        .boxed();
    let mut up_req = match Request::builder()
        .method(parts.method)
        .uri(path_and_query)
        .body(req_body)
    {
        Ok(r) => r,
        Err(e) => return Ok(mitm_denial_response(&ProxyError::Transport(e.to_string()))),
    };
    *up_req.headers_mut() = outcome.outbound_headers;

    let up_resp = {
        let mut sender = ctx.upstream_sender.lock().await;
        if let Err(e) = sender.ready().await {
            return Ok(mitm_denial_response(&ProxyError::Transport(format!(
                "upstream HTTP/1.1 connection not ready: {e}"
            ))));
        }
        match sender.send_request(up_req).await {
            Ok(resp) => resp,
            Err(e) => {
                return Ok(mitm_denial_response(&ProxyError::Transport(format!(
                    "upstream HTTP/1.1 request failed: {e}"
                ))));
            }
        }
    };

    Ok(stream_intercepted_h1_response(
        Arc::clone(&ctx.state),
        ctx.reg.session_id.clone(),
        outcome.route_id,
        outcome.provider_id,
        up_resp,
    )
    .await)
}

async fn stream_intercepted_h1_response<C: ProxyDecisionClient + 'static>(
    state: Arc<ProxyGatewayState<C>>,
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
        return mitm_denial_response(&ProxyError::Sr39Rejected(
            "compressed SSE or AWS EventStream responses are forbidden".into(),
        ));
    }

    if !is_sse && !is_aws && (ct.contains("json") || !encodings.is_empty()) {
        return inspect_and_forward_unary_h1_response(
            state,
            MitmUnaryRespInput {
                session_id,
                route_id,
                status,
                resp_headers,
                encodings,
                incoming: up_resp.into_body(),
            },
        )
        .await;
    }

    let (tx, rx) = mpsc::channel(16);
    let flavor = if is_sse {
        let insp = ProviderSchemaRegistry::default_embedded()
            .ok()
            .and_then(|reg| LlmStreamInspector::for_provider(&reg, &provider_id))
            .unwrap_or_else(LlmStreamInspector::generic);
        MitmStreamFlavor::Sse {
            inspector: Box::new(insp),
            raw_event_buf: Vec::new(),
        }
    } else if is_aws {
        MitmStreamFlavor::AwsEventStream { buf: Vec::new() }
    } else {
        MitmStreamFlavor::SniffPlain { ws_buf: Vec::new() }
    };

    tokio::spawn(pump_h1_response_frames(
        up_resp.into_body(),
        flavor,
        state,
        session_id,
        route_id,
        tx,
    ));

    let body_stream = stream::unfold(
        rx,
        |mut r| async move { r.recv().await.map(|item| (item, r)) },
    );
    let boxed = StreamBody::new(body_stream).boxed();
    build_h1_outbound_response(status, &resp_headers, boxed, false)
}

pub(crate) async fn read_bounded_incoming(
    mut body: Incoming,
    max_bytes: usize,
) -> Result<Vec<u8>, ProxyError> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| ProxyError::Transport(e.to_string()))?;
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(ProxyError::Sr39Rejected(
                    "MITM payload exceeds bounded limit".into(),
                ));
            }
            out.extend_from_slice(chunk);
        }
    }
    Ok(out)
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
