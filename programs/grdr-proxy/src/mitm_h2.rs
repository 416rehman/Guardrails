// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! HTTP/2 MITM leg on hyper's `http2` server and client (the `h2` crate), so framing, HPACK,
//! stream state and flow control are not reimplemented here.

use std::sync::Arc;

use axum::http::Request;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;

use crate::cred_inject::resolve_tcp_loopback_provenance_for_profile;
use crate::mitm_delivery::DeliveryWatch;
use crate::mitm_http::{
    MitmBridgeCtx, UpstreamSender, handle_intercepted_request, serve_until_cut, spawn_until_cut,
};
use crate::router::ProxyGatewayState;
use crate::sr39::SessionRegistration;
use crate::tls_mitm::TlsRevocationStatus;
use crate::{ProxyDecisionClient, ProxyError};

const MAX_H2_HEADER_LIST_BYTES: u32 = 65_536;

pub(crate) async fn serve_http2_mitm<C: ProxyDecisionClient + 'static>(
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
    let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(flow.h2_stream_window)
        .initial_connection_window_size(flow.h2_connection_window)
        .max_send_buf_size(flow.delivery_slice_bytes)
        .max_header_list_size(MAX_H2_HEADER_LIST_BYTES)
        .handshake(TokioIo::new(upstream_tls))
        .await
        .map_err(|e| ProxyError::Transport(format!("upstream HTTP/2 handshake failed: {e}")))?;
    let delivery = DeliveryWatch::new();
    let upstream_driver = spawn_until_cut(
        Arc::clone(&state),
        reg.session_id.clone(),
        delivery.clone(),
        conn,
    );

    let session_id = reg.session_id.clone();
    let ctx = Arc::new(MitmBridgeCtx {
        upstream: UpstreamSender::Http2(sender),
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
    let server = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(flow.h2_stream_window)
        .initial_connection_window_size(flow.h2_connection_window)
        .max_send_buf_size(flow.delivery_slice_bytes)
        .max_concurrent_streams(flow.h2_max_concurrent_streams)
        .max_header_list_size(MAX_H2_HEADER_LIST_BYTES)
        .serve_connection(TokioIo::new(client_tls), svc);
    let served = serve_until_cut(&state, &session_id, &delivery, server).await;
    upstream_driver.abort();
    served
}
