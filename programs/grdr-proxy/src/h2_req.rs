// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! HTTP/2 MITM client request stream state and upstream policy-evaluated forwarding helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use tokio::io::AsyncWrite;
use tokio::sync::Mutex;

use crate::cred_inject::PeerSocketProvenance;
use crate::h2_hpack::{DecodedH2Headers, encode_hpack_request_block};
use crate::h2_wire::{DEFAULT_H2_MAX_FRAME_LEN, StreamInspectCtx, write_encoded_headers_and_body};
use crate::mitm_policy::{
    MitmEvalRequest, MitmPolicyOutcome, evaluate_and_prepare_mitm_request, verify_host_consistency,
};
use crate::router::ProxyGatewayState;
use crate::sr39::SessionRegistration;
use crate::tls_mitm::TlsRevocationStatus;
use crate::{ProxyDecisionClient, ProxyError};

const MAX_TRACKED_CLOSED_H2_STREAMS: usize = 1_024;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReqHeaderStage {
    #[default]
    AwaitingInitialHeaders,
    BodyOrTrailers,
}

#[derive(Debug, Default)]
pub(crate) struct PendingH2Stream {
    pub(crate) decoded: DecodedH2Headers,
    pub(crate) header_block: Vec<u8>,
    pub(crate) body: Vec<u8>,
    pub(crate) req_stage: ReqHeaderStage,
    pub(crate) pending_end_stream: bool,
}

pub(crate) struct H2MitmConnCtx<C> {
    pub(crate) connect_host: String,
    pub(crate) connect_port: u16,
    pub(crate) reg: SessionRegistration,
    pub(crate) revocation: TlsRevocationStatus,
    pub(crate) peer_provenance: PeerSocketProvenance,
    pub(crate) state: Arc<ProxyGatewayState<C>>,
}

pub(crate) struct H2ForwardStreamArgs<'a, UW> {
    pub(crate) stream_id: u32,
    pub(crate) stream: &'a PendingH2Stream,
    pub(crate) stream_routes: &'a Arc<Mutex<BTreeMap<u32, StreamInspectCtx>>>,
    pub(crate) upstream_w: &'a Arc<Mutex<UW>>,
    pub(crate) upstream_max_frame_size: &'a AtomicUsize,
}

impl PendingH2Stream {
    pub(crate) fn mem_len(&self) -> usize {
        self.header_block.len().saturating_add(self.body.len())
    }
}

pub(crate) fn record_closed_sid(closed: &mut BTreeSet<u32>, sid: u32) {
    if !closed.contains(&sid) {
        while closed.len() >= MAX_TRACKED_CLOSED_H2_STREAMS {
            if closed.pop_first().is_none() {
                break;
            }
        }
    }
    closed.insert(sid);
}

pub(crate) async fn prepare_and_forward_h2_stream<
    C: ProxyDecisionClient + 'static,
    UW: AsyncWrite + Unpin,
>(
    ctx: &H2MitmConnCtx<C>,
    args: H2ForwardStreamArgs<'_, UW>,
) -> Result<(), ProxyError> {
    let H2ForwardStreamArgs {
        stream_id,
        stream,
        stream_routes,
        upstream_w,
        upstream_max_frame_size,
    } = args;
    let method_str = stream.decoded.method.trim();
    if method_str.is_empty() || method_str.parse::<Method>().is_err() {
        return Err(ProxyError::Sr39Rejected("invalid HTTP/2 :method".into()));
    }
    let path_str = stream.decoded.path.as_str();
    if path_str.is_empty() {
        return Err(ProxyError::Sr39Rejected("missing HTTP/2 :path".into()));
    }
    let uri: Uri = path_str
        .parse()
        .map_err(|_| ProxyError::Sr39Rejected("malformed HTTP/2 :path".into()))?;

    let mut headers: HeaderMap = stream.decoded.headers.clone();
    if !stream.decoded.authority.is_empty() {
        if let Some(existing_host) = headers.get("host").and_then(|v| v.to_str().ok())
            && !existing_host.eq_ignore_ascii_case(&stream.decoded.authority)
        {
            return Err(ProxyError::Sr39Rejected(
                "HTTP/2 :authority and Host mismatch".into(),
            ));
        }
        let hv = HeaderValue::from_str(&stream.decoded.authority)
            .map_err(|_| ProxyError::Sr39Rejected("invalid HTTP/2 :authority".into()))?;
        headers.insert(HeaderName::from_static("host"), hv);
    }
    verify_host_consistency(&ctx.connect_host, ctx.connect_port, &headers, &uri)?;

    let outcome: MitmPolicyOutcome = evaluate_and_prepare_mitm_request(
        &ctx.state,
        MitmEvalRequest {
            reg: &ctx.reg,
            connect_host: &ctx.connect_host,
            connect_port: ctx.connect_port,
            method: method_str,
            path_and_query: path_str,
            inbound_headers: &headers,
            raw_body: &stream.body,
            revocation: ctx.revocation,
            peer_provenance: ctx.peer_provenance,
        },
    )
    .await?;

    let mut out_headers = outcome.outbound_headers;
    if !outcome.outbound_body.is_empty() || out_headers.contains_key("content-length") {
        let cl_hv = HeaderValue::from_str(&outcome.outbound_body.len().to_string())
            .map_err(|_| ProxyError::Sr39Rejected("invalid content-length".into()))?;
        out_headers.insert(HeaderName::from_static("content-length"), cl_hv);
    }

    let authority = if !stream.decoded.authority.is_empty() {
        stream.decoded.authority.clone()
    } else if ctx.connect_port == 443 {
        ctx.connect_host.clone()
    } else {
        format!("{}:{}", ctx.connect_host, ctx.connect_port)
    };
    let scheme = if stream.decoded.scheme.is_empty() {
        "https"
    } else {
        stream.decoded.scheme.as_str()
    };

    let encoded_hdrs =
        encode_hpack_request_block(method_str, scheme, &authority, path_str, &out_headers)?;

    {
        let mut routes = stream_routes.lock().await;
        routes.insert(
            stream_id,
            StreamInspectCtx {
                route_id: outcome.route_id,
                provider_id: outcome.provider_id,
            },
        );
    }

    let max_frame = upstream_max_frame_size
        .load(Ordering::Relaxed)
        .max(DEFAULT_H2_MAX_FRAME_LEN);
    let mut uw = upstream_w.lock().await;
    write_encoded_headers_and_body(
        &mut *uw,
        stream_id,
        &encoded_hdrs,
        &outcome.outbound_body,
        max_frame,
    )
    .await
}
