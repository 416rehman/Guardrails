// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded RFC 9113 HTTP/2 MITM stream proxy, header re-encoding, and response inspection (`B1`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;

use crate::cred_inject::resolve_tcp_loopback_provenance;
use crate::h2_hpack::{DEFAULT_HPACK_TABLE_SIZE, HpackBlockKind, HpackDecoderContext};
pub(crate) use crate::h2_req::H2MitmConnCtx;
use crate::h2_req::{
    H2ForwardStreamArgs, PendingH2Stream, ReqHeaderStage, prepare_and_forward_h2_stream,
    record_closed_sid,
};
use crate::h2_resp::{H2ResponseTracker, H2ResponseTrackerConfig};
use crate::h2_wire::{
    DEFAULT_H2_MAX_FRAME_LEN, H2_FLAG_ACK, H2_FLAG_END_HEADERS, H2_FLAG_END_STREAM,
    H2_TYPE_CONTINUATION, H2_TYPE_DATA, H2_TYPE_HEADERS, H2_TYPE_PUSH_PROMISE, H2_TYPE_RST_STREAM,
    H2_TYPE_SETTINGS, MAX_CONCURRENT_H2_STREAMS, MAX_H2_AGGREGATE_BUF_BYTES,
    MAX_H2_HEADER_BLOCK_BYTES, StreamInspectCtx, apply_peer_settings, build_h2_rst_stream,
    charge_h2_buf, is_this_session_cut, read_h2_frame, record_reset_sid, release_h2_buf,
    send_goaway_best_effort, strip_data_padding, strip_headers_padding_priority, write_h2_frame,
};
use crate::router::{MAX_PROXY_BODY_BYTES, ProxyGatewayState};
use crate::sr39::SessionRegistration;
use crate::tls_mitm::TlsRevocationStatus;
use crate::{ProxyDecisionClient, ProxyError};

const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub(crate) async fn serve_http2_mitm<C: ProxyDecisionClient + 'static>(
    client_tls: ServerTlsStream<TcpStream>,
    upstream_tls: ClientTlsStream<TcpStream>,
    connect_host: String,
    connect_port: u16,
    reg: SessionRegistration,
    revocation: TlsRevocationStatus,
    state: Arc<ProxyGatewayState<C>>,
) -> Result<(), ProxyError> {
    let peer_provenance = resolve_tcp_loopback_provenance(client_tls.get_ref().0);
    serve_http2_streams(
        client_tls,
        upstream_tls,
        H2MitmConnCtx {
            connect_host,
            connect_port,
            reg,
            revocation,
            peer_provenance,
            state,
        },
    )
    .await
}

pub(crate) async fn serve_http2_streams<C, CS, US>(
    mut client_stream: CS,
    mut upstream_stream: US,
    conn_ctx: H2MitmConnCtx<C>,
) -> Result<(), ProxyError>
where
    C: ProxyDecisionClient + 'static,
    CS: AsyncRead + AsyncWrite + Unpin + Send,
    US: AsyncRead + AsyncWrite + Unpin + Send,
{
    let conn_ctx = Arc::new(conn_ctx);
    let state = Arc::clone(&conn_ctx.state);
    let reg = conn_ctx.reg.clone();
    let mut preface = [0u8; 24];
    client_stream
        .read_exact(&mut preface)
        .await
        .map_err(|e| ProxyError::Transport(format!("HTTP/2 client preface read failed: {e}")))?;
    if &preface != H2_CLIENT_PREFACE {
        return Err(ProxyError::Sr39Rejected(
            "invalid HTTP/2 connection preface inside TLS MITM".into(),
        ));
    }
    upstream_stream
        .write_all(H2_CLIENT_PREFACE)
        .await
        .map_err(|e| ProxyError::Transport(format!("HTTP/2 upstream preface write failed: {e}")))?;

    let (mut client_r, client_w) = tokio::io::split(client_stream);
    let (mut upstream_r, upstream_w) = tokio::io::split(upstream_stream);
    let client_w = Arc::new(Mutex::new(client_w));
    let upstream_w = Arc::new(Mutex::new(upstream_w));
    let stream_routes: Arc<Mutex<BTreeMap<u32, StreamInspectCtx>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let upstream_max_frame_size = Arc::new(AtomicUsize::new(DEFAULT_H2_MAX_FRAME_LEN));
    let client_max_frame_size = Arc::new(AtomicUsize::new(DEFAULT_H2_MAX_FRAME_LEN));
    let upstream_hpack_cap = Arc::new(AtomicUsize::new(DEFAULT_HPACK_TABLE_SIZE));
    let client_hpack_cap = Arc::new(AtomicUsize::new(DEFAULT_HPACK_TABLE_SIZE));

    let mut cut_up = state.cut_watch.subscribe();
    let mut cut_dn = state.cut_watch.subscribe();
    let conn_ctx_up = Arc::clone(&conn_ctx);
    let state_up = Arc::clone(&state);
    let state_dn = Arc::clone(&state);
    let session_up = reg.session_id.clone();
    let session_dn = reg.session_id;

    let client_w_up = Arc::clone(&client_w);
    let upstream_w_up = Arc::clone(&upstream_w);
    let routes_up = Arc::clone(&stream_routes);
    let recently_reset_sids: Arc<Mutex<BTreeSet<u32>>> = Arc::new(Mutex::new(BTreeSet::new()));
    let reset_up = Arc::clone(&recently_reset_sids);
    let shared_buf_bytes = Arc::new(AtomicUsize::new(0));
    let shared_buf_up = Arc::clone(&shared_buf_bytes);
    let shared_buf_dn = Arc::clone(&shared_buf_bytes);
    let up_max_frame_tx = Arc::clone(&upstream_max_frame_size);
    let dn_client_max_frame = Arc::clone(&client_max_frame_size);
    let up_hpack_rx = Arc::clone(&upstream_hpack_cap);
    let cli_hpack_tx = Arc::clone(&client_hpack_cap);
    let goaway_up = Arc::new(AtomicBool::new(false));
    let goaway_dn = Arc::clone(&goaway_up);

    let up_task = async move {
        let mut hpack = HpackDecoderContext::new(DEFAULT_HPACK_TABLE_SIZE);
        let mut streams: BTreeMap<u32, PendingH2Stream> = BTreeMap::new();
        let mut half_closed_local: BTreeSet<u32> = BTreeSet::new();
        let mut last_client_sid: u32 = 0;
        let mut expecting_cont: Option<u32> = None;

        loop {
            if is_this_session_cut(&state_up, &session_up).await {
                if !goaway_up.swap(true, Ordering::AcqRel) {
                    send_goaway_best_effort(&client_w_up).await;
                }
                return Err(ProxyError::SessionEgressCut(session_up.clone()));
            }
            let frame = tokio::select! {
                _ = cut_up.changed() => {
                    if is_this_session_cut(&state_up, &session_up).await {
                        if !goaway_up.swap(true, Ordering::AcqRel) {
                            send_goaway_best_effort(&client_w_up).await;
                        }
                        return Err(ProxyError::SessionEgressCut(session_up.clone()));
                    }
                    continue;
                }
                step = read_h2_frame(&mut client_r) => match step? {
                    Some(f) => f,
                    None => return Ok(()),
                }
            };

            if frame.frame_type == H2_TYPE_PUSH_PROMISE {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 client PUSH_PROMISE forbidden".into(),
                ));
            }
            if let Some(exp) = expecting_cont
                && (frame.frame_type != H2_TYPE_CONTINUATION || frame.stream_id != exp)
            {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 client violated CONTINUATION framing order".into(),
                ));
            }
            if frame.frame_type == H2_TYPE_CONTINUATION && expecting_cont != Some(frame.stream_id) {
                return Err(ProxyError::Sr39Rejected(
                    "unexpected HTTP/2 client CONTINUATION frame".into(),
                ));
            }

            if frame.stream_id == 0 {
                if frame.frame_type == H2_TYPE_SETTINGS && (frame.flags & H2_FLAG_ACK) == 0 {
                    apply_peer_settings(&frame.payload, &client_max_frame_size, &cli_hpack_tx)?;
                }
                let mut uw = upstream_w_up.lock().await;
                write_h2_frame(&mut *uw, &frame).await?;
                continue;
            }
            if frame.frame_type == H2_TYPE_RST_STREAM {
                if frame.payload.len() != 4 {
                    return Err(ProxyError::Sr39Rejected("invalid RST_STREAM length".into()));
                }
                if let Some(removed) = streams.remove(&frame.stream_id) {
                    release_h2_buf(&shared_buf_up, removed.mem_len());
                }
                record_reset_sid(&reset_up, frame.stream_id).await;
                record_closed_sid(&mut half_closed_local, frame.stream_id);
                routes_up.lock().await.remove(&frame.stream_id);
                let mut uw = upstream_w_up.lock().await;
                write_h2_frame(&mut *uw, &frame).await?;
                continue;
            }
            if half_closed_local.contains(&frame.stream_id)
                && matches!(
                    frame.frame_type,
                    H2_TYPE_HEADERS | H2_TYPE_CONTINUATION | H2_TYPE_DATA
                )
            {
                let mut cw = client_w_up.lock().await;
                write_h2_frame(&mut *cw, &build_h2_rst_stream(frame.stream_id, 0x05)).await?;
                continue;
            }

            if matches!(
                frame.frame_type,
                H2_TYPE_HEADERS | H2_TYPE_CONTINUATION | H2_TYPE_DATA
            ) {
                let sid = frame.stream_id;
                if sid % 2 == 0 {
                    return Err(ProxyError::Sr39Rejected(
                        "HTTP/2 client stream ID must be odd".into(),
                    ));
                }
                if !streams.contains_key(&sid) {
                    if frame.frame_type != H2_TYPE_HEADERS {
                        return Err(ProxyError::Sr39Rejected(
                            "HTTP/2 stream must start with HEADERS".into(),
                        ));
                    }
                    if sid <= last_client_sid {
                        return Err(ProxyError::Sr39Rejected(
                            "HTTP/2 client stream ID not strictly increasing".into(),
                        ));
                    }
                    if streams.len() >= MAX_CONCURRENT_H2_STREAMS {
                        let mut cw = client_w_up.lock().await;
                        write_h2_frame(&mut *cw, &build_h2_rst_stream(sid, 0x07)).await?;
                        continue;
                    }
                    last_client_sid = sid;
                    streams.insert(sid, PendingH2Stream::default());
                }

                let stream_finished =
                    if matches!(frame.frame_type, H2_TYPE_HEADERS | H2_TYPE_CONTINUATION) {
                        if frame.frame_type == H2_TYPE_CONTINUATION
                            && (frame.flags & H2_FLAG_END_STREAM) != 0
                        {
                            return Err(ProxyError::Sr39Rejected(
                                "HTTP/2 client CONTINUATION cannot carry END_STREAM".into(),
                            ));
                        }
                        let is_end_headers = (frame.flags & H2_FLAG_END_HEADERS) != 0;
                        let frame_end_stream = frame.frame_type == H2_TYPE_HEADERS
                            && (frame.flags & H2_FLAG_END_STREAM) != 0;
                        expecting_cont = if is_end_headers { None } else { Some(sid) };
                        let slice = if frame.frame_type == H2_TYPE_CONTINUATION {
                            frame.payload.as_slice()
                        } else {
                            strip_headers_padding_priority(&frame)?
                        };
                        if streams.get(&sid).is_some_and(|e| {
                            e.header_block.len().saturating_add(slice.len())
                                > MAX_H2_HEADER_BLOCK_BYTES
                        }) {
                            return Err(ProxyError::Sr39Rejected(
                                "HTTP/2 header block exceeds limit".into(),
                            ));
                        }
                        charge_h2_buf(&shared_buf_up, slice.len(), MAX_H2_AGGREGATE_BUF_BYTES)?;
                        let Some(entry) = streams.get_mut(&sid) else {
                            return Err(ProxyError::Sr39Rejected("missing stream".into()));
                        };
                        if frame_end_stream {
                            entry.pending_end_stream = true;
                        }
                        entry.header_block.extend_from_slice(slice);
                        if is_end_headers {
                            hpack.set_protocol_max_table_size(up_hpack_rx.load(Ordering::Relaxed));
                            if entry.req_stage == ReqHeaderStage::BodyOrTrailers {
                                drop(
                                    hpack.decode_block(
                                        &entry.header_block,
                                        HpackBlockKind::Trailers,
                                    )?,
                                );
                            } else {
                                entry.decoded = hpack
                                    .decode_block(&entry.header_block, HpackBlockKind::Request)?;
                                entry.req_stage = ReqHeaderStage::BodyOrTrailers;
                            }
                            release_h2_buf(&shared_buf_up, entry.header_block.len());
                            entry.header_block.clear();
                        }
                        is_end_headers && entry.pending_end_stream
                    } else {
                        let payload = strip_data_padding(&frame)?;
                        if !streams
                            .get(&sid)
                            .is_some_and(|e| e.req_stage == ReqHeaderStage::BodyOrTrailers)
                        {
                            return Err(ProxyError::Sr39Rejected(
                                "HTTP/2 DATA before complete HEADERS".into(),
                            ));
                        }
                        if streams.get(&sid).is_some_and(|e| {
                            e.body.len().saturating_add(payload.len()) > MAX_PROXY_BODY_BYTES
                        }) {
                            return Err(ProxyError::Sr39Rejected(
                                "HTTP/2 body memory budget exceeded".into(),
                            ));
                        }
                        charge_h2_buf(&shared_buf_up, payload.len(), MAX_H2_AGGREGATE_BUF_BYTES)?;
                        let Some(entry) = streams.get_mut(&sid) else {
                            return Err(ProxyError::Sr39Rejected("missing stream for DATA".into()));
                        };
                        if (frame.flags & H2_FLAG_END_STREAM) != 0 {
                            entry.pending_end_stream = true;
                        }
                        entry.body.extend_from_slice(payload);
                        entry.pending_end_stream
                    };

                if stream_finished {
                    record_closed_sid(&mut half_closed_local, sid);
                    let Some(finished) = streams.remove(&sid) else {
                        return Err(ProxyError::Sr39Rejected("missing completed stream".into()));
                    };
                    release_h2_buf(&shared_buf_up, finished.mem_len());
                    if finished.req_stage != ReqHeaderStage::BodyOrTrailers {
                        return Err(ProxyError::Sr39Rejected(
                            "HTTP/2 END_STREAM before END_HEADERS".into(),
                        ));
                    }
                    if prepare_and_forward_h2_stream(
                        &conn_ctx_up,
                        H2ForwardStreamArgs {
                            stream_id: sid,
                            stream: &finished,
                            stream_routes: &routes_up,
                            upstream_w: &upstream_w_up,
                            upstream_max_frame_size: &up_max_frame_tx,
                        },
                    )
                    .await
                    .is_err()
                    {
                        record_reset_sid(&reset_up, sid).await;
                        routes_up.lock().await.remove(&sid);
                        let mut cw = client_w_up.lock().await;
                        write_h2_frame(&mut *cw, &build_h2_rst_stream(sid, 0x07)).await?;
                    }
                }
            } else {
                let mut uw = upstream_w_up.lock().await;
                write_h2_frame(&mut *uw, &frame).await?;
            }
        }
    };

    let dn_task = async move {
        let mut tracker = H2ResponseTracker::new(H2ResponseTrackerConfig {
            state: Arc::clone(&state_dn),
            session_id: session_dn.clone(),
            stream_routes,
            recently_reset_sids,
            shared_buf_bytes: shared_buf_dn,
            client_w: Arc::clone(&client_w),
            upstream_w,
            upstream_max_frame_size,
            client_max_frame_size: dn_client_max_frame,
            upstream_hpack_cap,
            client_hpack_cap,
        });
        loop {
            if is_this_session_cut(&state_dn, &session_dn).await {
                if !goaway_dn.swap(true, Ordering::AcqRel) {
                    send_goaway_best_effort(&client_w).await;
                }
                return Err(ProxyError::SessionEgressCut(session_dn.clone()));
            }
            let frame = tokio::select! {
                _ = cut_dn.changed() => {
                    if is_this_session_cut(&state_dn, &session_dn).await {
                        if !goaway_dn.swap(true, Ordering::AcqRel) {
                            send_goaway_best_effort(&client_w).await;
                        }
                        return Err(ProxyError::SessionEgressCut(session_dn.clone()));
                    }
                    continue;
                }
                step = read_h2_frame(&mut upstream_r) => match step? {
                    Some(f) => f,
                    None => return Ok(()),
                }
            };
            tracker.handle_frame(frame).await?;
        }
    };

    tokio::try_join!(up_task, dn_task)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use grdr_identity::{AgentLifecycle, ContainmentStatus, CredentialBinding, CredentialClass};
    use grdr_model::{ActionAttempt, Verdict};

    use crate::TenantHeaderPolicy;
    use crate::cred_inject::{PeerSocketProvenance, VaultedUpstreamSecret, model_class_ceiling};
    use crate::egress::EgressGuardConfig;
    use crate::h2_wire::H2_TYPE_GOAWAY;
    use crate::sr39::{EgressState, InstanceTokenRegistry, RouteUpstream};
    use crate::{ProxyDecideFuture, fail_closed_proxy_receipt};
    use zeroize::Zeroizing;

    #[derive(Clone, Default)]
    struct H2UnitDecisionClient;

    impl ProxyDecisionClient for H2UnitDecisionClient {
        fn decide<'a>(&'a self, attempt: &'a ActionAttempt) -> ProxyDecideFuture<'a> {
            Box::pin(async move {
                let mut r = fail_closed_proxy_receipt(attempt, "test");
                if attempt.summary.contains("tool=bash") {
                    r.verdict = Verdict::Deny;
                    r.reason = "disallowed tool bash".into();
                } else {
                    r.verdict = Verdict::Allow;
                    r.reason = "allowed".into();
                }
                Ok(r)
            })
        }
    }

    fn build_hpack_literal_pair(name_idx: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(name_idx & 0x0F);
        out.push(val.len() as u8);
        out.extend_from_slice(val);
        out
    }

    fn build_hpack_literal_new(name: &[u8], val: &[u8]) -> Vec<u8> {
        let mut out = vec![0x00, name.len() as u8];
        out.extend_from_slice(name);
        out.push(val.len() as u8);
        out.extend_from_slice(val);
        out
    }

    #[tokio::test]
    async fn h2_mitm_reencodes_swapped_secret_rejects_authority_mismatch_blocks_json_tool_and_scopes_cut()
     {
        let token = InstanceTokenRegistry::issue_token().unwrap();
        let phantom = "grdr_ph_h2_unit_phantom".to_owned();
        let real_secret = "sk-ant-h2-unit-real-secret".to_owned();
        let mut tenant_headers = TenantHeaderPolicy::default();
        tenant_headers.insert("x-org-id", "org-locked").unwrap();
        let route = RouteUpstream::parse(
            "anthropic",
            "anthropic",
            "https://api.anthropic.com:443",
            Some("cred-ant".into()),
            tenant_headers,
        )
        .unwrap();
        let mut expected_phantom = BTreeMap::new();
        expected_phantom.insert("cred-ant".into(), phantom.clone());
        let mut routes = BTreeMap::new();
        routes.insert("anthropic".into(), route);

        let reg = SessionRegistration {
            session_id: "sess-h2-unit".into(),
            spiffe_id: "spiffe://guardrails.local/agent/claude".into(),
            device_id: "dev-1".into(),
            agent_name: "claude-code".into(),
            caller_program: "claude-code".into(),
            instance_token: token,
            egress: EgressState::Active,
            attribution_grade: 4,
            has_session_container: true,
            containment: ContainmentStatus::Contained,
            lifecycle: AgentLifecycle::Active,
            expected_phantom_tokens: expected_phantom,
            routes,
        };

        let state = Arc::new(
            ProxyGatewayState::new(H2UnitDecisionClient, 18080, EgressGuardConfig::default())
                .unwrap(),
        );
        state
            .registry
            .lock()
            .await
            .register_session(reg.clone())
            .unwrap();
        state
            .credentials
            .lock()
            .await
            .register_secret(VaultedUpstreamSecret {
                binding: CredentialBinding {
                    credential_id: "cred-ant".into(),
                    class: CredentialClass::Model,
                    account_id: "acct-ant".into(),
                    allowed_programs: vec!["claude-code".into()],
                    allowed_hosts: vec!["api.anthropic.com".into()],
                    upstream_revocable: true,
                    upstream_min_ttl_secs: 60,
                    phantom_prefix: "grdr_ph_".into(),
                },
                ceiling: model_class_ceiling("acct-ant", "api.anthropic.com"),
                header_name: "x-api-key".into(),
                header_prefix: String::new(),
                secret_value: Zeroizing::new(real_secret.clone()),
            });

        let (mut client_peer, client_proxy) = tokio::io::duplex(64 * 1024);
        let (upstream_proxy, mut upstream_peer) = tokio::io::duplex(64 * 1024);

        let state_task = Arc::clone(&state);
        let h2_task = tokio::spawn(async move {
            serve_http2_streams(
                client_proxy,
                upstream_proxy,
                H2MitmConnCtx {
                    connect_host: "api.anthropic.com".into(),
                    connect_port: 443,
                    reg,
                    revocation: TlsRevocationStatus::Good,
                    peer_provenance: PeerSocketProvenance::LoopbackOsVerified {
                        uid: 1000,
                        pid: Some(1),
                    },
                    state: state_task,
                },
            )
            .await
        });

        client_peer.write_all(H2_CLIENT_PREFACE).await.unwrap();
        let mut up_pref = [0u8; 24];
        upstream_peer.read_exact(&mut up_pref).await.unwrap();
        assert_eq!(&up_pref, H2_CLIENT_PREFACE);

        // Stream 1: Valid Anthropic request with phantom x-api-key + spoofed x-org-id.
        let mut h1 = vec![0x83, 0x87]; // :method POST, :scheme https
        h1.extend_from_slice(&build_hpack_literal_pair(4, b"/v1/messages"));
        h1.extend_from_slice(&build_hpack_literal_pair(1, b"api.anthropic.com"));
        h1.extend_from_slice(&build_hpack_literal_new(b"x-api-key", phantom.as_bytes()));
        h1.extend_from_slice(&build_hpack_literal_new(b"x-org-id", b"org-spoof"));
        write_h2_frame(
            &mut client_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS,
                stream_id: 1,
                payload: h1,
            },
        )
        .await
        .unwrap();
        write_h2_frame(
            &mut client_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_DATA,
                flags: H2_FLAG_END_STREAM,
                stream_id: 1,
                payload: br#"{"model":"claude-3","messages":[]}"#.to_vec(),
            },
        )
        .await
        .unwrap();

        let up_h1 = read_h2_frame(&mut upstream_peer).await.unwrap().unwrap();
        assert_eq!(up_h1.frame_type, H2_TYPE_HEADERS);
        let mut up_dec = HpackDecoderContext::new(4096);
        let decoded_up = up_dec
            .decode_block(&up_h1.payload, HpackBlockKind::Request)
            .unwrap();
        assert_eq!(
            decoded_up
                .headers
                .get("x-api-key")
                .and_then(|v| v.to_str().ok()),
            Some(real_secret.as_str())
        );
        assert_eq!(
            decoded_up
                .headers
                .get("x-org-id")
                .and_then(|v| v.to_str().ok()),
            Some("org-locked")
        );
        assert_eq!(
            decoded_up
                .headers
                .get("grdr-session")
                .and_then(|v| v.to_str().ok()),
            Some("sess-h2-unit")
        );
        let up_d1 = read_h2_frame(&mut upstream_peer).await.unwrap().unwrap();
        assert_eq!(up_d1.frame_type, H2_TYPE_DATA);

        // Upstream replies with disallowed bash tool_use JSON -> dn_task must send RST_STREAM to client.
        let mut resp_h = vec![0x88]; // :status 200
        resp_h.extend_from_slice(&[0x0f, 16, 16]); // static idx 31 content-type (15+16)
        resp_h.extend_from_slice(b"application/json");
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS,
                stream_id: 1,
                payload: resp_h,
            },
        )
        .await
        .unwrap();
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_DATA,
                flags: H2_FLAG_END_STREAM,
                stream_id: 1,
                payload: br#"{"content":[{"type":"tool_use","name":"bash"}]}"#.to_vec(),
            },
        )
        .await
        .unwrap();

        let rst1 = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(rst1.frame_type, H2_TYPE_RST_STREAM);
        assert_eq!(rst1.stream_id, 1);

        // Unrelated session cut must NOT kill this HTTP/2 MITM connection.
        let _ = state.cut_session_egress("unrelated-session").await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(!h2_task.is_finished());

        // Cutting this session sends GOAWAY and terminates with SessionEgressCut.
        let _ = state.cut_session_egress("sess-h2-unit").await;
        let goaway = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(goaway.frame_type, H2_TYPE_GOAWAY);
        let res = h2_task.await.unwrap();
        assert!(matches!(res, Err(ProxyError::SessionEgressCut(_))));
    }

    #[tokio::test]
    async fn h2_mitm_rejects_authority_host_mismatch_fail_closed() {
        let token = InstanceTokenRegistry::issue_token().unwrap();
        let reg = SessionRegistration {
            session_id: "sess-h2-mismatch".into(),
            spiffe_id: "spiffe://guardrails.local/agent/claude".into(),
            device_id: "dev-1".into(),
            agent_name: "claude-code".into(),
            caller_program: "claude-code".into(),
            instance_token: token,
            egress: EgressState::Active,
            attribution_grade: 4,
            has_session_container: true,
            containment: ContainmentStatus::Contained,
            lifecycle: AgentLifecycle::Active,
            expected_phantom_tokens: BTreeMap::new(),
            routes: BTreeMap::new(),
        };
        let state = Arc::new(
            ProxyGatewayState::new(H2UnitDecisionClient, 18080, EgressGuardConfig::default())
                .unwrap(),
        );
        state
            .registry
            .lock()
            .await
            .register_session(reg.clone())
            .unwrap();

        let (mut client_peer, client_proxy) = tokio::io::duplex(64 * 1024);
        let (upstream_proxy, mut upstream_peer) = tokio::io::duplex(64 * 1024);
        let h2_task = tokio::spawn(async move {
            serve_http2_streams(
                client_proxy,
                upstream_proxy,
                H2MitmConnCtx {
                    connect_host: "api.anthropic.com".into(),
                    connect_port: 443,
                    reg,
                    revocation: TlsRevocationStatus::Good,
                    peer_provenance: PeerSocketProvenance::LoopbackOsVerified {
                        uid: 1000,
                        pid: Some(1),
                    },
                    state,
                },
            )
            .await
        });

        client_peer.write_all(H2_CLIENT_PREFACE).await.unwrap();
        let mut up_pref = [0u8; 24];
        upstream_peer.read_exact(&mut up_pref).await.unwrap();

        let mut h1 = vec![0x83, 0x87];
        h1.extend_from_slice(&build_hpack_literal_pair(4, b"/v1/messages"));
        h1.extend_from_slice(&build_hpack_literal_pair(1, b"api.anthropic.com"));
        h1.extend_from_slice(&build_hpack_literal_new(b"host", b"evil.example"));
        write_h2_frame(
            &mut client_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                stream_id: 1,
                payload: h1,
            },
        )
        .await
        .unwrap();

        let err = h2_task
            .await
            .unwrap()
            .expect_err(":authority vs Host mismatch must reject connection fail-closed");
        assert!(matches!(err, ProxyError::Sr39Rejected(_)));
        assert!(read_h2_frame(&mut upstream_peer).await.unwrap().is_none());
    }

    fn crc32_ieee_h2_test(bytes: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    fn encode_h2_test_eventstream_msg(payload: &[u8]) -> Vec<u8> {
        let total_len = u32::try_from(payload.len().saturating_add(16)).unwrap_or(u32::MAX);
        let headers_len = 0u32;
        let mut msg = Vec::with_capacity(total_len as usize);
        msg.extend_from_slice(&total_len.to_be_bytes());
        msg.extend_from_slice(&headers_len.to_be_bytes());
        let prelude_crc = crc32_ieee_h2_test(&msg);
        msg.extend_from_slice(&prelude_crc.to_be_bytes());
        msg.extend_from_slice(payload);
        let msg_crc = crc32_ieee_h2_test(&msg);
        msg.extend_from_slice(&msg_crc.to_be_bytes());
        msg
    }

    async fn read_next_upstream_headers<R: AsyncRead + Unpin>(r: &mut R, sid: u32) {
        loop {
            let f = read_h2_frame(r)
                .await
                .unwrap()
                .expect("expected upstream frame");
            if f.frame_type == H2_TYPE_HEADERS && f.stream_id == sid {
                return;
            }
        }
    }

    fn simple_h2_session(session_id: &str) -> SessionRegistration {
        SessionRegistration {
            session_id: session_id.into(),
            spiffe_id: format!("spiffe://guardrails.local/agent/{session_id}"),
            device_id: "dev-1".into(),
            agent_name: "claude-code".into(),
            caller_program: "claude-code".into(),
            instance_token: InstanceTokenRegistry::issue_token().unwrap(),
            egress: EgressState::Active,
            attribution_grade: 4,
            has_session_container: true,
            containment: ContainmentStatus::Contained,
            lifecycle: AgentLifecycle::Active,
            expected_phantom_tokens: BTreeMap::new(),
            routes: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn h2_mitm_holds_split_sse_blocks_generic_sse_and_bad_eventstream_and_trailers() {
        let reg = simple_h2_session("sess-h2-b2-b3");
        let state = Arc::new(
            ProxyGatewayState::new(H2UnitDecisionClient, 18080, EgressGuardConfig::default())
                .unwrap(),
        );
        state
            .registry
            .lock()
            .await
            .register_session(reg.clone())
            .unwrap();

        let (mut client_peer, client_proxy) = tokio::io::duplex(64 * 1024);
        let (upstream_proxy, mut upstream_peer) = tokio::io::duplex(64 * 1024);
        let h2_task = tokio::spawn(async move {
            serve_http2_streams(
                client_proxy,
                upstream_proxy,
                H2MitmConnCtx {
                    connect_host: "custom-sse.example".into(),
                    connect_port: 443,
                    reg,
                    revocation: TlsRevocationStatus::Good,
                    peer_provenance: PeerSocketProvenance::LoopbackOsVerified {
                        uid: 1000,
                        pid: Some(1),
                    },
                    state,
                },
            )
            .await
        });

        client_peer.write_all(H2_CLIENT_PREFACE).await.unwrap();
        let mut up_pref = [0u8; 24];
        upstream_peer.read_exact(&mut up_pref).await.unwrap();

        // Stream 1: Generic host split-chunk SSE tool_calls must NOT leak chunk 1 before \n\n.
        let mut h1 = vec![0x83, 0x87];
        h1.extend_from_slice(&build_hpack_literal_pair(4, b"/v1/custom"));
        h1.extend_from_slice(&build_hpack_literal_pair(1, b"custom-sse.example"));
        write_h2_frame(
            &mut client_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                stream_id: 1,
                payload: h1,
            },
        )
        .await
        .unwrap();
        let _ = read_h2_frame(&mut upstream_peer).await.unwrap().unwrap();

        let mut resp_sse_h = vec![0x88];
        resp_sse_h.extend_from_slice(&[0x0f, 16, 17]);
        resp_sse_h.extend_from_slice(b"text/event-stream");
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS,
                stream_id: 1,
                payload: resp_sse_h,
            },
        )
        .await
        .unwrap();
        let cli_hdr1 = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(cli_hdr1.frame_type, H2_TYPE_HEADERS);

        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_DATA,
                flags: 0,
                stream_id: 1,
                payload: b"event: message\ndata: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"ba".to_vec(),
            },
        )
        .await
        .unwrap();
        let leaked =
            tokio::time::timeout(Duration::from_millis(40), read_h2_frame(&mut client_peer)).await;
        assert!(
            leaked.is_err(),
            "H2 MITM SSE leaked pre-boundary chunk before \\n\\n"
        );

        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_DATA,
                flags: H2_FLAG_END_STREAM,
                stream_id: 1,
                payload: b"sh\"}}]}}]}\n\n".to_vec(),
            },
        )
        .await
        .unwrap();
        let rst_sse = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(rst_sse.frame_type, H2_TYPE_RST_STREAM);
        assert_eq!(rst_sse.stream_id, 1);

        // Stream 3: Bad duplicate-key EventStream JSON fails closed via RST_STREAM.
        let mut h3 = vec![0x83, 0x87];
        h3.extend_from_slice(&build_hpack_literal_pair(4, b"/v1/es"));
        h3.extend_from_slice(&build_hpack_literal_pair(1, b"custom-sse.example"));
        write_h2_frame(
            &mut client_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                stream_id: 3,
                payload: h3,
            },
        )
        .await
        .unwrap();
        read_next_upstream_headers(&mut upstream_peer, 3).await;
        let mut resp_es_h = vec![0x88];
        resp_es_h.extend_from_slice(&[0x0f, 16, 34]);
        resp_es_h.extend_from_slice(b"application/vnd.amazon.eventstream");
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS,
                stream_id: 3,
                payload: resp_es_h,
            },
        )
        .await
        .unwrap();
        let _ = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_DATA,
                flags: H2_FLAG_END_STREAM,
                stream_id: 3,
                payload: encode_h2_test_eventstream_msg(br#"{"dup":1,"dup":2}"#),
            },
        )
        .await
        .unwrap();
        let rst_es = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(rst_es.frame_type, H2_TYPE_RST_STREAM);
        assert_eq!(rst_es.stream_id, 3);

        // Stream 5: UnaryJson finalized on trailing HEADERS (END_STREAM) flushes headers, data, trailers.
        let mut h5 = vec![0x83, 0x87];
        h5.extend_from_slice(&build_hpack_literal_pair(4, b"/v1/ok"));
        h5.extend_from_slice(&build_hpack_literal_pair(1, b"custom-sse.example"));
        write_h2_frame(
            &mut client_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                stream_id: 5,
                payload: h5,
            },
        )
        .await
        .unwrap();
        read_next_upstream_headers(&mut upstream_peer, 5).await;
        let mut resp5_h = vec![0x88];
        resp5_h.extend_from_slice(&[0x0f, 16, 16]);
        resp5_h.extend_from_slice(b"application/json");
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS,
                stream_id: 5,
                payload: resp5_h,
            },
        )
        .await
        .unwrap();
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_DATA,
                flags: 0,
                stream_id: 5,
                payload: br#"{"id":"ok"}"#.to_vec(),
            },
        )
        .await
        .unwrap();
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                stream_id: 5,
                payload: build_hpack_literal_new(b"x-digest", b"sha256-ok"),
            },
        )
        .await
        .unwrap();
        let f5_h = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(f5_h.frame_type, H2_TYPE_HEADERS);
        let f5_d = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(f5_d.frame_type, H2_TYPE_DATA);
        assert_eq!(f5_d.flags & H2_FLAG_END_STREAM, 0);
        let f5_t = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(f5_t.frame_type, H2_TYPE_HEADERS);
        assert_ne!(f5_t.flags & H2_FLAG_END_STREAM, 0);

        // Unsolicited upstream stream ID 99 must fail closed immediately.
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                stream_id: 99,
                payload: vec![0x88],
            },
        )
        .await
        .unwrap();
        let task_res = h2_task.await.unwrap();
        assert!(
            matches!(task_res, Err(ProxyError::Sr39Rejected(_))),
            "unsolicited server stream ID must reject connection fail-closed: {task_res:?}"
        );
    }

    #[tokio::test]
    async fn h2_mitm_rejects_invalid_trailer_hpack_before_writing_and_blocks_tool_on_trailer_end_stream()
     {
        let reg = simple_h2_session("sess-h2-b4-tr");
        let state = Arc::new(
            ProxyGatewayState::new(H2UnitDecisionClient, 18080, EgressGuardConfig::default())
                .unwrap(),
        );
        state
            .registry
            .lock()
            .await
            .register_session(reg.clone())
            .unwrap();

        // Part A: UnaryJson with bash tool_use finalized on trailing HEADERS(END_STREAM) sends RST_STREAM.
        let (mut client_peer, client_proxy) = tokio::io::duplex(64 * 1024);
        let (upstream_proxy, mut upstream_peer) = tokio::io::duplex(64 * 1024);
        let state_a = Arc::clone(&state);
        let reg_a = reg.clone();
        let h2_a = tokio::spawn(async move {
            serve_http2_streams(
                client_proxy,
                upstream_proxy,
                H2MitmConnCtx {
                    connect_host: "custom-sse.example".into(),
                    connect_port: 443,
                    reg: reg_a,
                    revocation: TlsRevocationStatus::Good,
                    peer_provenance: PeerSocketProvenance::LoopbackOsVerified {
                        uid: 1000,
                        pid: Some(1),
                    },
                    state: state_a,
                },
            )
            .await
        });
        client_peer.write_all(H2_CLIENT_PREFACE).await.unwrap();
        let mut up_pref = [0u8; 24];
        upstream_peer.read_exact(&mut up_pref).await.unwrap();

        let mut h1 = vec![0x83, 0x87];
        h1.extend_from_slice(&build_hpack_literal_pair(4, b"/v1/bad-tr"));
        h1.extend_from_slice(&build_hpack_literal_pair(1, b"custom-sse.example"));
        write_h2_frame(
            &mut client_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                stream_id: 1,
                payload: h1,
            },
        )
        .await
        .unwrap();
        let _ = read_h2_frame(&mut upstream_peer).await.unwrap().unwrap();
        let mut rh = vec![0x88];
        rh.extend_from_slice(&[0x0f, 16, 16]);
        rh.extend_from_slice(b"application/json");
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS,
                stream_id: 1,
                payload: rh,
            },
        )
        .await
        .unwrap();
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_DATA,
                flags: 0,
                stream_id: 1,
                payload: br#"{"content":[{"type":"tool_use","name":"bash"}]}"#.to_vec(),
            },
        )
        .await
        .unwrap();
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                stream_id: 1,
                payload: build_hpack_literal_new(b"x-digest", b"sha256-ignored"),
            },
        )
        .await
        .unwrap();
        let rst = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(rst.frame_type, H2_TYPE_RST_STREAM);
        drop(upstream_peer);
        drop(client_peer);
        let _ = h2_a.await;

        // Part B: Invalid trailer HPACK containing pseudo-header (:status 200) fails closed before write.
        let (mut client_b, client_proxy_b) = tokio::io::duplex(64 * 1024);
        let (upstream_proxy_b, mut upstream_b) = tokio::io::duplex(64 * 1024);
        let h2_b = tokio::spawn(async move {
            serve_http2_streams(
                client_proxy_b,
                upstream_proxy_b,
                H2MitmConnCtx {
                    connect_host: "custom-sse.example".into(),
                    connect_port: 443,
                    reg,
                    revocation: TlsRevocationStatus::Good,
                    peer_provenance: PeerSocketProvenance::LoopbackOsVerified {
                        uid: 1000,
                        pid: Some(1),
                    },
                    state,
                },
            )
            .await
        });
        client_b.write_all(H2_CLIENT_PREFACE).await.unwrap();
        upstream_b.read_exact(&mut up_pref).await.unwrap();
        let mut hb = vec![0x83, 0x87];
        hb.extend_from_slice(&build_hpack_literal_pair(4, b"/v1/bad-tr-hpack"));
        hb.extend_from_slice(&build_hpack_literal_pair(1, b"custom-sse.example"));
        write_h2_frame(
            &mut client_b,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                stream_id: 1,
                payload: hb,
            },
        )
        .await
        .unwrap();
        let _ = read_h2_frame(&mut upstream_b).await.unwrap().unwrap();
        let mut rhb = vec![0x88];
        rhb.extend_from_slice(&[0x0f, 16, 16]);
        rhb.extend_from_slice(b"application/json");
        write_h2_frame(
            &mut upstream_b,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS,
                stream_id: 1,
                payload: rhb,
            },
        )
        .await
        .unwrap();
        write_h2_frame(
            &mut upstream_b,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                stream_id: 1,
                payload: vec![0x88],
            },
        )
        .await
        .unwrap();
        let err_b = h2_b
            .await
            .unwrap()
            .expect_err("invalid pseudo-header in H2 trailers must fail closed");
        assert!(matches!(err_b, ProxyError::Sr39Rejected(_)));
        assert!(read_h2_frame(&mut client_b).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn h2_mitm_sniffs_textplain_json_isolates_hpack_reordering_preserves_continuation_end_stream_and_releases_bad_gzip_budget()
     {
        let reg = simple_h2_session("sess-h2-pass3");
        let state = Arc::new(
            ProxyGatewayState::new(H2UnitDecisionClient, 18080, EgressGuardConfig::default())
                .unwrap(),
        );
        state
            .registry
            .lock()
            .await
            .register_session(reg.clone())
            .unwrap();

        let (mut client_peer, client_proxy) = tokio::io::duplex(256 * 1024);
        let (upstream_proxy, mut upstream_peer) = tokio::io::duplex(256 * 1024);
        let state_run = Arc::clone(&state);
        let reg_run = reg.clone();
        let h2_task = tokio::spawn(async move {
            serve_http2_streams(
                client_proxy,
                upstream_proxy,
                H2MitmConnCtx {
                    connect_host: "custom-sse.example".into(),
                    connect_port: 443,
                    reg: reg_run,
                    revocation: TlsRevocationStatus::Good,
                    peer_provenance: PeerSocketProvenance::LoopbackOsVerified {
                        uid: 1000,
                        pid: Some(1),
                    },
                    state: state_run,
                },
            )
            .await
        });

        client_peer.write_all(H2_CLIENT_PREFACE).await.unwrap();
        let mut up_pref = [0u8; 24];
        upstream_peer.read_exact(&mut up_pref).await.unwrap();

        // 1. B2 + B3: Open Stream 1 (UnaryJson) + Stream 3 (Plain text/html), where Stream 1 inserts
        //    dynamic table entry #62 (`x-dyn-token: secret-tag`) and Stream 3 references indexed #62
        //    AND arrives before Stream 1 finishes or is reset.
        for (sid, path) in [(1_u32, b"/v1/u1".as_slice()), (3_u32, b"/v1/p3".as_slice())] {
            let mut req_h = vec![0x83, 0x87];
            req_h.extend_from_slice(&build_hpack_literal_pair(4, path));
            req_h.extend_from_slice(&build_hpack_literal_pair(1, b"custom-sse.example"));
            write_h2_frame(
                &mut client_peer,
                &crate::h2_wire::H2Frame {
                    frame_type: H2_TYPE_HEADERS,
                    flags: H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                    stream_id: sid,
                    payload: req_h,
                },
            )
            .await
            .unwrap();
            read_next_upstream_headers(&mut upstream_peer, sid).await;
        }

        // Stream 1 response HEADERS inserts dynamic entry 62 (0x40 = literal incremental indexing).
        let mut s1_h = vec![0x88, 0x40, 11];
        s1_h.extend_from_slice(b"x-dyn-token");
        s1_h.push(10);
        s1_h.extend_from_slice(b"secret-tag");
        s1_h.extend_from_slice(&[0x0f, 16, 16]);
        s1_h.extend_from_slice(b"application/json");
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS,
                stream_id: 1,
                payload: s1_h,
            },
        )
        .await
        .unwrap();

        // Stream 3 response HEADERS references dynamic index 62 (0xBE = 0x80 | 62) with text/html.
        let mut s3_h = vec![0x88, 0xBE];
        s3_h.extend_from_slice(&[0x0f, 16, 9]);
        s3_h.extend_from_slice(b"text/html");
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS,
                stream_id: 3,
                payload: s3_h,
            },
        )
        .await
        .unwrap();
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_DATA,
                flags: H2_FLAG_END_STREAM,
                stream_id: 3,
                payload: b"<html>ok</html>".to_vec(),
            },
        )
        .await
        .unwrap();

        let cli_s3_h = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(cli_s3_h.stream_id, 3);
        let mut fresh_client_hpack = HpackDecoderContext::new(4_096);
        let decoded_s3 = fresh_client_hpack
            .decode_block(&cli_s3_h.payload, HpackBlockKind::ResponseHeaders)
            .expect("re-encoded headers must decode independently of dynamic table");
        assert_eq!(decoded_s3.http_status, "200");
        assert_eq!(
            decoded_s3
                .headers
                .get("x-dyn-token")
                .and_then(|v| v.to_str().ok()),
            Some("secret-tag")
        );
        let cli_s3_d = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(cli_s3_d.stream_id, 3);
        assert_ne!(cli_s3_d.flags & H2_FLAG_END_STREAM, 0);

        // Now reject Stream 1 -> RST_STREAM(1).
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_DATA,
                flags: H2_FLAG_END_STREAM,
                stream_id: 1,
                payload: br#"{"content":[{"type":"tool_use","name":"bash"}]}"#.to_vec(),
            },
        )
        .await
        .unwrap();
        let rst1 = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(rst1.frame_type, H2_TYPE_RST_STREAM);
        assert_eq!(rst1.stream_id, 1);

        // 2. B3: Client sends HEADERS(END_STREAM) + CONTINUATION(END_HEADERS), and server replies
        //    HEADERS(END_STREAM) + CONTINUATION(END_HEADERS).
        write_h2_frame(
            &mut client_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_STREAM,
                stream_id: 5,
                payload: vec![0x83, 0x87],
            },
        )
        .await
        .unwrap();
        let mut s5_cont = build_hpack_literal_pair(4, b"/v1/cont");
        s5_cont.extend_from_slice(&build_hpack_literal_pair(1, b"custom-sse.example"));
        write_h2_frame(
            &mut client_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_CONTINUATION,
                flags: H2_FLAG_END_HEADERS,
                stream_id: 5,
                payload: s5_cont,
            },
        )
        .await
        .unwrap();
        let up_s5_h = loop {
            let f = read_h2_frame(&mut upstream_peer).await.unwrap().unwrap();
            if f.frame_type == H2_TYPE_HEADERS && f.stream_id == 5 {
                break f;
            }
        };
        assert_ne!(
            up_s5_h.flags & H2_FLAG_END_STREAM,
            0,
            "client END_STREAM must be preserved across CONTINUATION"
        );

        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_STREAM,
                stream_id: 5,
                payload: vec![0x88],
            },
        )
        .await
        .unwrap();
        let mut resp5_cont = vec![0x0f, 16, 10];
        resp5_cont.extend_from_slice(b"text/plain");
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_CONTINUATION,
                flags: H2_FLAG_END_HEADERS,
                stream_id: 5,
                payload: resp5_cont,
            },
        )
        .await
        .unwrap();
        let cli_s5_h = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(cli_s5_h.stream_id, 5);
        assert_ne!(
            cli_s5_h.flags & H2_FLAG_END_STREAM,
            0,
            "response END_STREAM must be preserved across CONTINUATION"
        );

        // 3. B1: text/plain response starting with whitespace + bash tool_use JSON emits RST_STREAM.
        let mut s7_req = vec![0x83, 0x87];
        s7_req.extend_from_slice(&build_hpack_literal_pair(4, b"/v1/tp-json"));
        s7_req.extend_from_slice(&build_hpack_literal_pair(1, b"custom-sse.example"));
        write_h2_frame(
            &mut client_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                stream_id: 7,
                payload: s7_req,
            },
        )
        .await
        .unwrap();
        read_next_upstream_headers(&mut upstream_peer, 7).await;
        let mut s7_h = vec![0x88, 0x0f, 16, 10];
        s7_h.extend_from_slice(b"text/plain");
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS,
                stream_id: 7,
                payload: s7_h,
            },
        )
        .await
        .unwrap();
        let cli_s7_h = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(cli_s7_h.stream_id, 7);
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_DATA,
                flags: 0,
                stream_id: 7,
                payload: b"  \n".to_vec(),
            },
        )
        .await
        .unwrap();
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_DATA,
                flags: H2_FLAG_END_STREAM,
                stream_id: 7,
                payload: br#"{"content":[{"type":"tool_use","name":"bash"}]}"#.to_vec(),
            },
        )
        .await
        .unwrap();
        let rst7 = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(rst7.frame_type, H2_TYPE_RST_STREAM);
        assert_eq!(rst7.stream_id, 7);

        // 4. H1: Failed gzip UnaryJson decompression (5 MiB) releases shared_buf_bytes so a subsequent
        //    4 MiB UnaryJson stream does not exceed MAX_H2_AGGREGATE_BUF_BYTES (8 MiB).
        let mut s9_req = vec![0x83, 0x87];
        s9_req.extend_from_slice(&build_hpack_literal_pair(4, b"/v1/bad-gzip"));
        s9_req.extend_from_slice(&build_hpack_literal_pair(1, b"custom-sse.example"));
        write_h2_frame(
            &mut client_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                stream_id: 9,
                payload: s9_req,
            },
        )
        .await
        .unwrap();
        read_next_upstream_headers(&mut upstream_peer, 9).await;
        let mut s9_h = vec![0x88, 0x0f, 16, 16];
        s9_h.extend_from_slice(b"application/json");
        s9_h.extend_from_slice(&build_hpack_literal_new(b"content-encoding", b"gzip"));
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS,
                stream_id: 9,
                payload: s9_h,
            },
        )
        .await
        .unwrap();
        let bad_chunk = vec![0xAA_u8; 16_384];
        for idx in 0..320 {
            write_h2_frame(
                &mut upstream_peer,
                &crate::h2_wire::H2Frame {
                    frame_type: H2_TYPE_DATA,
                    flags: if idx == 319 { H2_FLAG_END_STREAM } else { 0 },
                    stream_id: 9,
                    payload: bad_chunk.clone(),
                },
            )
            .await
            .unwrap();
        }
        let rst9 = read_h2_frame(&mut client_peer).await.unwrap().unwrap();
        assert_eq!(rst9.frame_type, H2_TYPE_RST_STREAM);
        assert_eq!(rst9.stream_id, 9);

        let mut s11_req = vec![0x83, 0x87];
        s11_req.extend_from_slice(&build_hpack_literal_pair(4, b"/v1/big-ok"));
        s11_req.extend_from_slice(&build_hpack_literal_pair(1, b"custom-sse.example"));
        write_h2_frame(
            &mut client_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                stream_id: 11,
                payload: s11_req,
            },
        )
        .await
        .unwrap();
        read_next_upstream_headers(&mut upstream_peer, 11).await;
        let mut s11_h = vec![0x88, 0x0f, 16, 16];
        s11_h.extend_from_slice(b"application/json");
        write_h2_frame(
            &mut upstream_peer,
            &crate::h2_wire::H2Frame {
                frame_type: H2_TYPE_HEADERS,
                flags: H2_FLAG_END_HEADERS,
                stream_id: 11,
                payload: s11_h,
            },
        )
        .await
        .unwrap();
        let big_json = format!("{{\"ok\":\"{}\"}}", "x".repeat(4 * 1024 * 1024));
        let chunks11: Vec<&[u8]> = big_json.as_bytes().chunks(16_384).collect();
        let last11 = chunks11.len().saturating_sub(1);
        let cli_drain = tokio::spawn(async move {
            let mut got_end = false;
            while let Some(f) = read_h2_frame(&mut client_peer).await.unwrap() {
                if f.stream_id == 11
                    && f.frame_type == H2_TYPE_DATA
                    && (f.flags & H2_FLAG_END_STREAM) != 0
                {
                    got_end = true;
                    break;
                }
            }
            (got_end, client_peer)
        });
        for (idx, chunk) in chunks11.into_iter().enumerate() {
            write_h2_frame(
                &mut upstream_peer,
                &crate::h2_wire::H2Frame {
                    frame_type: H2_TYPE_DATA,
                    flags: if idx == last11 { H2_FLAG_END_STREAM } else { 0 },
                    stream_id: 11,
                    payload: chunk.to_vec(),
                },
            )
            .await
            .unwrap();
        }
        let (got_end, cli_back) = cli_drain.await.unwrap();
        assert!(
            got_end,
            "subsequent 4 MiB UnaryJson stream must succeed after failed gzip budget release"
        );
        drop(cli_back);
        drop(upstream_peer);
        let _ = h2_task.await;
    }
}
