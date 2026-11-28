// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! HTTP/2 upstream response frame state machine: rejects unsolicited server streams, re-encodes
//! forwarded headers/trailers with literal HPACK to avoid dynamic table desync, preserves END_STREAM
//! across HEADERS + CONTINUATION, and bounds aggregate response memory (`B1`, `B2`, `B3`, `B4`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::AsyncWrite;
use tokio::sync::Mutex;

use crate::h2_hpack::{
    HpackBlockKind, HpackDecoderContext, encode_hpack_response_block, encode_hpack_trailer_block,
};
use crate::h2_resp_inspect::{
    FinalizedResp, PendingRespStream, RespChunkOut, RespDisposition, RespHeaderStage,
    RespInspectFlavor, finalize_resp_on_end_stream, inspect_resp_chunk, select_resp_flavor,
};
use crate::h2_wire::{
    H2_FLAG_ACK, H2_FLAG_END_HEADERS, H2_FLAG_END_STREAM, H2_TYPE_CONTINUATION, H2_TYPE_DATA,
    H2_TYPE_HEADERS, H2_TYPE_PUSH_PROMISE, H2_TYPE_RST_STREAM, H2_TYPE_SETTINGS, H2Frame,
    MAX_CONCURRENT_H2_STREAMS, MAX_H2_AGGREGATE_BUF_BYTES, MAX_H2_HEADER_BLOCK_BYTES,
    StreamInspectCtx, apply_peer_settings, build_h2_data_frames, build_h2_header_frames,
    build_h2_rst_stream, charge_h2_buf, release_h2_buf, strip_data_padding,
    strip_headers_padding_priority, write_h2_frame,
};
use crate::router::{MAX_UPSTREAM_RESPONSE_BYTES, ProxyGatewayState};
use crate::{ProxyDecisionClient, ProxyError};

pub(crate) struct H2ResponseTrackerConfig<C: ProxyDecisionClient + 'static, CW, UW> {
    pub(crate) state: Arc<ProxyGatewayState<C>>,
    pub(crate) session_id: String,
    pub(crate) stream_routes: Arc<Mutex<BTreeMap<u32, StreamInspectCtx>>>,
    pub(crate) recently_reset_sids: Arc<Mutex<BTreeSet<u32>>>,
    pub(crate) shared_buf_bytes: Arc<AtomicUsize>,
    pub(crate) client_w: Arc<Mutex<CW>>,
    pub(crate) upstream_w: Arc<Mutex<UW>>,
    pub(crate) upstream_max_frame_size: Arc<AtomicUsize>,
    pub(crate) client_max_frame_size: Arc<AtomicUsize>,
    pub(crate) upstream_hpack_cap: Arc<AtomicUsize>,
    pub(crate) client_hpack_cap: Arc<AtomicUsize>,
}

pub(crate) struct H2ResponseTracker<C: ProxyDecisionClient + 'static, CW, UW> {
    state: Arc<ProxyGatewayState<C>>,
    session_id: String,
    hpack: HpackDecoderContext,
    streams: BTreeMap<u32, PendingRespStream>,
    expecting_continuation: Option<u32>,
    stream_routes: Arc<Mutex<BTreeMap<u32, StreamInspectCtx>>>,
    recently_reset_sids: Arc<Mutex<BTreeSet<u32>>>,
    shared_buf_bytes: Arc<AtomicUsize>,
    client_w: Arc<Mutex<CW>>,
    upstream_w: Arc<Mutex<UW>>,
    upstream_max_frame_size: Arc<AtomicUsize>,
    client_max_frame_size: Arc<AtomicUsize>,
    upstream_hpack_cap: Arc<AtomicUsize>,
    client_hpack_cap: Arc<AtomicUsize>,
}

impl<C, CW, UW> H2ResponseTracker<C, CW, UW>
where
    C: ProxyDecisionClient + 'static,
    CW: AsyncWrite + Unpin,
    UW: AsyncWrite + Unpin,
{
    pub(crate) fn new(cfg: H2ResponseTrackerConfig<C, CW, UW>) -> Self {
        Self {
            state: cfg.state,
            session_id: cfg.session_id,
            hpack: HpackDecoderContext::new(4_096),
            streams: BTreeMap::new(),
            expecting_continuation: None,
            stream_routes: cfg.stream_routes,
            recently_reset_sids: cfg.recently_reset_sids,
            shared_buf_bytes: cfg.shared_buf_bytes,
            client_w: cfg.client_w,
            upstream_w: cfg.upstream_w,
            upstream_max_frame_size: cfg.upstream_max_frame_size,
            client_max_frame_size: cfg.client_max_frame_size,
            upstream_hpack_cap: cfg.upstream_hpack_cap,
            client_hpack_cap: cfg.client_hpack_cap,
        }
    }

    pub(crate) async fn handle_frame(&mut self, frame: H2Frame) -> Result<(), ProxyError> {
        if frame.frame_type == H2_TYPE_PUSH_PROMISE {
            return Err(ProxyError::Sr39Rejected(
                "HTTP/2 server PUSH_PROMISE rejected inside MITM".into(),
            ));
        }
        if let Some(expected_sid) = self.expecting_continuation
            && (frame.frame_type != H2_TYPE_CONTINUATION || frame.stream_id != expected_sid)
        {
            return Err(ProxyError::Sr39Rejected(
                "HTTP/2 response violated CONTINUATION ordering".into(),
            ));
        }
        if frame.frame_type == H2_TYPE_CONTINUATION
            && self.expecting_continuation != Some(frame.stream_id)
        {
            return Err(ProxyError::Sr39Rejected(
                "unexpected HTTP/2 response CONTINUATION frame".into(),
            ));
        }
        if frame.stream_id == 0 {
            if frame.frame_type == H2_TYPE_SETTINGS && (frame.flags & H2_FLAG_ACK) == 0 {
                apply_peer_settings(
                    &frame.payload,
                    &self.upstream_max_frame_size,
                    &self.upstream_hpack_cap,
                )?;
            }
            let mut cw = self.client_w.lock().await;
            return write_h2_frame(&mut *cw, &frame).await;
        }
        if frame.frame_type == H2_TYPE_RST_STREAM {
            if frame.payload.len() != 4 {
                return Err(ProxyError::Sr39Rejected("invalid RST_STREAM length".into()));
            }
            self.remove_stream_and_route(frame.stream_id).await;
            let mut cw = self.client_w.lock().await;
            return write_h2_frame(&mut *cw, &frame).await;
        }
        if matches!(frame.frame_type, H2_TYPE_HEADERS | H2_TYPE_CONTINUATION) {
            return self.handle_header_frame(frame).await;
        }
        if frame.frame_type == H2_TYPE_DATA {
            return self.handle_data_frame(frame).await;
        }
        if !self.streams.contains_key(&frame.stream_id)
            && self
                .stream_routes
                .lock()
                .await
                .get(&frame.stream_id)
                .is_none()
            && !self
                .recently_reset_sids
                .lock()
                .await
                .contains(&frame.stream_id)
        {
            return Ok(());
        }
        let mut cw = self.client_w.lock().await;
        write_h2_frame(&mut *cw, &frame).await
    }

    async fn handle_header_frame(&mut self, frame: H2Frame) -> Result<(), ProxyError> {
        let sid = frame.stream_id;
        let is_cont = frame.frame_type == H2_TYPE_CONTINUATION;
        if is_cont && (frame.flags & H2_FLAG_END_STREAM) != 0 {
            return Err(ProxyError::Sr39Rejected(
                "HTTP/2 response CONTINUATION cannot carry END_STREAM".into(),
            ));
        }
        let slice = if is_cont {
            frame.payload.as_slice()
        } else {
            strip_headers_padding_priority(&frame)?
        };
        self.hpack
            .set_protocol_max_table_size(self.client_hpack_cap.load(Ordering::Relaxed));

        if !self.streams.contains_key(&sid) {
            if is_cont {
                return Err(ProxyError::Sr39Rejected("unexpected CONTINUATION".into()));
            }
            if self.streams.len() >= MAX_CONCURRENT_H2_STREAMS {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 concurrent response stream limit exceeded".into(),
                ));
            }
            let route_opt = self.stream_routes.lock().await.get(&sid).cloned();
            let (ctx, disposition) = match route_opt {
                Some(c) => (c, RespDisposition::Active),
                None => {
                    if self.recently_reset_sids.lock().await.contains(&sid) {
                        (
                            StreamInspectCtx {
                                route_id: String::new(),
                                provider_id: String::new(),
                            },
                            RespDisposition::ClosingOnly,
                        )
                    } else {
                        return Err(ProxyError::Sr39Rejected(format!(
                            "unsolicited HTTP/2 response stream {sid} rejected"
                        )));
                    }
                }
            };
            self.streams.insert(
                sid,
                PendingRespStream {
                    ctx,
                    disposition,
                    header_stage: RespHeaderStage::AwaitingInitialHeaders { end_stream: false },
                    header_block: Vec::new(),
                    pending_unary_headers: None,
                    flavor: RespInspectFlavor::PendingHeaders,
                    bytes_seen: 0,
                },
            );
        }

        let end_headers = (frame.flags & H2_FLAG_END_HEADERS) != 0;
        let frame_end_stream = !is_cont && (frame.flags & H2_FLAG_END_STREAM) != 0;
        self.expecting_continuation = if end_headers { None } else { Some(sid) };

        let slice_len = slice.len();
        {
            let Some(entry) = self.streams.get(&sid) else {
                return Err(ProxyError::Sr39Rejected(
                    "missing HTTP/2 response stream".into(),
                ));
            };
            if entry.header_block.len().saturating_add(slice_len) > MAX_H2_HEADER_BLOCK_BYTES {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 response header block exceeds limit".into(),
                ));
            }
        }
        charge_h2_buf(
            &self.shared_buf_bytes,
            slice_len,
            MAX_H2_AGGREGATE_BUF_BYTES,
        )?;
        let Some(entry) = self.streams.get_mut(&sid) else {
            return Err(ProxyError::Sr39Rejected(
                "missing HTTP/2 response stream".into(),
            ));
        };
        entry.header_block.extend_from_slice(slice);

        if let RespHeaderStage::BodyOrTrailers { trailer_end_stream } = &mut entry.header_stage {
            if frame_end_stream {
                *trailer_end_stream = true;
            }
            if !end_headers {
                return Ok(());
            }
            let end_stream = *trailer_end_stream;
            let hdr_len = entry.header_block.len();
            let decoded_res = self
                .hpack
                .decode_block(&entry.header_block, HpackBlockKind::Trailers);
            entry.header_block.clear();
            release_h2_buf(&self.shared_buf_bytes, hdr_len);
            let decoded_tr = decoded_res?;
            let encoded_tr = encode_hpack_trailer_block(&decoded_tr.headers)?;

            if entry.disposition == RespDisposition::ClosingOnly {
                if end_stream {
                    self.remove_stream_and_route(sid).await;
                }
                return Ok(());
            }

            if end_stream {
                let fin_res = if let Some(entry) = self.streams.get_mut(&sid) {
                    finalize_resp_on_end_stream(
                        entry,
                        &self.state,
                        &self.session_id,
                        &self.shared_buf_bytes,
                    )
                    .await
                } else {
                    Ok(FinalizedResp {
                        header_block: None,
                        body_bytes: Vec::new(),
                    })
                };
                let fin = match fin_res {
                    Ok(fin) => fin,
                    Err(_) => {
                        self.remove_stream_and_route(sid).await;
                        return self.reset_stream_both(sid, 0x07).await;
                    }
                };
                self.remove_stream_and_route(sid).await;
                let client_max = self.client_max_frame_size.load(Ordering::Relaxed);
                let mut cw = self.client_w.lock().await;
                if let Some(hdr_block) = fin.header_block {
                    for f in build_h2_header_frames(sid, &hdr_block, client_max, false) {
                        write_h2_frame(&mut *cw, &f).await?;
                    }
                }
                if !fin.body_bytes.is_empty() {
                    for f in build_h2_data_frames(sid, &fin.body_bytes, client_max, false) {
                        write_h2_frame(&mut *cw, &f).await?;
                    }
                }
                for f in build_h2_header_frames(sid, &encoded_tr, client_max, true) {
                    write_h2_frame(&mut *cw, &f).await?;
                }
                return Ok(());
            }

            if !matches!(entry.flavor, RespInspectFlavor::UnaryJson { .. }) {
                let client_max = self.client_max_frame_size.load(Ordering::Relaxed);
                let mut cw = self.client_w.lock().await;
                for f in build_h2_header_frames(sid, &encoded_tr, client_max, false) {
                    write_h2_frame(&mut *cw, &f).await?;
                }
            }
            return Ok(());
        }

        let end_stream = match &mut entry.header_stage {
            RespHeaderStage::AwaitingInitialHeaders { end_stream } => {
                if frame_end_stream {
                    *end_stream = true;
                }
                *end_stream
            }
            RespHeaderStage::BodyOrTrailers { .. } => false,
        };
        if !end_headers {
            return Ok(());
        }

        let hdr_len = entry.header_block.len();
        let decoded = self
            .hpack
            .decode_block(&entry.header_block, HpackBlockKind::ResponseHeaders)?;
        entry.header_block.clear();
        release_h2_buf(&self.shared_buf_bytes, hdr_len);

        if entry.disposition == RespDisposition::ClosingOnly {
            if end_stream {
                self.remove_stream_and_route(sid).await;
            } else {
                entry.header_stage = RespHeaderStage::BodyOrTrailers {
                    trailer_end_stream: false,
                };
            }
            return Ok(());
        }

        if decoded.http_status.starts_with('1') {
            if end_stream {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 1xx response cannot carry END_STREAM".into(),
                ));
            }
            entry.header_stage = RespHeaderStage::AwaitingInitialHeaders { end_stream: false };
            let encoded_1xx = encode_hpack_response_block(&decoded.http_status, &decoded.headers)?;
            let client_max = self.client_max_frame_size.load(Ordering::Relaxed);
            let mut cw = self.client_w.lock().await;
            for f in build_h2_header_frames(sid, &encoded_1xx, client_max, false) {
                write_h2_frame(&mut *cw, &f).await?;
            }
            return Ok(());
        }

        entry.header_stage = RespHeaderStage::BodyOrTrailers {
            trailer_end_stream: false,
        };
        match select_resp_flavor(&decoded, &entry.ctx) {
            Ok(flavor) => entry.flavor = flavor,
            Err(_) => {
                self.remove_stream_and_route(sid).await;
                return self.reset_stream_both(sid, 0x07).await;
            }
        }

        if matches!(entry.flavor, RespInspectFlavor::UnaryJson { .. }) {
            if end_stream {
                let encoded = encode_hpack_response_block(&decoded.http_status, &decoded.headers)?;
                self.remove_stream_and_route(sid).await;
                let client_max = self.client_max_frame_size.load(Ordering::Relaxed);
                let mut cw = self.client_w.lock().await;
                for f in build_h2_header_frames(sid, &encoded, client_max, true) {
                    write_h2_frame(&mut *cw, &f).await?;
                }
            } else {
                entry.pending_unary_headers = Some((decoded.http_status, decoded.headers));
            }
            return Ok(());
        }

        let encoded = encode_hpack_response_block(&decoded.http_status, &decoded.headers)?;
        let client_max = self.client_max_frame_size.load(Ordering::Relaxed);
        let mut cw = self.client_w.lock().await;
        for f in build_h2_header_frames(sid, &encoded, client_max, end_stream) {
            write_h2_frame(&mut *cw, &f).await?;
        }
        drop(cw);
        if end_stream {
            self.remove_stream_and_route(sid).await;
        }
        Ok(())
    }

    async fn handle_data_frame(&mut self, frame: H2Frame) -> Result<(), ProxyError> {
        let sid = frame.stream_id;
        let payload = strip_data_padding(&frame)?.to_vec();
        let end_stream = (frame.flags & H2_FLAG_END_STREAM) != 0;

        let inspect_out = {
            let Some(entry) = self.streams.get_mut(&sid) else {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 DATA on unknown response stream".into(),
                ));
            };
            if entry.disposition == RespDisposition::ClosingOnly {
                if end_stream {
                    self.remove_stream_and_route(sid).await;
                }
                return Ok(());
            }
            if !matches!(entry.header_stage, RespHeaderStage::BodyOrTrailers { .. }) {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 DATA before complete response headers".into(),
                ));
            }
            entry.bytes_seen = entry.bytes_seen.saturating_add(payload.len());
            if entry.bytes_seen > MAX_UPSTREAM_RESPONSE_BYTES {
                Err(ProxyError::Sr39Rejected(
                    "HTTP/2 response exceeded byte limit".into(),
                ))
            } else {
                let res = inspect_resp_chunk(
                    entry,
                    &payload,
                    end_stream,
                    &self.state,
                    &self.session_id,
                    &self.shared_buf_bytes,
                )
                .await;
                match res {
                    Ok(RespChunkOut::Hold) if end_stream => finalize_resp_on_end_stream(
                        entry,
                        &self.state,
                        &self.session_id,
                        &self.shared_buf_bytes,
                    )
                    .await
                    .map(RespChunkOut::FlushUnary),
                    other => other,
                }
            }
        };

        match inspect_out {
            Err(_) => {
                self.remove_stream_and_route(sid).await;
                return self.reset_stream_both(sid, 0x07).await;
            }
            Ok(RespChunkOut::Hold) => return Ok(()),
            Ok(RespChunkOut::EmitPlain) => {
                let mut cw = self.client_w.lock().await;
                write_h2_frame(&mut *cw, &frame).await?;
            }
            Ok(RespChunkOut::EmitBytes(bytes)) => {
                let client_max = self.client_max_frame_size.load(Ordering::Relaxed);
                let mut cw = self.client_w.lock().await;
                for f in build_h2_data_frames(sid, &bytes, client_max, end_stream) {
                    write_h2_frame(&mut *cw, &f).await?;
                }
            }
            Ok(RespChunkOut::FlushUnary(fin)) => {
                let client_max = self.client_max_frame_size.load(Ordering::Relaxed);
                let mut cw = self.client_w.lock().await;
                if let Some(ref hdr_block) = fin.header_block {
                    for f in build_h2_header_frames(
                        sid,
                        hdr_block,
                        client_max,
                        fin.body_bytes.is_empty(),
                    ) {
                        write_h2_frame(&mut *cw, &f).await?;
                    }
                }
                if !fin.body_bytes.is_empty() || fin.header_block.is_none() {
                    for f in build_h2_data_frames(sid, &fin.body_bytes, client_max, true) {
                        write_h2_frame(&mut *cw, &f).await?;
                    }
                }
            }
        }
        if end_stream {
            self.remove_stream_and_route(sid).await;
        }
        Ok(())
    }

    async fn remove_stream_and_route(&mut self, sid: u32) {
        if let Some(removed) = self.streams.remove(&sid) {
            release_h2_buf(&self.shared_buf_bytes, removed.buffered_bytes());
        }
        self.stream_routes.lock().await.remove(&sid);
    }

    async fn reset_stream_both(&self, sid: u32, code: u32) -> Result<(), ProxyError> {
        {
            let mut rst_set = self.recently_reset_sids.lock().await;
            if rst_set.len() >= 1_024
                && let Some(oldest) = rst_set.iter().next().copied()
            {
                rst_set.remove(&oldest);
            }
            rst_set.insert(sid);
        }
        let rst = build_h2_rst_stream(sid, code);
        {
            let mut cw = self.client_w.lock().await;
            write_h2_frame(&mut *cw, &rst).await?;
        }
        let mut uw = self.upstream_w.lock().await;
        write_h2_frame(&mut *uw, &rst).await
    }
}
