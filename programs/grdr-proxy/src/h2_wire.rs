// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! HTTP/2 wire frame primitives, SETTINGS parser, padding helpers, and session cut checks.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::h2_hpack::MAX_HPACK_DYNAMIC_TABLE_SIZE;
use crate::router::ProxyGatewayState;
use crate::{ProxyDecisionClient, ProxyError};

pub(crate) const H2_FRAME_HEADER_LEN: usize = 9;
pub(crate) const MAX_H2_FRAME_LEN: usize = 1_048_576;
pub(crate) const DEFAULT_H2_MAX_FRAME_LEN: usize = 16_384;
pub(crate) const MAX_CONCURRENT_H2_STREAMS: usize = 128;
pub(crate) const MAX_H2_AGGREGATE_BUF_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_H2_HEADER_BLOCK_BYTES: usize = 65_536;
pub(crate) const H2_TYPE_DATA: u8 = 0x00;
pub(crate) const H2_TYPE_HEADERS: u8 = 0x01;
pub(crate) const H2_TYPE_RST_STREAM: u8 = 0x03;
pub(crate) const H2_TYPE_SETTINGS: u8 = 0x04;
pub(crate) const H2_TYPE_PUSH_PROMISE: u8 = 0x05;
pub(crate) const H2_TYPE_GOAWAY: u8 = 0x07;
pub(crate) const H2_TYPE_CONTINUATION: u8 = 0x09;
pub(crate) const H2_FLAG_ACK: u8 = 0x01;
pub(crate) const H2_FLAG_END_STREAM: u8 = 0x01;
pub(crate) const H2_FLAG_END_HEADERS: u8 = 0x04;
pub(crate) const H2_FLAG_PADDED: u8 = 0x08;
pub(crate) const H2_FLAG_PRIORITY: u8 = 0x20;

#[derive(Debug, Clone)]
pub(crate) struct H2Frame {
    pub(crate) frame_type: u8,
    pub(crate) flags: u8,
    pub(crate) stream_id: u32,
    pub(crate) payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub(crate) struct StreamInspectCtx {
    pub(crate) route_id: String,
    pub(crate) provider_id: String,
}

pub(crate) fn apply_peer_settings(
    payload: &[u8],
    max_frame_size: &AtomicUsize,
    hpack_cap: &AtomicUsize,
) -> Result<(), ProxyError> {
    let (chunks, rem) = payload.as_chunks::<6>();
    if !rem.is_empty() {
        return Err(ProxyError::Sr39Rejected(
            "HTTP/2 SETTINGS frame length must be a multiple of 6".into(),
        ));
    }
    for &[b0, b1, b2, b3, b4, b5] in chunks {
        let id = u16::from_be_bytes([b0, b1]);
        let val = u32::from_be_bytes([b2, b3, b4, b5]);
        if id == 1 {
            let cap = usize::try_from(val)
                .unwrap_or(MAX_HPACK_DYNAMIC_TABLE_SIZE)
                .min(MAX_HPACK_DYNAMIC_TABLE_SIZE);
            hpack_cap.store(cap, Ordering::Relaxed);
        } else if id == 5 {
            if !(16_384..=16_777_215).contains(&val) {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 SETTINGS_MAX_FRAME_SIZE out of RFC 9113 bounds".into(),
                ));
            }
            let capped = usize::try_from(val)
                .unwrap_or(DEFAULT_H2_MAX_FRAME_LEN)
                .min(MAX_H2_FRAME_LEN);
            max_frame_size.store(capped, Ordering::Relaxed);
        }
    }
    Ok(())
}

pub(crate) async fn record_reset_sid(set: &Mutex<BTreeSet<u32>>, sid: u32) {
    let mut guard = set.lock().await;
    if guard.len() >= 1_024
        && let Some(oldest) = guard.iter().next().copied()
    {
        guard.remove(&oldest);
    }
    guard.insert(sid);
}

pub(crate) fn charge_h2_buf(
    shared: &AtomicUsize,
    delta: usize,
    cap: usize,
) -> Result<(), ProxyError> {
    if delta == 0 {
        return Ok(());
    }
    let mut cur = shared.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_add(delta).filter(|&n| n <= cap) else {
            return Err(ProxyError::Sr39Rejected(
                "HTTP/2 aggregate buffer budget exceeded".into(),
            ));
        };
        match shared.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(()),
            Err(observed) => cur = observed,
        }
    }
}

pub(crate) fn release_h2_buf(shared: &AtomicUsize, delta: usize) {
    if delta == 0 {
        return;
    }
    let mut cur = shared.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_sub(delta);
        match shared.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(observed) => cur = observed,
        }
    }
}

pub(crate) fn build_h2_header_frames(
    stream_id: u32,
    header_block: &[u8],
    max_frame: usize,
    end_stream: bool,
) -> Vec<H2Frame> {
    let chunk_cap = max_frame.max(DEFAULT_H2_MAX_FRAME_LEN);
    if header_block.is_empty() {
        return vec![H2Frame {
            frame_type: H2_TYPE_HEADERS,
            flags: if end_stream {
                H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM
            } else {
                H2_FLAG_END_HEADERS
            },
            stream_id,
            payload: Vec::new(),
        }];
    }
    let chunks: Vec<&[u8]> = header_block.chunks(chunk_cap).collect();
    let last_idx = chunks.len().saturating_sub(1);
    chunks
        .into_iter()
        .enumerate()
        .map(|(idx, slice)| {
            let mut flags = 0u8;
            if idx == 0 && end_stream {
                flags |= H2_FLAG_END_STREAM;
            }
            if idx == last_idx {
                flags |= H2_FLAG_END_HEADERS;
            }
            H2Frame {
                frame_type: if idx == 0 {
                    H2_TYPE_HEADERS
                } else {
                    H2_TYPE_CONTINUATION
                },
                flags,
                stream_id,
                payload: slice.to_vec(),
            }
        })
        .collect()
}

pub(crate) fn build_h2_data_frames(
    stream_id: u32,
    payload: &[u8],
    max_frame: usize,
    end_stream: bool,
) -> Vec<H2Frame> {
    let chunk_cap = max_frame.max(DEFAULT_H2_MAX_FRAME_LEN);
    if payload.is_empty() {
        return if end_stream {
            vec![H2Frame {
                frame_type: H2_TYPE_DATA,
                flags: H2_FLAG_END_STREAM,
                stream_id,
                payload: Vec::new(),
            }]
        } else {
            Vec::new()
        };
    }
    let chunks: Vec<&[u8]> = payload.chunks(chunk_cap).collect();
    let last_idx = chunks.len().saturating_sub(1);
    chunks
        .into_iter()
        .enumerate()
        .map(|(idx, slice)| H2Frame {
            frame_type: H2_TYPE_DATA,
            flags: if end_stream && idx == last_idx {
                H2_FLAG_END_STREAM
            } else {
                0
            },
            stream_id,
            payload: slice.to_vec(),
        })
        .collect()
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

pub(crate) async fn read_h2_frame<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<Option<H2Frame>, ProxyError> {
    let mut hdr = [0u8; H2_FRAME_HEADER_LEN];
    match r.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(ProxyError::Transport(err.to_string())),
    }
    let b0 = hdr.first().copied().unwrap_or(0);
    let b1 = hdr.get(1).copied().unwrap_or(0);
    let b2 = hdr.get(2).copied().unwrap_or(0);
    let len = usize::from(b0) << 16 | usize::from(b1) << 8 | usize::from(b2);
    if len > MAX_H2_FRAME_LEN {
        return Err(ProxyError::Sr39Rejected(
            "HTTP/2 frame payload exceeds safe limit".into(),
        ));
    }
    let frame_type = hdr.get(3).copied().unwrap_or(0);
    let flags = hdr.get(4).copied().unwrap_or(0);
    let sid_bytes = [
        hdr.get(5).copied().unwrap_or(0) & 0x7F,
        hdr.get(6).copied().unwrap_or(0),
        hdr.get(7).copied().unwrap_or(0),
        hdr.get(8).copied().unwrap_or(0),
    ];
    let stream_id = u32::from_be_bytes(sid_bytes);
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)
        .await
        .map_err(|e| ProxyError::Transport(format!("HTTP/2 payload read failed: {e}")))?;
    Ok(Some(H2Frame {
        frame_type,
        flags,
        stream_id,
        payload,
    }))
}

pub(crate) async fn write_h2_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    frame: &H2Frame,
) -> Result<(), ProxyError> {
    let len_u32 = u32::try_from(frame.payload.len())
        .map_err(|_| ProxyError::Sr39Rejected("HTTP/2 frame overflow".into()))?;
    let len_be = len_u32.to_be_bytes();
    let sid_be = (frame.stream_id & 0x7FFF_FFFF).to_be_bytes();
    let hdr = [
        len_be.get(1).copied().unwrap_or(0),
        len_be.get(2).copied().unwrap_or(0),
        len_be.get(3).copied().unwrap_or(0),
        frame.frame_type,
        frame.flags,
        sid_be.first().copied().unwrap_or(0),
        sid_be.get(1).copied().unwrap_or(0),
        sid_be.get(2).copied().unwrap_or(0),
        sid_be.get(3).copied().unwrap_or(0),
    ];
    w.write_all(&hdr)
        .await
        .map_err(|e| ProxyError::Transport(e.to_string()))?;
    w.write_all(&frame.payload)
        .await
        .map_err(|e| ProxyError::Transport(e.to_string()))?;
    w.flush()
        .await
        .map_err(|e| ProxyError::Transport(e.to_string()))
}

pub(crate) fn build_h2_rst_stream(stream_id: u32, err_code: u32) -> H2Frame {
    H2Frame {
        frame_type: H2_TYPE_RST_STREAM,
        flags: 0,
        stream_id,
        payload: err_code.to_be_bytes().to_vec(),
    }
}

pub(crate) fn strip_headers_padding_priority(frame: &H2Frame) -> Result<&[u8], ProxyError> {
    let mut start = 0usize;
    let mut end = frame.payload.len();
    if (frame.flags & H2_FLAG_PADDED) != 0 {
        let pad =
            usize::from(*frame.payload.first().ok_or_else(|| {
                ProxyError::Sr39Rejected("missing HTTP/2 HEADERS pad length".into())
            })?);
        start = start.saturating_add(1);
        end = end
            .checked_sub(pad)
            .ok_or_else(|| ProxyError::Sr39Rejected("invalid HTTP/2 HEADERS padding".into()))?;
    }
    if (frame.flags & H2_FLAG_PRIORITY) != 0 {
        start = start.saturating_add(5);
    }
    frame
        .payload
        .get(start..end)
        .ok_or_else(|| ProxyError::Sr39Rejected("truncated HTTP/2 HEADERS frame".into()))
}

pub(crate) fn strip_data_padding(frame: &H2Frame) -> Result<&[u8], ProxyError> {
    if (frame.flags & H2_FLAG_PADDED) == 0 {
        return Ok(&frame.payload);
    }
    let pad = usize::from(
        *frame
            .payload
            .first()
            .ok_or_else(|| ProxyError::Sr39Rejected("missing HTTP/2 DATA pad length".into()))?,
    );
    let end = frame
        .payload
        .len()
        .checked_sub(pad)
        .ok_or_else(|| ProxyError::Sr39Rejected("invalid HTTP/2 DATA padding".into()))?;
    frame
        .payload
        .get(1..end)
        .ok_or_else(|| ProxyError::Sr39Rejected("truncated padded HTTP/2 DATA".into()))
}

pub(crate) async fn send_goaway_best_effort<W: AsyncWrite + Unpin>(client_w: &Arc<Mutex<W>>) {
    let mut cw = client_w.lock().await;
    let goaway = H2Frame {
        frame_type: H2_TYPE_GOAWAY,
        flags: 0,
        stream_id: 0,
        payload: vec![0, 0, 0, 0, 0, 0, 0, 0x0b],
    };
    if let Err(err) = write_h2_frame(&mut *cw, &goaway).await {
        tracing::debug!(error = %err, "HTTP/2 GOAWAY write on session cut closed early");
    }
}

pub(crate) async fn write_encoded_headers_and_body<UW: AsyncWrite + Unpin>(
    uw: &mut UW,
    stream_id: u32,
    encoded_hdrs: &[u8],
    body: &[u8],
    max_frame: usize,
) -> Result<(), ProxyError> {
    let hdr_chunks: Vec<&[u8]> = if encoded_hdrs.is_empty() {
        vec![&[]]
    } else {
        encoded_hdrs.chunks(max_frame).collect()
    };
    let last_hdr_idx = hdr_chunks.len().saturating_sub(1);
    for (idx, chunk) in hdr_chunks.iter().enumerate() {
        let frame_type = if idx == 0 {
            H2_TYPE_HEADERS
        } else {
            H2_TYPE_CONTINUATION
        };
        let mut flags = 0u8;
        if idx == 0 && body.is_empty() {
            flags |= H2_FLAG_END_STREAM;
        }
        if idx == last_hdr_idx {
            flags |= H2_FLAG_END_HEADERS;
        }
        write_h2_frame(
            uw,
            &H2Frame {
                frame_type,
                flags,
                stream_id,
                payload: (*chunk).to_vec(),
            },
        )
        .await?;
    }
    if !body.is_empty() {
        let body_chunks: Vec<&[u8]> = body.chunks(max_frame).collect();
        let last_body_idx = body_chunks.len().saturating_sub(1);
        for (idx, chunk) in body_chunks.iter().enumerate() {
            let flags = if idx == last_body_idx {
                H2_FLAG_END_STREAM
            } else {
                0
            };
            write_h2_frame(
                uw,
                &H2Frame {
                    frame_type: H2_TYPE_DATA,
                    flags,
                    stream_id,
                    payload: (*chunk).to_vec(),
                },
            )
            .await?;
        }
    }
    Ok(())
}
