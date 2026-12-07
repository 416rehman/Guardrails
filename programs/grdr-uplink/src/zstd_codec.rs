// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Thin `UplinkError` wrapper over [`grdr_wire::zstd_codec`] (`D-22`).

use grdr_wire::limits::embedded_limits;

use crate::error::UplinkError;

const DEFAULT_MAX_ZSTD_PAYLOAD_BYTES: usize = 1_048_576;

/// Transport body compression policy (`D-22`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RequestCompression {
    #[default]
    Disabled,
    Zstd,
}

/// Encode `input` into a bounded RFC 8878 Zstd frame using RLE/Raw blocks and XXH64 checksum.
pub fn encode_zstd_frame(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, UplinkError> {
    grdr_wire::zstd_codec::encode_zstd_frame(input, max_bytes).map_err(|e| UplinkError::Transport {
        detail: e.to_string(),
    })
}

/// Decode and verify an RFC 8878 Zstd frame with strict decoded-size and compression-ratio caps.
pub fn decode_zstd_frame(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, UplinkError> {
    grdr_wire::zstd_codec::decode_zstd_frame(input, max_output_bytes).map_err(|e| {
        UplinkError::AckUnverified {
            reason: e.to_string(),
        }
    })
}

/// Prepare request bytes and optional `Content-Encoding` header value.
pub fn maybe_encode_request_body(
    compression: RequestCompression,
    raw: Vec<u8>,
) -> Result<(Option<&'static str>, Vec<u8>), UplinkError> {
    match compression {
        RequestCompression::Disabled => Ok((None, raw)),
        RequestCompression::Zstd => {
            let max_bytes =
                embedded_limits().map_or(DEFAULT_MAX_ZSTD_PAYLOAD_BYTES, |l| l.max_frame_bytes);
            let encoded = encode_zstd_frame(&raw, max_bytes)?;
            Ok((Some("zstd"), encoded))
        }
    }
}

/// Decode HTTP response bytes according to optional `Content-Encoding` header.
pub fn decode_http_response_body(
    content_encoding: Option<&str>,
    body: &[u8],
    max_output_bytes: usize,
) -> Result<Vec<u8>, UplinkError> {
    let Some(raw_enc) = content_encoding else {
        return check_identity_size(body, max_output_bytes);
    };
    let norm = raw_enc.trim().to_ascii_lowercase();
    if norm.is_empty() || norm == "identity" {
        return check_identity_size(body, max_output_bytes);
    }
    if norm == "zstd" {
        return decode_zstd_frame(body, max_output_bytes);
    }
    Err(UplinkError::AckUnverified {
        reason: format!("unsupported HTTP response Content-Encoding '{raw_enc}'"),
    })
}

fn check_identity_size(body: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, UplinkError> {
    if body.len() > max_output_bytes {
        return Err(UplinkError::AckUnverified {
            reason: "HTTP response body exceeds operational limit".to_string(),
        });
    }
    Ok(body.to_vec())
}
