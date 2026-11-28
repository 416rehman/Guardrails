// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! RFC 7541 HPACK decoder (static + dynamic tables, canonical Huffman with strict EOS/padding)
//! and literal request encoder for HTTP/2 MITM inspection (`B1`, `B2`).

use std::collections::{BTreeSet, VecDeque};

use axum::http::{HeaderMap, HeaderName, HeaderValue};

use crate::ProxyError;
use crate::h2_hpack_table::HPACK_STATIC_TABLE;
pub use crate::h2_hpack_table::decode_hpack_huffman_ascii;

pub(crate) const DEFAULT_HPACK_TABLE_SIZE: usize = 4_096;
pub(crate) const MAX_HPACK_DYNAMIC_TABLE_SIZE: usize = 16_384;
const MAX_HPACK_HEADER_FIELDS: usize = 256;

#[derive(Debug, Default, Clone)]
pub(crate) struct DecodedH2Headers {
    pub(crate) method: String,
    pub(crate) scheme: String,
    pub(crate) authority: String,
    pub(crate) path: String,
    pub(crate) http_status: String,
    pub(crate) headers: HeaderMap,
}

#[derive(Debug, Clone)]
pub(crate) struct HpackDecoderContext {
    dynamic_table: VecDeque<(String, String)>,
    dynamic_bytes: usize,
    max_dynamic_bytes: usize,
    protocol_max_dynamic_bytes: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HpackBlockKind {
    Request,
    ResponseHeaders,
    Trailers,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HpackHeaderStage {
    PseudoHeaders,
    RegularHeaders,
}

struct HpackBlockTracker {
    stage: HpackHeaderStage,
    seen_pseudos: BTreeSet<String>,
    host_count: usize,
    host_value: Option<String>,
}

impl HpackDecoderContext {
    pub(crate) fn new(protocol_max_dynamic_bytes: usize) -> Self {
        let capped = protocol_max_dynamic_bytes.min(MAX_HPACK_DYNAMIC_TABLE_SIZE);
        Self {
            dynamic_table: VecDeque::new(),
            dynamic_bytes: 0,
            max_dynamic_bytes: capped,
            protocol_max_dynamic_bytes: capped,
        }
    }

    pub(crate) fn set_protocol_max_table_size(&mut self, max_bytes: usize) {
        let capped = max_bytes.min(MAX_HPACK_DYNAMIC_TABLE_SIZE);
        self.protocol_max_dynamic_bytes = capped;
        if self.max_dynamic_bytes > capped {
            self.apply_table_size_update(capped);
        }
    }

    pub(crate) fn decode_block(
        &mut self,
        block: &[u8],
        kind: HpackBlockKind,
    ) -> Result<DecodedH2Headers, ProxyError> {
        let mut out = DecodedH2Headers::default();
        let mut tracker = HpackBlockTracker {
            stage: HpackHeaderStage::PseudoHeaders,
            seen_pseudos: BTreeSet::new(),
            host_count: 0,
            host_value: None,
        };
        let mut pos = 0usize;
        let mut field_count = 0usize;
        let mut allow_size_update = true;

        while let Some(&first) = block.get(pos) {
            if (first & 0xE0) == 0x20 {
                if !allow_size_update {
                    return Err(ProxyError::Sr39Rejected(
                        "HTTP/2 HPACK dynamic table size update after header field".into(),
                    ));
                }
                let (new_size_u64, next) = read_hpack_int(block, pos, 5)?;
                pos = next;
                let new_size = usize::try_from(new_size_u64).map_err(|_| {
                    ProxyError::Sr39Rejected("HTTP/2 HPACK table size update overflow".into())
                })?;
                if new_size > self.protocol_max_dynamic_bytes {
                    return Err(ProxyError::Sr39Rejected(
                        "HTTP/2 HPACK table size update exceeds SETTINGS_HEADER_TABLE_SIZE".into(),
                    ));
                }
                self.apply_table_size_update(new_size);
                continue;
            }
            allow_size_update = false;
            field_count = field_count.saturating_add(1);
            if field_count > MAX_HPACK_HEADER_FIELDS {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 HPACK header field count exceeds bound".into(),
                ));
            }
            if (first & 0x80) != 0 {
                let (idx, next) = read_hpack_int(block, pos, 7)?;
                pos = next;
                let (name, val) = self.lookup_index(idx)?;
                let n = name.to_owned();
                let v = val.to_owned();
                apply_decoded_pair(&n, &v, kind, &mut tracker, &mut out)?;
            } else if (first & 0x40) != 0 || (first & 0xF0) == 0 || (first & 0xF0) == 0x10 {
                let incremental = (first & 0x40) != 0;
                let prefix = if incremental { 6 } else { 4 };
                let (idx, mut next) = read_hpack_int(block, pos, prefix)?;
                let name = if idx == 0 {
                    let (s, n2) = read_hpack_str(block, next)?;
                    next = n2;
                    s
                } else {
                    self.lookup_index(idx)?.0.to_owned()
                };
                let (val, n3) = read_hpack_str(block, next)?;
                pos = n3;
                apply_decoded_pair(&name, &val, kind, &mut tracker, &mut out)?;
                if incremental {
                    self.insert_dynamic(name, val);
                }
            } else {
                return Err(ProxyError::Sr39Rejected(
                    "invalid HTTP/2 HPACK representation prefix".into(),
                ));
            }
        }

        validate_complete_headers(kind, &tracker, &out)?;
        Ok(out)
    }

    fn apply_table_size_update(&mut self, new_max: usize) {
        self.max_dynamic_bytes = new_max;
        while self.dynamic_bytes > self.max_dynamic_bytes {
            let Some((k, v)) = self.dynamic_table.pop_back() else {
                self.dynamic_bytes = 0;
                break;
            };
            self.dynamic_bytes = self.dynamic_bytes.saturating_sub(entry_wire_size(&k, &v));
        }
    }

    fn insert_dynamic(&mut self, name: String, val: String) {
        let size = entry_wire_size(&name, &val);
        if size > self.max_dynamic_bytes {
            self.dynamic_table.clear();
            self.dynamic_bytes = 0;
            return;
        }
        while self.dynamic_bytes.saturating_add(size) > self.max_dynamic_bytes {
            let Some((k, v)) = self.dynamic_table.pop_back() else {
                self.dynamic_bytes = 0;
                break;
            };
            self.dynamic_bytes = self.dynamic_bytes.saturating_sub(entry_wire_size(&k, &v));
        }
        self.dynamic_bytes = self.dynamic_bytes.saturating_add(size);
        self.dynamic_table.push_front((name, val));
    }

    fn lookup_index(&self, idx: u64) -> Result<(&str, &str), ProxyError> {
        if idx == 0 {
            return Err(ProxyError::Sr39Rejected(
                "HTTP/2 HPACK index 0 is invalid".into(),
            ));
        }
        let idx_usize = usize::try_from(idx)
            .map_err(|_| ProxyError::Sr39Rejected("HTTP/2 HPACK index overflow".into()))?;
        if idx_usize <= HPACK_STATIC_TABLE.len() {
            let entry = HPACK_STATIC_TABLE
                .get(idx_usize.saturating_sub(1))
                .ok_or_else(|| ProxyError::Sr39Rejected("invalid static HPACK index".into()))?;
            return Ok((entry.0, entry.1));
        }
        let dyn_idx = idx_usize
            .checked_sub(HPACK_STATIC_TABLE.len().saturating_add(1))
            .ok_or_else(|| ProxyError::Sr39Rejected("invalid dynamic HPACK index".into()))?;
        let entry = self.dynamic_table.get(dyn_idx).ok_or_else(|| {
            ProxyError::Sr39Rejected("HPACK dynamic table index out of range".into())
        })?;
        Ok((entry.0.as_str(), entry.1.as_str()))
    }
}

fn entry_wire_size(name: &str, val: &str) -> usize {
    name.len().saturating_add(val.len()).saturating_add(32)
}

fn apply_decoded_pair(
    name: &str,
    val: &str,
    kind: HpackBlockKind,
    tracker: &mut HpackBlockTracker,
    out: &mut DecodedH2Headers,
) -> Result<(), ProxyError> {
    if name.is_empty() {
        return Err(ProxyError::Sr39Rejected(
            "HTTP/2 header name must not be empty".into(),
        ));
    }
    if name.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(ProxyError::Sr39Rejected(format!(
            "HTTP/2 header name `{name}` must be lowercase"
        )));
    }
    if name.starts_with(':') {
        if tracker.stage == HpackHeaderStage::RegularHeaders {
            return Err(ProxyError::Sr39Rejected(
                "HTTP/2 pseudo-header received after regular header".into(),
            ));
        }
        return apply_pseudo_header(name, val, kind, tracker, out);
    }
    tracker.stage = HpackHeaderStage::RegularHeaders;
    if matches!(
        name,
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
    ) || (name == "te" && !val.eq_ignore_ascii_case("trailers"))
    {
        return Err(ProxyError::Sr39Rejected(format!(
            "HTTP/2 connection-specific header `{name}` rejected"
        )));
    }
    if name == "host" {
        tracker.host_count = tracker.host_count.saturating_add(1);
        if tracker.host_count > 1 {
            return Err(ProxyError::Sr39Rejected(
                "duplicate HTTP/2 Host header rejected".into(),
            ));
        }
        tracker.host_value = Some(val.to_owned());
    }
    let hn = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| ProxyError::Sr39Rejected("invalid HTTP/2 header name".into()))?;
    let hv = HeaderValue::from_str(val)
        .map_err(|_| ProxyError::Sr39Rejected("invalid HTTP/2 header value".into()))?;
    out.headers.append(hn, hv);
    Ok(())
}

fn apply_pseudo_header(
    name: &str,
    val: &str,
    kind: HpackBlockKind,
    tracker: &mut HpackBlockTracker,
    out: &mut DecodedH2Headers,
) -> Result<(), ProxyError> {
    if !tracker.seen_pseudos.insert(name.to_owned()) {
        return Err(ProxyError::Sr39Rejected(format!(
            "duplicate HTTP/2 pseudo-header `{name}`"
        )));
    }
    match (kind, name) {
        (HpackBlockKind::Request, ":method") => out.method = val.to_owned(),
        (HpackBlockKind::Request, ":scheme") => out.scheme = val.to_owned(),
        (HpackBlockKind::Request, ":authority") => out.authority = val.to_owned(),
        (HpackBlockKind::Request, ":path") => out.path = val.to_owned(),
        (HpackBlockKind::ResponseHeaders, ":status") => out.http_status = val.to_owned(),
        _ => {
            return Err(ProxyError::Sr39Rejected(format!(
                "invalid HTTP/2 pseudo-header `{name}`"
            )));
        }
    }
    Ok(())
}

fn validate_complete_headers(
    kind: HpackBlockKind,
    tracker: &HpackBlockTracker,
    out: &DecodedH2Headers,
) -> Result<(), ProxyError> {
    match kind {
        HpackBlockKind::Request => {
            if !tracker.seen_pseudos.contains(":method") || out.method.is_empty() {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 request missing :method".into(),
                ));
            }
            if out.method != "CONNECT"
                && (!tracker.seen_pseudos.contains(":path")
                    || out.path.is_empty()
                    || !tracker.seen_pseudos.contains(":scheme"))
            {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 request missing :path or :scheme".into(),
                ));
            }
            if let Some(host_val) = &tracker.host_value
                && tracker.seen_pseudos.contains(":authority")
                && !host_val.eq_ignore_ascii_case(&out.authority)
            {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 :authority and Host header mismatch".into(),
                ));
            }
        }
        HpackBlockKind::ResponseHeaders => {
            if !tracker.seen_pseudos.contains(":status")
                || out.http_status.len() != 3
                || !out.http_status.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 response missing valid :status".into(),
                ));
            }
        }
        HpackBlockKind::Trailers => {}
    }
    Ok(())
}

pub(crate) fn encode_hpack_request_block(
    method: &str,
    scheme: &str,
    authority: &str,
    path: &str,
    headers: &HeaderMap,
) -> Result<Vec<u8>, ProxyError> {
    let mut out = Vec::with_capacity(512);
    encode_literal_pair(&mut out, b":method", method.as_bytes())?;
    encode_literal_pair(&mut out, b":scheme", scheme.as_bytes())?;
    if !authority.is_empty() {
        encode_literal_pair(&mut out, b":authority", authority.as_bytes())?;
    }
    encode_literal_pair(&mut out, b":path", path.as_bytes())?;
    for (name, val) in headers {
        let n = name.as_str();
        if n == "host" && !authority.is_empty() {
            continue;
        }
        if matches!(
            n,
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
        ) {
            continue;
        }
        encode_literal_pair(&mut out, n.as_bytes(), val.as_bytes())?;
    }
    Ok(out)
}

pub(crate) fn encode_hpack_response_block(
    status: &str,
    headers: &HeaderMap,
) -> Result<Vec<u8>, ProxyError> {
    let mut out = Vec::with_capacity(256);
    encode_literal_pair(&mut out, b":status", status.as_bytes())?;
    encode_hpack_header_map_fields(&mut out, headers)?;
    Ok(out)
}

pub(crate) fn encode_hpack_trailer_block(headers: &HeaderMap) -> Result<Vec<u8>, ProxyError> {
    let mut out = Vec::with_capacity(128);
    encode_hpack_header_map_fields(&mut out, headers)?;
    Ok(out)
}

fn encode_hpack_header_map_fields(
    out: &mut Vec<u8>,
    headers: &HeaderMap,
) -> Result<(), ProxyError> {
    for (name, val) in headers {
        let n = name.as_str();
        if n.starts_with(':')
            || matches!(
                n,
                "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
            )
        {
            continue;
        }
        encode_literal_pair(out, n.as_bytes(), val.as_bytes())?;
    }
    Ok(())
}

fn encode_literal_pair(out: &mut Vec<u8>, name: &[u8], val: &[u8]) -> Result<(), ProxyError> {
    out.push(0x00);
    encode_hpack_int(out, name.len(), 7, 0x00)?;
    out.extend_from_slice(name);
    encode_hpack_int(out, val.len(), 7, 0x00)?;
    out.extend_from_slice(val);
    Ok(())
}

fn encode_hpack_int(
    out: &mut Vec<u8>,
    mut value: usize,
    prefix_bits: u8,
    prefix_mask: u8,
) -> Result<(), ProxyError> {
    let max_prefix = (1usize << prefix_bits).saturating_sub(1);
    if value < max_prefix {
        let byte = u8::try_from(value)
            .map_err(|_| ProxyError::Sr39Rejected("HPACK integer encode overflow".into()))?;
        out.push(prefix_mask | byte);
        return Ok(());
    }
    let first = u8::try_from(max_prefix)
        .map_err(|_| ProxyError::Sr39Rejected("HPACK prefix encode overflow".into()))?;
    out.push(prefix_mask | first);
    value = value.saturating_sub(max_prefix);
    while value >= 128 {
        let cont = u8::try_from((value & 0x7F) | 0x80).map_err(|_| {
            ProxyError::Sr39Rejected("HPACK integer continuation encode error".into())
        })?;
        out.push(cont);
        value >>= 7;
    }
    let last = u8::try_from(value)
        .map_err(|_| ProxyError::Sr39Rejected("HPACK integer tail encode error".into()))?;
    out.push(last);
    Ok(())
}

fn read_hpack_int(buf: &[u8], start: usize, prefix_bits: u8) -> Result<(u64, usize), ProxyError> {
    let first = *buf
        .get(start)
        .ok_or_else(|| ProxyError::Sr39Rejected("truncated HTTP/2 HPACK integer".into()))?;
    let mask = (1u8 << prefix_bits).saturating_sub(1);
    let mut val = u64::from(first & mask);
    let mut pos = start.saturating_add(1);
    if val < u64::from(mask) {
        return Ok((val, pos));
    }
    let mut m = 0u32;
    loop {
        let b = *buf
            .get(pos)
            .ok_or_else(|| ProxyError::Sr39Rejected("unterminated HTTP/2 HPACK integer".into()))?;
        pos = pos.saturating_add(1);
        if m > 28 {
            return Err(ProxyError::Sr39Rejected(
                "HTTP/2 HPACK integer continuation overflow".into(),
            ));
        }
        let add = u64::from(b & 0x7F)
            .checked_shl(m)
            .ok_or_else(|| ProxyError::Sr39Rejected("HPACK integer shift overflow".into()))?;
        val = val
            .checked_add(add)
            .ok_or_else(|| ProxyError::Sr39Rejected("HPACK integer add overflow".into()))?;
        if (b & 0x80) == 0 {
            return Ok((val, pos));
        }
        m = m.saturating_add(7);
    }
}

fn read_hpack_str(buf: &[u8], start: usize) -> Result<(String, usize), ProxyError> {
    let first = *buf
        .get(start)
        .ok_or_else(|| ProxyError::Sr39Rejected("truncated HTTP/2 HPACK string".into()))?;
    let huffman = (first & 0x80) != 0;
    let (len_u64, data_start) = read_hpack_int(buf, start, 7)?;
    let len = usize::try_from(len_u64)
        .map_err(|_| ProxyError::Sr39Rejected("HTTP/2 HPACK string length overflow".into()))?;
    let data_end = data_start
        .checked_add(len)
        .ok_or_else(|| ProxyError::Sr39Rejected("HTTP/2 HPACK string offset overflow".into()))?;
    let raw = buf
        .get(data_start..data_end)
        .ok_or_else(|| ProxyError::Sr39Rejected("truncated HTTP/2 HPACK string payload".into()))?;
    let decoded = if huffman {
        decode_hpack_huffman_ascii(raw)?
    } else {
        String::from_utf8(raw.to_vec())
            .map_err(|_| ProxyError::Sr39Rejected("non-UTF8 HTTP/2 HPACK header string".into()))?
    };
    Ok((decoded, data_end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h2_hpack_table::{RFC7541_HUFFMAN_CODES, huffman_buckets};

    #[test]
    fn validates_complete_rfc7541_huffman_table_kraft_sum_and_prefix_freedom() {
        assert_eq!(RFC7541_HUFFMAN_CODES.len(), 257);
        assert_eq!(HPACK_STATIC_TABLE.len(), 61);
        let mut kraft_sum: u64 = 0;
        for &(code, len) in &RFC7541_HUFFMAN_CODES {
            assert!((5..=30).contains(&len));
            assert!(u64::from(code) < (1u64 << len));
            kraft_sum = kraft_sum.saturating_add(1u64 << (30 - u32::from(len)));
        }
        assert_eq!(kraft_sum, 1u64 << 30);

        let buckets = huffman_buckets();
        for len_short in 5..=30usize {
            for &(short_code, _) in &buckets.buckets[len_short] {
                for len_long in (len_short + 1)..=30usize {
                    let shift = len_long - len_short;
                    for &(long_code, _) in &buckets.buckets[len_long] {
                        assert_ne!(
                            long_code >> shift,
                            short_code,
                            "prefix collision between len {len_short} and {len_long}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn decodes_rfc7541_appendix_c4_www_example_com() {
        let encoded = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(
            decode_hpack_huffman_ascii(&encoded).unwrap(),
            "www.example.com"
        );
    }

    #[test]
    fn rejects_all_ff_eos_and_malformed_hpack_fuzz_inputs() {
        assert!(decode_hpack_huffman_ascii(&[0xFF; 64]).is_err());
        assert!(decode_hpack_huffman_ascii(&[0x00, 0x00]).is_err());
        let mut ctx = HpackDecoderContext::new(DEFAULT_HPACK_TABLE_SIZE);
        let duplicate_method = [0x82, 0x83];
        assert!(
            ctx.decode_block(&duplicate_method, HpackBlockKind::Request)
                .is_err()
        );

        let mut mismatch = vec![0x82, 0x84, 0x87];
        encode_literal_pair(&mut mismatch, b":authority", b"good.example").unwrap();
        encode_literal_pair(&mut mismatch, b"host", b"evil.example").unwrap();
        let mut ctx2 = HpackDecoderContext::new(DEFAULT_HPACK_TABLE_SIZE);
        assert!(
            ctx2.decode_block(&mismatch, HpackBlockKind::Request)
                .is_err()
        );
    }

    #[test]
    fn supports_rfc7541_dynamic_table_indexing_and_size_updates() {
        let mut ctx = HpackDecoderContext::new(DEFAULT_HPACK_TABLE_SIZE);
        let mut block1 = vec![0x82, 0x84, 0x87, 0x40];
        encode_hpack_int(&mut block1, 9, 7, 0x00).unwrap();
        block1.extend_from_slice(b"x-api-key");
        encode_hpack_int(&mut block1, 6, 7, 0x00).unwrap();
        block1.extend_from_slice(b"secret");
        let dec1 = ctx.decode_block(&block1, HpackBlockKind::Request).unwrap();
        assert_eq!(dec1.headers.get("x-api-key").unwrap(), "secret");

        let block2 = [0x82, 0x84, 0x87, 0xBE];
        let dec2 = ctx.decode_block(&block2, HpackBlockKind::Request).unwrap();
        assert_eq!(dec2.headers.get("x-api-key").unwrap(), "secret");
    }
}
