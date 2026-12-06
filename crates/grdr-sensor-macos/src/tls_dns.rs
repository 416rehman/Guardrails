// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_SNI_HOST_NAME: u8 = 0x00;
const MAX_TLS_RECORD_BYTES: usize = 16_384;
/// A ClientHello may span several records (large key shares); bound the reassembly.
const MAX_CLIENT_HELLO_BYTES: usize = 65_536;
const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_HANDSHAKE_HEADER_LEN: usize = 4;
const MAX_HOSTNAME_LEN: usize = 253;

const DNS_HEADER_LEN: usize = 12;
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_CNAME: u16 = 5;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_MAX_POINTER_JUMPS: usize = 16;
const DNS_MAX_LABELS: usize = 127;
const DNS_MAX_QUESTION_RECORDS: u16 = 64;
const DNS_MAX_ANSWER_RECORDS: usize = 64;

struct ByteCursor<'a> {
    slice: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TlsSniPeekResult {
    Found { sni: String },
    NeedMoreBytes,
    NotTls,
    NoSniExtension,
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsParsedPacket {
    pub tx_id: u16,
    pub is_response: bool,
    pub rcode: u8,
    pub query_name: String,
    pub query_type: u16,
    pub answer_ips: Vec<IpAddr>,
    pub cnames: Vec<String>,
    pub min_ttl_secs: u32,
}

impl<'a> ByteCursor<'a> {
    const fn new(slice: &'a [u8]) -> Self {
        Self { slice }
    }

    const fn remaining(&self) -> usize {
        self.slice.len()
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.slice.split_at_checked(len)?;
        self.slice = tail;
        Some(head)
    }

    fn read_u8(&mut self) -> Option<u8> {
        let bytes = self.take(1)?;
        bytes.first().copied()
    }

    fn read_u16_be(&mut self) -> Option<u16> {
        let bytes = self.take(2)?;
        let arr: [u8; 2] = bytes.try_into().ok()?;
        Some(u16::from_be_bytes(arr))
    }

    fn read_u24_be(&mut self) -> Option<u32> {
        let bytes = self.take(3)?;
        let b0 = u32::from(*bytes.first()?);
        let b1 = u32::from(*bytes.get(1)?);
        let b2 = u32::from(*bytes.get(2)?);
        Some((b0 << 16) | (b1 << 8) | b2)
    }
}

pub fn peek_tls_client_hello_sni(raw: &[u8]) -> TlsSniPeekResult {
    let handshake = match reassemble_client_hello(raw) {
        Ok(handshake) => handshake,
        Err(status) => return status,
    };
    let Some(hello_body) = handshake.get(TLS_HANDSHAKE_HEADER_LEN..) else {
        return TlsSniPeekResult::Malformed;
    };
    parse_client_hello_body(hello_body)
}

/// Joins the handshake fragments of consecutive TLS records until the whole
/// ClientHello message (header included) is present, borrowing when one record holds it.
fn reassemble_client_hello(raw: &[u8]) -> Result<Cow<'_, [u8]>, TlsSniPeekResult> {
    let mut rec = ByteCursor::new(raw);
    let mut joined: Option<Vec<u8>> = None;
    let mut first_body: &[u8] = &[];
    loop {
        if rec.remaining() < TLS_RECORD_HEADER_LEN {
            return Err(TlsSniPeekResult::NeedMoreBytes);
        }
        let content_type = rec.read_u8().ok_or(TlsSniPeekResult::NeedMoreBytes)?;
        let legacy_ver = rec.read_u16_be().ok_or(TlsSniPeekResult::NeedMoreBytes)?;
        let record_len = usize::from(rec.read_u16_be().ok_or(TlsSniPeekResult::NeedMoreBytes)?);
        let is_first = first_body.is_empty();
        if content_type != TLS_CONTENT_HANDSHAKE || !(0x0300..=0x0304).contains(&legacy_ver) {
            return Err(if is_first {
                TlsSniPeekResult::NotTls
            } else {
                TlsSniPeekResult::Malformed
            });
        }
        if record_len == 0 || record_len > MAX_TLS_RECORD_BYTES {
            return Err(TlsSniPeekResult::Malformed);
        }
        let body = rec
            .take(record_len)
            .ok_or(TlsSniPeekResult::NeedMoreBytes)?;
        let handshake: &[u8] = if is_first {
            first_body = body;
            body
        } else {
            let buf = joined.get_or_insert_with(|| first_body.to_vec());
            if buf.len().saturating_add(body.len()) > MAX_CLIENT_HELLO_BYTES {
                return Err(TlsSniPeekResult::Malformed);
            }
            buf.extend_from_slice(body);
            buf.as_slice()
        };
        let Some(message_len) = client_hello_message_len(handshake)? else {
            continue;
        };
        if handshake.len() < message_len {
            continue;
        }
        return Ok(match joined {
            Some(mut buf) => {
                buf.truncate(message_len);
                Cow::Owned(buf)
            }
            None => Cow::Borrowed(
                first_body
                    .get(..message_len)
                    .ok_or(TlsSniPeekResult::Malformed)?,
            ),
        });
    }
}

/// Total ClientHello message length once its 4-byte handshake header is present.
fn client_hello_message_len(handshake: &[u8]) -> Result<Option<usize>, TlsSniPeekResult> {
    let mut hs = ByteCursor::new(handshake);
    let Some(hs_type) = hs.read_u8() else {
        return Ok(None);
    };
    if hs_type != TLS_HANDSHAKE_CLIENT_HELLO {
        return Err(TlsSniPeekResult::NotTls);
    }
    let Some(hello_len) = hs.read_u24_be() else {
        return Ok(None);
    };
    let total = usize::try_from(hello_len)
        .ok()
        .and_then(|len| len.checked_add(TLS_HANDSHAKE_HEADER_LEN))
        .filter(|&total| total <= MAX_CLIENT_HELLO_BYTES)
        .ok_or(TlsSniPeekResult::Malformed)?;
    Ok(Some(total))
}

fn parse_client_hello_body(hello_body: &[u8]) -> TlsSniPeekResult {
    let mut ch = ByteCursor::new(hello_body);
    if ch.read_u16_be().is_none() || ch.take(32).is_none() {
        return TlsSniPeekResult::Malformed;
    }
    let Some(session_len) = ch.read_u8() else {
        return TlsSniPeekResult::Malformed;
    };
    if ch.take(usize::from(session_len)).is_none() {
        return TlsSniPeekResult::Malformed;
    }
    let Some(cipher_len) = ch.read_u16_be() else {
        return TlsSniPeekResult::Malformed;
    };
    if cipher_len == 0 || (cipher_len & 1) != 0 || ch.take(usize::from(cipher_len)).is_none() {
        return TlsSniPeekResult::Malformed;
    }
    let Some(comp_len) = ch.read_u8() else {
        return TlsSniPeekResult::Malformed;
    };
    if comp_len == 0 || ch.take(usize::from(comp_len)).is_none() {
        return TlsSniPeekResult::Malformed;
    }
    if ch.remaining() == 0 {
        return TlsSniPeekResult::NoSniExtension;
    }
    let Some(ext_total_len) = ch.read_u16_be() else {
        return TlsSniPeekResult::Malformed;
    };
    let Some(exts_bytes) = ch.take(usize::from(ext_total_len)) else {
        return TlsSniPeekResult::Malformed;
    };

    parse_tls_extensions_for_sni(exts_bytes)
}

fn parse_tls_extensions_for_sni(exts_bytes: &[u8]) -> TlsSniPeekResult {
    let mut exts = ByteCursor::new(exts_bytes);
    while exts.remaining() > 0 {
        let Some(ext_type) = exts.read_u16_be() else {
            return TlsSniPeekResult::Malformed;
        };
        let Some(ext_len) = exts.read_u16_be() else {
            return TlsSniPeekResult::Malformed;
        };
        let Some(ext_body) = exts.take(usize::from(ext_len)) else {
            return TlsSniPeekResult::Malformed;
        };
        if ext_type != TLS_EXT_SERVER_NAME {
            continue;
        }
        let mut sni_cur = ByteCursor::new(ext_body);
        let Some(list_len) = sni_cur.read_u16_be() else {
            return TlsSniPeekResult::Malformed;
        };
        if usize::from(list_len) != sni_cur.remaining() {
            return TlsSniPeekResult::Malformed;
        }
        while sni_cur.remaining() > 0 {
            let Some(name_type) = sni_cur.read_u8() else {
                return TlsSniPeekResult::Malformed;
            };
            let Some(name_len) = sni_cur.read_u16_be() else {
                return TlsSniPeekResult::Malformed;
            };
            let Some(name_bytes) = sni_cur.take(usize::from(name_len)) else {
                return TlsSniPeekResult::Malformed;
            };
            if name_type != TLS_SNI_HOST_NAME {
                continue;
            }
            let Ok(raw_host) = std::str::from_utf8(name_bytes) else {
                return TlsSniPeekResult::Malformed;
            };
            let clean = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
            if clean.is_empty()
                || clean.len() > MAX_HOSTNAME_LEN
                || !clean
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return TlsSniPeekResult::Malformed;
            }
            return TlsSniPeekResult::Found { sni: clean };
        }
        return TlsSniPeekResult::NoSniExtension;
    }
    TlsSniPeekResult::NoSniExtension
}

pub fn parse_dns_packet(packet: &[u8]) -> Option<DnsParsedPacket> {
    if packet.len() < DNS_HEADER_LEN {
        return None;
    }
    let tx_id = u16::from_be_bytes([*packet.first()?, *packet.get(1)?]);
    let flags = u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]);
    let qdcount = u16::from_be_bytes([*packet.get(4)?, *packet.get(5)?]);
    let ancount = u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = u8::try_from(flags & 0x000F).ok()?;

    if qdcount > DNS_MAX_QUESTION_RECORDS {
        return None;
    }

    let mut offset = DNS_HEADER_LEN;
    let mut query_name = String::new();
    let mut query_type: u16 = 0;

    for idx in 0..usize::from(qdcount) {
        let (name, next_off) = read_dns_name(packet, offset)?;
        offset = next_off;
        let qtype = read_u16_at(packet, offset)?;
        offset = offset.checked_add(2)?;
        let _qclass = read_u16_at(packet, offset)?;
        offset = offset.checked_add(2)?;
        if idx == 0 {
            query_name = name;
            query_type = qtype;
        }
    }

    let mut answer_ips = Vec::new();
    let mut cnames = Vec::new();
    let mut min_ttl_secs: Option<u32> = None;

    if is_response {
        let an_limit = usize::from(ancount).min(DNS_MAX_ANSWER_RECORDS);
        for _ in 0..an_limit {
            let (_owner, after_name) = read_dns_name(packet, offset)?;
            offset = after_name;
            let rtype = read_u16_at(packet, offset)?;
            let _rclass = read_u16_at(packet, offset.checked_add(2)?)?;
            let ttl = read_u32_at(packet, offset.checked_add(4)?)?;
            let rdlength = usize::from(read_u16_at(packet, offset.checked_add(8)?)?);
            let rdata_start = offset.checked_add(10)?;
            let rdata_end = rdata_start.checked_add(rdlength)?;
            let rdata = packet.get(rdata_start..rdata_end)?;
            offset = rdata_end;

            min_ttl_secs = Some(min_ttl_secs.map_or(ttl, |cur| cur.min(ttl)));
            match rtype {
                DNS_TYPE_A if rdlength == 4 => {
                    let arr: [u8; 4] = rdata.try_into().ok()?;
                    answer_ips.push(IpAddr::V4(Ipv4Addr::from(arr)));
                }
                DNS_TYPE_AAAA if rdlength == 16 => {
                    let arr: [u8; 16] = rdata.try_into().ok()?;
                    answer_ips.push(IpAddr::V6(Ipv6Addr::from(arr)));
                }
                DNS_TYPE_CNAME => {
                    if let Some((cname, _)) = read_dns_name(packet, rdata_start)
                        && !cname.is_empty()
                    {
                        cnames.push(cname);
                    }
                }
                _ => {}
            }
        }
    }

    Some(DnsParsedPacket {
        tx_id,
        is_response,
        rcode,
        query_name,
        query_type,
        answer_ips,
        cnames,
        min_ttl_secs: min_ttl_secs.unwrap_or(0),
    })
}

fn read_dns_name(packet: &[u8], start_offset: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut cursor = start_offset;
    let mut next_after_name: Option<usize> = None;
    let mut jumps: usize = 0;
    let mut total_len: usize = 0;
    let mut visited_ptrs = [usize::MAX; DNS_MAX_POINTER_JUMPS];

    for _ in 0..DNS_MAX_LABELS {
        let len_byte = *packet.get(cursor)?;
        let tag = len_byte & 0xC0;
        if tag == 0xC0 {
            let second = *packet.get(cursor.checked_add(1)?)?;
            let target = usize::from(u16::from(len_byte & 0x3F) << 8 | u16::from(second));
            if target >= packet.len() || target >= cursor {
                return None;
            }
            if visited_ptrs.contains(&target) {
                return None;
            }
            if jumps >= DNS_MAX_POINTER_JUMPS {
                return None;
            }
            if let Some(slot) = visited_ptrs.get_mut(jumps) {
                *slot = target;
            }
            jumps = jumps.saturating_add(1);
            if next_after_name.is_none() {
                next_after_name = cursor.checked_add(2);
            }
            cursor = target;
            continue;
        }
        if tag != 0 {
            return None;
        }
        let label_len = usize::from(len_byte);
        cursor = cursor.checked_add(1)?;
        if label_len == 0 {
            let resume = next_after_name.unwrap_or(cursor);
            let joined = labels.join(".").to_ascii_lowercase();
            return Some((joined, resume));
        }
        total_len = total_len.saturating_add(label_len).saturating_add(1);
        if total_len > MAX_HOSTNAME_LEN {
            return None;
        }
        let end = cursor.checked_add(label_len)?;
        let raw_label = packet.get(cursor..end)?;
        if raw_label.iter().any(|&b| !is_valid_dns_label_byte(b)) {
            return None;
        }
        let label = std::str::from_utf8(raw_label).ok()?.to_ascii_lowercase();
        labels.push(label);
        cursor = end;
    }
    None
}

const fn is_valid_dns_label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn read_u16_at(packet: &[u8], offset: usize) -> Option<u16> {
    let b0 = *packet.get(offset)?;
    let b1 = *packet.get(offset.checked_add(1)?)?;
    Some(u16::from_be_bytes([b0, b1]))
}

fn read_u32_at(packet: &[u8], offset: usize) -> Option<u32> {
    let b0 = *packet.get(offset)?;
    let b1 = *packet.get(offset.checked_add(1)?)?;
    let b2 = *packet.get(offset.checked_add(2)?)?;
    let b3 = *packet.get(offset.checked_add(3)?)?;
    Some(u32::from_be_bytes([b0, b1, b2, b3]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(host) = sni {
            let name_bytes = host.as_bytes();
            let list_len = u16::try_from(name_bytes.len().saturating_add(3)).unwrap();
            let ext_len = u16::try_from(name_bytes.len().saturating_add(5)).unwrap();
            exts.extend_from_slice(&TLS_EXT_SERVER_NAME.to_be_bytes());
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(TLS_SNI_HOST_NAME);
            exts.extend_from_slice(&u16::try_from(name_bytes.len()).unwrap().to_be_bytes());
            exts.extend_from_slice(name_bytes);
        }

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]);
        ch_body.extend_from_slice(&[0xAA; 32]);
        ch_body.push(0);
        ch_body.extend_from_slice(&2u16.to_be_bytes());
        ch_body.extend_from_slice(&[0x13, 0x01]);
        ch_body.push(1);
        ch_body.push(0);
        if !exts.is_empty() {
            ch_body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
            ch_body.extend_from_slice(&exts);
        }

        let mut hs = Vec::new();
        hs.push(TLS_HANDSHAKE_CLIENT_HELLO);
        let ch_len = u32::try_from(ch_body.len()).unwrap();
        hs.push(((ch_len >> 16) & 0xFF) as u8);
        hs.push(((ch_len >> 8) & 0xFF) as u8);
        hs.push((ch_len & 0xFF) as u8);
        hs.extend_from_slice(&ch_body);

        let mut rec = Vec::new();
        rec.push(TLS_CONTENT_HANDSHAKE);
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&u16::try_from(hs.len()).unwrap().to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extracts_tls_sni_and_handles_truncated_or_non_tls() {
        let hello = build_test_client_hello(Some("API.OpenAI.COM."));
        assert_eq!(
            peek_tls_client_hello_sni(&hello),
            TlsSniPeekResult::Found {
                sni: "api.openai.com".into()
            }
        );
        assert_eq!(
            peek_tls_client_hello_sni(&hello[..4]),
            TlsSniPeekResult::NeedMoreBytes
        );
        assert_eq!(
            peek_tls_client_hello_sni(&hello[..hello.len() - 1]),
            TlsSniPeekResult::NeedMoreBytes
        );
        let no_sni = build_test_client_hello(None);
        assert_eq!(
            peek_tls_client_hello_sni(&no_sni),
            TlsSniPeekResult::NoSniExtension
        );
        assert_eq!(
            peek_tls_client_hello_sni(b"GET / HTTP/1.1\r\n\r\n"),
            TlsSniPeekResult::NotTls
        );
    }

    fn split_into_two_records(single: &[u8], first_fragment: usize) -> Vec<u8> {
        let handshake = &single[5..];
        let (a, b) = handshake.split_at(first_fragment);
        let mut out = Vec::new();
        for frag in [a, b] {
            out.push(TLS_CONTENT_HANDSHAKE);
            out.extend_from_slice(&[0x03, 0x01]);
            out.extend_from_slice(&u16::try_from(frag.len()).unwrap().to_be_bytes());
            out.extend_from_slice(frag);
        }
        out
    }

    #[test]
    fn reassembles_client_hello_split_across_two_records() {
        let single = build_test_client_hello(Some("api.anthropic.com"));
        for cut in [2, 40, single.len() - 5 - 3] {
            let split = split_into_two_records(&single, cut);
            assert_eq!(
                peek_tls_client_hello_sni(&split),
                TlsSniPeekResult::Found {
                    sni: "api.anthropic.com".into()
                },
                "cut at {cut}"
            );
            assert_eq!(
                peek_tls_client_hello_sni(&split[..split.len() - 1]),
                TlsSniPeekResult::NeedMoreBytes
            );
        }

        let mut wrong_type = split_into_two_records(&single, 40);
        let second_header = 5 + 40;
        wrong_type[second_header] = 0x17;
        assert_eq!(
            peek_tls_client_hello_sni(&wrong_type),
            TlsSniPeekResult::Malformed
        );
    }

    #[test]
    fn rejects_client_hello_claiming_more_than_the_reassembly_bound() {
        let mut rec = vec![TLS_CONTENT_HANDSHAKE, 0x03, 0x01, 0x00, 0x04];
        rec.extend_from_slice(&[TLS_HANDSHAKE_CLIENT_HELLO, 0x10, 0x00, 0x00]);
        assert_eq!(peek_tls_client_hello_sni(&rec), TlsSniPeekResult::Malformed);
    }

    #[test]
    fn parses_dns_response_with_compression() {
        let pkt: Vec<u8> = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x03, b'a',
            b'p', b'i', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm',
            0x00, 0x00, 0x01, 0x00, 0x01, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x3C, 0x00, 0x04, 198, 51, 100, 7, 0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x78, 0x00, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        let parsed = parse_dns_packet(&pkt).expect("valid dns response");
        assert_eq!(parsed.tx_id, 0x1234);
        assert!(parsed.is_response);
        assert_eq!(parsed.query_name, "api.example.com");
        assert_eq!(parsed.min_ttl_secs, 60);
        assert_eq!(
            parsed.answer_ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
                IpAddr::V6("2001:db8::1".parse().unwrap()),
            ]
        );
    }

    #[test]
    fn rejects_dns_pointer_loop_and_truncated_packets() {
        let looped: Vec<u8> = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
            0x00, 0x01, 0x00, 0x01,
        ];
        assert!(parse_dns_packet(&looped).is_none());
        assert!(parse_dns_packet(&[0u8; 5]).is_none());
    }

    #[test]
    fn consumes_more_than_sixteen_questions_and_rejects_excessive_qdcount() {
        let mut pkt: Vec<u8> = vec![0x42, 0x01, 0x81, 0x80, 0x00, 20, 0x00, 0x01, 0, 0, 0, 0];
        for i in 0..20u8 {
            let label = format!("q{:02}", i);
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
            pkt.extend_from_slice(&[0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01]);
        }
        pkt.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 198, 51, 100,
            42,
        ]);
        let parsed = parse_dns_packet(&pkt).expect("parses all 20 questions cleanly");
        assert_eq!(parsed.query_name, "q00.com");
        assert_eq!(
            parsed.answer_ips,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]
        );

        let too_many_qd = vec![0x42, 0x02, 0x01, 0x00, 0x00, 65, 0x00, 0x00, 0, 0, 0, 0];
        assert!(parse_dns_packet(&too_many_qd).is_none());
    }

    #[test]
    fn rejects_crlf_slash_and_colon_in_dns_labels() {
        for bad_label in [&b"evil\r\nX-Injected"[..], b"foo/bar", b"host:8080", b"a b"] {
            let mut pkt = vec![0x42, 0x03, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0, 0, 0, 0];
            pkt.push(bad_label.len() as u8);
            pkt.extend_from_slice(bad_label);
            pkt.extend_from_slice(&[0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01]);
            assert!(
                parse_dns_packet(&pkt).is_none(),
                "expected DNS rejection for crafted label {bad_label:?}"
            );
        }
    }
}
