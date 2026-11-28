// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::OnceLock;

use crate::SensorError;

const MAX_HPACK_DYNAMIC_TABLE_SIZE: usize = 4096;
const MAX_HPACK_HEADERS: usize = 256;
const MAX_HPACK_STR_BYTES: usize = 16_384;
const HUFFMAN_EOS_CODE: u32 = 0x3fff_ffff;
const HUFFMAN_EOS_LEN: u8 = 30;

static STATIC_TABLE: &[(&str, &str)] = &[
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

#[rustfmt::skip]
const HUFFMAN_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7,
    0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec,
    0xfffffed, 0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3,
    0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb,
    0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa,
    0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
    0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc,
    0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62,
    0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a,
    0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72,
    0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22,
    0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26,
    0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a, 0x7,
    0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78,
    0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc,
    0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9,
    0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf,
    0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef,
    0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde,
    0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec,
    0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef,
    0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1,
    0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec,
    0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed,
    0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
    0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5,
    0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4,
    0x3ffffeb, 0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea,
    0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

#[rustfmt::skip]
const HUFFMAN_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

#[derive(Debug, Clone, Copy, Default)]
struct HuffNode {
    children: [u16; 2],
    symbol: Option<u16>,
}

#[derive(Debug)]
pub struct HpackDecoder {
    dynamic: VecDeque<(String, String)>,
    dynamic_bytes: usize,
    dynamic_max_bytes: usize,
}

impl Default for HpackDecoder {
    fn default() -> Self {
        Self {
            dynamic: VecDeque::new(),
            dynamic_bytes: 0,
            dynamic_max_bytes: MAX_HPACK_DYNAMIC_TABLE_SIZE,
        }
    }
}

impl HpackDecoder {
    pub fn decode_block(&mut self, block: &[u8]) -> Result<Vec<(String, String)>, SensorError> {
        let mut headers = Vec::new();
        let mut pos = 0usize;
        let mut allow_table_resize = true;
        while let Some(&first) = block.get(pos) {
            if headers.len() >= MAX_HPACK_HEADERS {
                return Err(SensorError::CriNormalize {
                    detail: format!("HPACK header block exceeds {MAX_HPACK_HEADERS} header cap"),
                });
            }
            if (first & 0x80) != 0 {
                allow_table_resize = false;
                let (idx, next) = decode_hpack_int(block, pos, 7)?;
                pos = next;
                headers.push(self.lookup_indexed(idx)?);
                continue;
            }
            if (first & 0x40) != 0 {
                allow_table_resize = false;
                let ((name, value), next) = self.decode_literal(block, pos, 6)?;
                pos = next;
                self.insert_dynamic(name.clone(), value.clone());
                headers.push((name, value));
                continue;
            }
            if (first & 0x20) != 0 {
                if !allow_table_resize {
                    return Err(SensorError::CriNormalize {
                        detail: "HPACK dynamic table size update after headers disallowed".into(),
                    });
                }
                let (new_max, next) = decode_hpack_int(block, pos, 5)?;
                pos = next;
                self.resize_dynamic(new_max)?;
                continue;
            }
            allow_table_resize = false;
            let ((name, value), next) = self.decode_literal(block, pos, 4)?;
            pos = next;
            headers.push((name, value));
        }
        Ok(headers)
    }

    fn decode_literal(
        &self,
        block: &[u8],
        pos: usize,
        prefix_bits: u8,
    ) -> Result<((String, String), usize), SensorError> {
        let (name_idx, mut cur) = decode_hpack_int(block, pos, prefix_bits)?;
        let name = if name_idx == 0 {
            let (s, next) = decode_hpack_string(block, cur)?;
            cur = next;
            s
        } else {
            self.lookup_indexed(name_idx)?.0
        };
        let (value, next) = decode_hpack_string(block, cur)?;
        Ok(((name, value), next))
    }

    fn lookup_indexed(&self, idx: usize) -> Result<(String, String), SensorError> {
        if idx == 0 {
            return Err(SensorError::CriNormalize {
                detail: "HPACK index 0 is invalid".into(),
            });
        }
        if let Some(pair) = STATIC_TABLE.get(idx.saturating_sub(1)) {
            return Ok((pair.0.to_string(), pair.1.to_string()));
        }
        let dyn_idx = idx.saturating_sub(STATIC_TABLE.len().saturating_add(1));
        self.dynamic
            .get(dyn_idx)
            .cloned()
            .ok_or_else(|| SensorError::CriNormalize {
                detail: format!("HPACK index {idx} out of table bounds"),
            })
    }

    fn insert_dynamic(&mut self, name: String, value: String) {
        let entry_size = name.len().saturating_add(value.len()).saturating_add(32);
        if entry_size > self.dynamic_max_bytes {
            self.dynamic.clear();
            self.dynamic_bytes = 0;
            return;
        }
        while self.dynamic_bytes.saturating_add(entry_size) > self.dynamic_max_bytes {
            let Some((old_name, old_val)) = self.dynamic.pop_back() else {
                break;
            };
            let old_size = old_name
                .len()
                .saturating_add(old_val.len())
                .saturating_add(32);
            self.dynamic_bytes = self.dynamic_bytes.saturating_sub(old_size);
        }
        self.dynamic.push_front((name, value));
        self.dynamic_bytes = self.dynamic_bytes.saturating_add(entry_size);
    }

    fn resize_dynamic(&mut self, new_max: usize) -> Result<(), SensorError> {
        if new_max > MAX_HPACK_DYNAMIC_TABLE_SIZE {
            return Err(SensorError::CriNormalize {
                detail: format!(
                    "HPACK dynamic table size {new_max} exceeds {MAX_HPACK_DYNAMIC_TABLE_SIZE}"
                ),
            });
        }
        self.dynamic_max_bytes = new_max;
        while self.dynamic_bytes > self.dynamic_max_bytes {
            let Some((old_name, old_val)) = self.dynamic.pop_back() else {
                break;
            };
            let old_size = old_name
                .len()
                .saturating_add(old_val.len())
                .saturating_add(32);
            self.dynamic_bytes = self.dynamic_bytes.saturating_sub(old_size);
        }
        Ok(())
    }
}

fn huffman_trie() -> &'static [HuffNode] {
    static TRIE: OnceLock<Vec<HuffNode>> = OnceLock::new();
    TRIE.get_or_init(build_huffman_trie)
}

fn build_huffman_trie() -> Vec<HuffNode> {
    let mut nodes = vec![HuffNode::default()];
    for sym in 0u16..=255 {
        let idx = usize::from(sym);
        let code = HUFFMAN_CODES.get(idx).copied().unwrap_or(0);
        let len = HUFFMAN_LENGTHS.get(idx).copied().unwrap_or(1);
        insert_huffman_symbol(&mut nodes, code, len, sym);
    }
    insert_huffman_symbol(&mut nodes, HUFFMAN_EOS_CODE, HUFFMAN_EOS_LEN, 256);
    nodes
}

fn insert_huffman_symbol(nodes: &mut Vec<HuffNode>, code: u32, len: u8, sym: u16) {
    let mut cur = 0usize;
    let mut bit_idx = len;
    while bit_idx > 0 {
        bit_idx = bit_idx.saturating_sub(1);
        let bit = usize::try_from((code >> bit_idx) & 1).unwrap_or(0);
        let next_idx = nodes
            .get(cur)
            .and_then(|n| n.children.get(bit).copied())
            .unwrap_or(0);
        if next_idx == 0 {
            let created = u16::try_from(nodes.len()).unwrap_or(u16::MAX);
            nodes.push(HuffNode::default());
            if let Some(node) = nodes.get_mut(cur)
                && let Some(slot) = node.children.get_mut(bit)
            {
                *slot = created;
            }
            cur = usize::from(created);
        } else {
            cur = usize::from(next_idx);
        }
    }
    if let Some(leaf) = nodes.get_mut(cur) {
        leaf.symbol = Some(sym);
    }
}

fn decode_hpack_int(
    src: &[u8],
    start: usize,
    prefix_bits: u8,
) -> Result<(usize, usize), SensorError> {
    let first = *src.get(start).ok_or_else(|| SensorError::CriNormalize {
        detail: "HPACK integer truncated".into(),
    })?;
    let mask = if prefix_bits >= 8 {
        0xffu8
    } else {
        (1u8 << prefix_bits).saturating_sub(1)
    };
    let mut value = usize::from(first & mask);
    let mut pos = start.saturating_add(1);
    if value < usize::from(mask) {
        return Ok((value, pos));
    }
    let mut shift = 0u32;
    for _ in 0..5 {
        let byte = *src.get(pos).ok_or_else(|| SensorError::CriNormalize {
            detail: "HPACK multi-byte integer truncated".into(),
        })?;
        pos = pos.saturating_add(1);
        let add = usize::from(byte & 0x7f).checked_shl(shift).ok_or_else(|| {
            SensorError::CriNormalize {
                detail: "HPACK integer shift overflow".into(),
            }
        })?;
        value = value
            .checked_add(add)
            .ok_or_else(|| SensorError::CriNormalize {
                detail: "HPACK integer overflow".into(),
            })?;
        if (byte & 0x80) == 0 {
            return Ok((value, pos));
        }
        shift = shift.saturating_add(7);
    }
    Err(SensorError::CriNormalize {
        detail: "HPACK integer exceeded 5 continuation octets".into(),
    })
}

fn decode_hpack_string(src: &[u8], start: usize) -> Result<(String, usize), SensorError> {
    let first = *src.get(start).ok_or_else(|| SensorError::CriNormalize {
        detail: "HPACK string header truncated".into(),
    })?;
    let huffman = (first & 0x80) != 0;
    let (byte_len, off) = decode_hpack_int(src, start, 7)?;
    if byte_len > MAX_HPACK_STR_BYTES {
        return Err(SensorError::CriNormalize {
            detail: format!("HPACK string length {byte_len} exceeds {MAX_HPACK_STR_BYTES}"),
        });
    }
    let end = off
        .checked_add(byte_len)
        .ok_or_else(|| SensorError::CriNormalize {
            detail: "HPACK string slice overflow".into(),
        })?;
    let raw = src.get(off..end).ok_or_else(|| SensorError::CriNormalize {
        detail: "HPACK string octets truncated".into(),
    })?;
    let decoded = if huffman {
        decode_huffman_bytes(raw)?
    } else {
        raw.to_vec()
    };
    let text = String::from_utf8(decoded).map_err(|err| SensorError::CriNormalize {
        detail: format!("HPACK string not valid UTF-8: {err}"),
    })?;
    Ok((text, end))
}

pub(crate) fn decode_huffman_bytes(raw: &[u8]) -> Result<Vec<u8>, SensorError> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(raw.len().saturating_mul(2));
    let mut node_idx = 0usize;
    let mut bits_in_prefix = 0u8;
    let mut pad_ones = true;

    for &byte in raw {
        for shift in (0u8..8).rev() {
            let bit = usize::from((byte >> shift) & 1);
            bits_in_prefix = bits_in_prefix.saturating_add(1);
            pad_ones = pad_ones && bit == 1;
            let next = trie
                .get(node_idx)
                .and_then(|n| n.children.get(bit).copied())
                .unwrap_or(0);
            if next == 0 {
                return Err(SensorError::CriNormalize {
                    detail: "invalid HPACK Huffman prefix".into(),
                });
            }
            node_idx = usize::from(next);
            if let Some(sym) = trie.get(node_idx).and_then(|n| n.symbol) {
                if sym >= 256 {
                    return Err(SensorError::CriNormalize {
                        detail: "unexpected HPACK Huffman EOS symbol".into(),
                    });
                }
                if out.len() >= MAX_HPACK_STR_BYTES {
                    return Err(SensorError::CriNormalize {
                        detail: "HPACK Huffman decoded string exceeds cap".into(),
                    });
                }
                out.push(sym as u8);
                node_idx = 0;
                bits_in_prefix = 0;
                pad_ones = true;
            }
        }
    }

    if bits_in_prefix > 7 || (bits_in_prefix > 0 && !pad_ones) {
        return Err(SensorError::CriNormalize {
            detail: "invalid HPACK Huffman trailing padding".into(),
        });
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) fn encode_huffman_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u64;
    let mut bits = 0u8;
    for &b in input {
        let idx = usize::from(b);
        let code = u64::from(HUFFMAN_CODES.get(idx).copied().unwrap_or(0));
        let len = HUFFMAN_LENGTHS.get(idx).copied().unwrap_or(8);
        acc = (acc << len) | code;
        bits = bits.saturating_add(len);
        while bits >= 8 {
            bits = bits.saturating_sub(8);
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 {
        let pad = 8u8.saturating_sub(bits);
        let last = ((acc << pad) | ((1u64 << pad).saturating_sub(1))) & 0xff;
        out.push(last as u8);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huffman_kraft_sum_and_rfc7541_vectors_hold() {
        let mut kraft = 0u64;
        for &len in &HUFFMAN_LENGTHS {
            kraft = kraft.saturating_add(1u64 << (30u8.saturating_sub(len)));
        }
        kraft = kraft.saturating_add(1u64 << (30u8.saturating_sub(HUFFMAN_EOS_LEN)));
        assert_eq!(kraft, 1u64 << 30);

        let www = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(decode_huffman_bytes(&www).unwrap(), b"www.example.com");
        assert_eq!(encode_huffman_bytes(b"www.example.com"), www);

        let no_cache = [0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf];
        assert_eq!(decode_huffman_bytes(&no_cache).unwrap(), b"no-cache");

        assert!(decode_huffman_bytes(&[0x00]).is_err());
        assert!(decode_huffman_bytes(&[0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn hpack_decodes_static_literal_dynamic_and_huffman_headers() {
        let mut dec = HpackDecoder::default();
        let huff_gs = encode_huffman_bytes(b"grpc-status");
        let huff_seven = encode_huffman_bytes(b"7");
        let mut block = Vec::new();
        block.push(0x88);
        block.push(0x40);
        block.push(0x80 | (huff_gs.len() as u8));
        block.extend_from_slice(&huff_gs);
        block.push(0x80 | (huff_seven.len() as u8));
        block.extend_from_slice(&huff_seven);

        let headers = dec.decode_block(&block).unwrap();
        assert_eq!(
            headers,
            vec![
                (":status".into(), "200".into()),
                ("grpc-status".into(), "7".into()),
            ]
        );
        let dyn_only = dec.decode_block(&[0xbe]).unwrap();
        assert_eq!(dyn_only, vec![("grpc-status".into(), "7".into())]);
    }
}
