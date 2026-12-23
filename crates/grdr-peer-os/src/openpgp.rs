// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pure-Rust OpenPGP v4 detached Ed25519/EdDSA binary signature verification over `grdr-crypto`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{Sha256Hasher, sha512_digest, verify_ed25519_raw};

use crate::PeerError;

const TAG_SIGNATURE: u8 = 2;
const TAG_PUBLIC_KEY: u8 = 6;
const TAG_PUBLIC_SUBKEY: u8 = 14;
const PUB_ALGO_EDDSA_LEGACY: u8 = 22;
const PUB_ALGO_ED25519: u8 = 27;
const HASH_ALGO_SHA256: u8 = 8;
const HASH_ALGO_SHA512: u8 = 10;
const SIG_TYPE_BINARY: u8 = 0x00;
const ED25519_CURVE_OID: [u8; 9] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
const MAX_PACKET_COUNT: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedPacket<'a> {
    tag: u8,
    body: &'a [u8],
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedV4Signature<'a> {
    sig_type: u8,
    pub_algo: u8,
    hash_algo: u8,
    hashed_subpackets: &'a [u8],
    left16: [u8; 2],
    sig_bytes: [u8; 64],
}

/// Extract all Ed25519 32-byte verifying keys from binary or ASCII-armored OpenPGP public key packets.
pub fn extract_openpgp_ed25519_pubkeys(raw: &[u8]) -> Result<Vec<[u8; 32]>, PeerError> {
    let packet_bytes = unwrap_armor_if_present(raw)?;
    let packets = parse_openpgp_packets(&packet_bytes)?;
    let mut keys = Vec::new();
    for pkt in packets {
        if (pkt.tag == TAG_PUBLIC_KEY || pkt.tag == TAG_PUBLIC_SUBKEY)
            && let Some(key) = parse_public_key_packet(pkt.body)?
        {
            keys.push(key);
        }
    }
    if keys.is_empty() {
        return Err(PeerError::Unverifiable(
            "OpenPGP key block contains no Ed25519 public key packet".into(),
        ));
    }
    Ok(keys)
}

/// Verify a detached binary or ASCII-armored OpenPGP Ed25519 signature over `payload`.
pub fn verify_detached_openpgp(
    payload: &[u8],
    sig_raw: &[u8],
    pubkey_raw: &[u8],
) -> Result<[u8; 32], PeerError> {
    let pubkeys = extract_openpgp_ed25519_pubkeys(pubkey_raw)?;
    let sig_packet_bytes = unwrap_armor_if_present(sig_raw)?;
    let packets = parse_openpgp_packets(&sig_packet_bytes)?;
    let sig_pkt = packets
        .iter()
        .find(|p| p.tag == TAG_SIGNATURE)
        .ok_or_else(|| PeerError::Unverifiable("OpenPGP signature packet missing".into()))?;
    let parsed = parse_v4_signature_packet(sig_pkt.body)?;
    if parsed.sig_type != SIG_TYPE_BINARY {
        return Err(PeerError::Unverifiable(format!(
            "unsupported OpenPGP signature type 0x{:02x} (expected binary 0x00)",
            parsed.sig_type
        )));
    }
    let digest = compute_v4_signature_digest(payload, &parsed)?;
    let d0 = digest.first().copied().unwrap_or(0);
    let d1 = digest.get(1).copied().unwrap_or(0);
    if [d0, d1] != parsed.left16 {
        return Err(PeerError::Unverifiable(
            "OpenPGP signature digest prefix mismatch".into(),
        ));
    }
    for key in &pubkeys {
        if verify_ed25519_raw(key, &digest, &parsed.sig_bytes).is_ok() {
            return Ok(*key);
        }
    }
    Err(PeerError::Unverifiable(
        "OpenPGP Ed25519 signature did not verify against supplied public keys".into(),
    ))
}

fn unwrap_armor_if_present(raw: &[u8]) -> Result<Vec<u8>, PeerError> {
    let Ok(text) = std::str::from_utf8(raw) else {
        return Ok(raw.to_vec());
    };
    let trimmed = text.trim();
    if !trimmed.starts_with("-----BEGIN PGP ") {
        return Ok(raw.to_vec());
    }
    let mut in_body = false;
    let mut b64_lines = String::new();
    let mut crc_b64: Option<String> = None;
    let mut saw_header_gap = false;
    for line in trimmed.lines() {
        let l = line.trim();
        if !in_body {
            if l.starts_with("-----BEGIN PGP ") {
                in_body = true;
            }
            continue;
        }
        if l.starts_with("-----END PGP ") {
            break;
        }
        if !saw_header_gap {
            if l.is_empty() {
                saw_header_gap = true;
            }
            continue;
        }
        if let Some(crc) = l.strip_prefix('=') {
            crc_b64 = Some(crc.trim().to_owned());
            continue;
        }
        b64_lines.push_str(l);
    }
    let decoded = B64.decode(b64_lines.as_bytes()).map_err(|e| {
        PeerError::Unverifiable(format!("malformed OpenPGP ASCII armor base64: {e}"))
    })?;
    if let Some(crc_str) = crc_b64 {
        let crc_raw = B64
            .decode(crc_str.as_bytes())
            .map_err(|e| PeerError::Unverifiable(format!("invalid OpenPGP CRC24 base64: {e}")))?;
        let [c0, c1, c2] = crc_raw.as_slice() else {
            return Err(PeerError::Unverifiable(
                "invalid OpenPGP CRC24 checksum length".into(),
            ));
        };
        let expected_crc = (u32::from(*c0) << 16) | (u32::from(*c1) << 8) | u32::from(*c2);
        if crc24(&decoded) != expected_crc {
            return Err(PeerError::Unverifiable(
                "OpenPGP ASCII armor CRC24 mismatch".into(),
            ));
        }
    }
    Ok(decoded)
}

fn crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0x00B7_04CE;
    for &b in data {
        crc ^= u32::from(b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

fn parse_openpgp_packets(raw: &[u8]) -> Result<Vec<ParsedPacket<'_>>, PeerError> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < raw.len() {
        if out.len() >= MAX_PACKET_COUNT {
            return Err(PeerError::Unverifiable(
                "OpenPGP packet count exceeds bound".into(),
            ));
        }
        let hdr = *raw
            .get(pos)
            .ok_or_else(|| PeerError::Unverifiable("truncated OpenPGP packet header".into()))?;
        if (hdr & 0x80) == 0 {
            return Err(PeerError::Unverifiable(
                "invalid OpenPGP packet bit 7".into(),
            ));
        }
        pos = pos.saturating_add(1);
        let (tag, body_len) = if (hdr & 0x40) != 0 {
            let tag = hdr & 0x3F;
            let len = read_new_packet_len(raw, &mut pos)?;
            (tag, len)
        } else {
            let tag = (hdr >> 2) & 0x0F;
            let len_type = hdr & 0x03;
            let len = read_old_packet_len(raw, &mut pos, len_type)?;
            (tag, len)
        };
        let end = pos
            .checked_add(body_len)
            .ok_or_else(|| PeerError::Unverifiable("OpenPGP packet length overflow".into()))?;
        let body = raw
            .get(pos..end)
            .ok_or_else(|| PeerError::Unverifiable("truncated OpenPGP packet body".into()))?;
        out.push(ParsedPacket { tag, body });
        pos = end;
    }
    Ok(out)
}

fn read_new_packet_len(raw: &[u8], pos: &mut usize) -> Result<usize, PeerError> {
    let b0 = *raw
        .get(*pos)
        .ok_or_else(|| PeerError::Unverifiable("truncated OpenPGP new packet length".into()))?;
    *pos = pos.saturating_add(1);
    if b0 < 192 {
        return Ok(usize::from(b0));
    }
    if b0 < 224 {
        let b1 = *raw
            .get(*pos)
            .ok_or_else(|| PeerError::Unverifiable("truncated 2-byte OpenPGP length".into()))?;
        *pos = pos.saturating_add(1);
        return Ok(((usize::from(b0.saturating_sub(192))) << 8)
            .saturating_add(usize::from(b1))
            .saturating_add(192));
    }
    if b0 == 255 {
        let slice = raw
            .get(*pos..pos.saturating_add(4))
            .ok_or_else(|| PeerError::Unverifiable("truncated 5-byte OpenPGP length".into()))?;
        *pos = pos.saturating_add(4);
        let arr: [u8; 4] = slice
            .try_into()
            .map_err(|_| PeerError::Unverifiable("invalid 4-byte OpenPGP length".into()))?;
        return usize::try_from(u32::from_be_bytes(arr))
            .map_err(|_| PeerError::Unverifiable("OpenPGP length exceeds usize".into()));
    }
    Err(PeerError::Unverifiable(
        "partial OpenPGP body lengths are unsupported".into(),
    ))
}

fn read_old_packet_len(raw: &[u8], pos: &mut usize, len_type: u8) -> Result<usize, PeerError> {
    match len_type {
        0 => {
            let b0 = *raw
                .get(*pos)
                .ok_or_else(|| PeerError::Unverifiable("truncated old OpenPGP length".into()))?;
            *pos = pos.saturating_add(1);
            Ok(usize::from(b0))
        }
        1 => {
            let slice = raw
                .get(*pos..pos.saturating_add(2))
                .ok_or_else(|| PeerError::Unverifiable("truncated old 2-byte length".into()))?;
            *pos = pos.saturating_add(2);
            let arr: [u8; 2] = slice
                .try_into()
                .map_err(|_| PeerError::Unverifiable("invalid old 2-byte length".into()))?;
            Ok(usize::from(u16::from_be_bytes(arr)))
        }
        2 => {
            let slice = raw
                .get(*pos..pos.saturating_add(4))
                .ok_or_else(|| PeerError::Unverifiable("truncated old 4-byte length".into()))?;
            *pos = pos.saturating_add(4);
            let arr: [u8; 4] = slice
                .try_into()
                .map_err(|_| PeerError::Unverifiable("invalid old 4-byte length".into()))?;
            usize::try_from(u32::from_be_bytes(arr))
                .map_err(|_| PeerError::Unverifiable("OpenPGP length exceeds usize".into()))
        }
        _ => Ok(raw.len().saturating_sub(*pos)),
    }
}

fn parse_public_key_packet(body: &[u8]) -> Result<Option<[u8; 32]>, PeerError> {
    let version = *body
        .first()
        .ok_or_else(|| PeerError::Unverifiable("empty OpenPGP public key packet".into()))?;
    if version != 4 {
        return Ok(None);
    }
    let algo = *body
        .get(5)
        .ok_or_else(|| PeerError::Unverifiable("truncated OpenPGP public key algorithm".into()))?;
    let mut pos = 6usize;
    if algo == PUB_ALGO_ED25519 {
        let key_slice = body
            .get(pos..pos.saturating_add(32))
            .ok_or_else(|| PeerError::Unverifiable("truncated RFC 9580 Ed25519 pubkey".into()))?;
        let key: [u8; 32] = key_slice
            .try_into()
            .map_err(|_| PeerError::Unverifiable("invalid Ed25519 pubkey len".into()))?;
        return Ok(Some(key));
    }
    if algo != PUB_ALGO_EDDSA_LEGACY {
        return Ok(None);
    }
    let oid_len = usize::from(
        *body
            .get(pos)
            .ok_or_else(|| PeerError::Unverifiable("truncated OpenPGP curve OID".into()))?,
    );
    pos = pos.saturating_add(1);
    let oid = body
        .get(pos..pos.saturating_add(oid_len))
        .ok_or_else(|| PeerError::Unverifiable("truncated OpenPGP curve OID bytes".into()))?;
    if oid != ED25519_CURVE_OID {
        return Ok(None);
    }
    pos = pos.saturating_add(oid_len);
    let mpi = read_mpi_bytes(body, &mut pos)?;
    if mpi.len() == 33 && mpi.first() == Some(&0x40) {
        let key: [u8; 32] = mpi
            .get(1..33)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| PeerError::Unverifiable("invalid EdDSA MPI point".into()))?;
        return Ok(Some(key));
    }
    if mpi.len() == 32 {
        let key: [u8; 32] = mpi
            .try_into()
            .map_err(|_| PeerError::Unverifiable("invalid EdDSA MPI point".into()))?;
        return Ok(Some(key));
    }
    Err(PeerError::Unverifiable(
        "unexpected OpenPGP EdDSA public key point encoding".into(),
    ))
}

fn parse_v4_signature_packet(body: &[u8]) -> Result<ParsedV4Signature<'_>, PeerError> {
    let version = *body
        .first()
        .ok_or_else(|| PeerError::Unverifiable("empty OpenPGP signature packet".into()))?;
    if version != 4 {
        return Err(PeerError::Unverifiable(format!(
            "unsupported OpenPGP signature version {version}"
        )));
    }
    let sig_type = *body
        .get(1)
        .ok_or_else(|| PeerError::Unverifiable("truncated v4 sig".into()))?;
    let pub_algo = *body
        .get(2)
        .ok_or_else(|| PeerError::Unverifiable("truncated v4 sig".into()))?;
    let hash_algo = *body
        .get(3)
        .ok_or_else(|| PeerError::Unverifiable("truncated v4 sig".into()))?;
    if pub_algo != PUB_ALGO_EDDSA_LEGACY && pub_algo != PUB_ALGO_ED25519 {
        return Err(PeerError::Unverifiable(format!(
            "unsupported OpenPGP signature algorithm {pub_algo}"
        )));
    }
    let hashed_len_arr: [u8; 2] = body
        .get(4..6)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| PeerError::Unverifiable("truncated hashed subpacket length".into()))?;
    let hashed_len = usize::from(u16::from_be_bytes(hashed_len_arr));
    let hashed_start = 6usize;
    let hashed_end = hashed_start.saturating_add(hashed_len);
    let hashed_subpackets = body
        .get(hashed_start..hashed_end)
        .ok_or_else(|| PeerError::Unverifiable("truncated OpenPGP hashed subpackets".into()))?;

    let unhashed_len_arr: [u8; 2] = body
        .get(hashed_end..hashed_end.saturating_add(2))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| PeerError::Unverifiable("truncated unhashed subpacket length".into()))?;
    let unhashed_len = usize::from(u16::from_be_bytes(unhashed_len_arr));
    let left_pos = hashed_end.saturating_add(2).saturating_add(unhashed_len);
    let left16: [u8; 2] = body
        .get(left_pos..left_pos.saturating_add(2))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| PeerError::Unverifiable("truncated OpenPGP left16 digest".into()))?;
    let mut pos = left_pos.saturating_add(2);

    let mut sig_bytes = [0u8; 64];
    if pub_algo == PUB_ALGO_ED25519 {
        let raw_sig = body
            .get(pos..pos.saturating_add(64))
            .ok_or_else(|| PeerError::Unverifiable("truncated RFC 9580 Ed25519 sig".into()))?;
        sig_bytes.copy_from_slice(raw_sig);
    } else {
        let r = read_mpi_bytes(body, &mut pos)?;
        let s = read_mpi_bytes(body, &mut pos)?;
        if r.len() > 32 || s.len() > 32 {
            return Err(PeerError::Unverifiable(
                "OpenPGP EdDSA MPI scalar exceeds 32 bytes".into(),
            ));
        }
        if let Some(rd) = sig_bytes.get_mut(32usize.saturating_sub(r.len())..32) {
            rd.copy_from_slice(r);
        }
        if let Some(sd) = sig_bytes.get_mut(64usize.saturating_sub(s.len())..64) {
            sd.copy_from_slice(s);
        }
    }
    Ok(ParsedV4Signature {
        sig_type,
        pub_algo,
        hash_algo,
        hashed_subpackets,
        left16,
        sig_bytes,
    })
}

fn read_mpi_bytes<'a>(body: &'a [u8], pos: &mut usize) -> Result<&'a [u8], PeerError> {
    let hdr: [u8; 2] = body
        .get(*pos..pos.saturating_add(2))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| PeerError::Unverifiable("truncated OpenPGP MPI header".into()))?;
    *pos = pos.saturating_add(2);
    let bit_len = usize::from(u16::from_be_bytes(hdr));
    let byte_len = bit_len.div_ceil(8);
    let end = pos.saturating_add(byte_len);
    let slice = body
        .get(*pos..end)
        .ok_or_else(|| PeerError::Unverifiable("truncated OpenPGP MPI payload".into()))?;
    *pos = end;
    Ok(slice)
}

fn compute_v4_signature_digest(
    payload: &[u8],
    sig: &ParsedV4Signature<'_>,
) -> Result<Vec<u8>, PeerError> {
    let header_len_u16 = u16::try_from(sig.hashed_subpackets.len())
        .map_err(|_| PeerError::Unverifiable("hashed subpackets exceed 64 KiB".into()))?;
    let total_hashed = u32::try_from(6usize.saturating_add(sig.hashed_subpackets.len()))
        .map_err(|_| PeerError::Unverifiable("OpenPGP header length overflow".into()))?;

    let mut trailer = Vec::with_capacity(sig.hashed_subpackets.len().saturating_add(12));
    trailer.push(4);
    trailer.push(sig.sig_type);
    trailer.push(sig.pub_algo);
    trailer.push(sig.hash_algo);
    trailer.extend_from_slice(&header_len_u16.to_be_bytes());
    trailer.extend_from_slice(sig.hashed_subpackets);
    trailer.push(4);
    trailer.push(0xFF);
    trailer.extend_from_slice(&total_hashed.to_be_bytes());

    let mut combined = Vec::with_capacity(payload.len().saturating_add(trailer.len()));
    combined.extend_from_slice(payload);
    combined.extend_from_slice(&trailer);

    match sig.hash_algo {
        HASH_ALGO_SHA256 => {
            let mut hasher = Sha256Hasher::new();
            hasher.update(payload);
            hasher.update(&trailer);
            Ok(hasher.finalize_digest().to_vec())
        }
        HASH_ALGO_SHA512 => Ok(sha512_digest(&combined).to_vec()),
        other => Err(PeerError::Unverifiable(format!(
            "unsupported OpenPGP hash algorithm {other} (expected SHA-256 or SHA-512)"
        ))),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use grdr_crypto::SigningKeypair;

    fn build_new_packet(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xC0 | (tag & 0x3F)];
        if body.len() < 192 {
            out.push(body.len() as u8);
        } else {
            let len = body.len() as u32;
            out.push(255);
            out.extend_from_slice(&len.to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    pub(crate) fn build_v4_pubkey_packet(kp: &SigningKeypair) -> Vec<u8> {
        let mut body = vec![4, 0x67, 0x00, 0x00, 0x00, PUB_ALGO_EDDSA_LEGACY];
        body.push(ED25519_CURVE_OID.len() as u8);
        body.extend_from_slice(&ED25519_CURVE_OID);
        let pub_bytes = kp.public_key_bytes();
        let bit_len: u16 = 263;
        body.extend_from_slice(&bit_len.to_be_bytes());
        body.push(0x40);
        body.extend_from_slice(&pub_bytes);
        build_new_packet(TAG_PUBLIC_KEY, &body)
    }

    pub(crate) fn build_v4_detached_sig_packet(kp: &SigningKeypair, payload: &[u8]) -> Vec<u8> {
        let subpackets = [2u8, 2, 0x67, 0x00, 0x00, 0x00];
        let parsed = ParsedV4Signature {
            sig_type: SIG_TYPE_BINARY,
            pub_algo: PUB_ALGO_EDDSA_LEGACY,
            hash_algo: HASH_ALGO_SHA512,
            hashed_subpackets: &subpackets,
            left16: [0, 0],
            sig_bytes: [0u8; 64],
        };
        let digest = compute_v4_signature_digest(payload, &parsed).unwrap();
        let sig = kp.sign_ed25519_raw(&digest);

        let mut body = vec![4, SIG_TYPE_BINARY, PUB_ALGO_EDDSA_LEGACY, HASH_ALGO_SHA512];
        body.extend_from_slice(&(subpackets.len() as u16).to_be_bytes());
        body.extend_from_slice(&subpackets);
        body.extend_from_slice(&0u16.to_be_bytes());
        body.push(digest[0]);
        body.push(digest[1]);
        for part in [&sig[..32], &sig[32..64]] {
            let trimmed_start = part.iter().position(|&b| b != 0).unwrap_or(part.len());
            let trimmed = &part[trimmed_start..];
            let bits: u16 = if trimmed.is_empty() {
                0
            } else {
                let top_bits = 8usize.saturating_sub(trimmed[0].leading_zeros() as usize);
                let total_bits = trimmed
                    .len()
                    .saturating_sub(1)
                    .saturating_mul(8)
                    .saturating_add(top_bits);
                u16::try_from(total_bits).unwrap_or(u16::MAX)
            };
            body.extend_from_slice(&bits.to_be_bytes());
            body.extend_from_slice(trimmed);
        }
        build_new_packet(TAG_SIGNATURE, &body)
    }

    #[test]
    fn verifies_detached_ed25519_openpgp_and_rejects_tamper() {
        let kp = SigningKeypair::generate().unwrap();
        let pub_pkt = build_v4_pubkey_packet(&kp);
        let payload = b"guardrails-release-binary-v1";
        let sig_pkt = build_v4_detached_sig_packet(&kp, payload);

        let verified_key = verify_detached_openpgp(payload, &sig_pkt, &pub_pkt).unwrap();
        assert_eq!(verified_key, kp.public_key_bytes());

        // Wrap in ASCII armor with valid CRC24.
        let crc = crc24(&sig_pkt);
        let crc_bytes = [(crc >> 16) as u8, (crc >> 8) as u8, crc as u8];
        let armor = format!(
            "-----BEGIN PGP SIGNATURE-----\n\n{}\n={}\n-----END PGP SIGNATURE-----\n",
            B64.encode(&sig_pkt),
            B64.encode(crc_bytes)
        );
        verify_detached_openpgp(payload, armor.as_bytes(), &pub_pkt).unwrap();

        let mut tampered = payload.to_vec();
        tampered[0] ^= 1;
        assert!(verify_detached_openpgp(&tampered, armor.as_bytes(), &pub_pkt).is_err());

        let other_kp = SigningKeypair::generate().unwrap();
        let other_pub = build_v4_pubkey_packet(&other_kp);
        assert!(verify_detached_openpgp(payload, &sig_pkt, &other_pub).is_err());
    }
}
