// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, RSA_PKCS1_2048_8192_SHA256,
    RSA_PSS_2048_8192_SHA256, RsaPublicKeyComponents, UnparsedPublicKey,
};

use crate::CryptoError;

const MIN_RSA_MODULUS_BYTES: usize = 256;
const MAX_RSA_MODULUS_BYTES: usize = 1024;
const MAX_RSA_EXPONENT_BYTES: usize = 8;
const ECDSA_P256_SCALAR_BYTES: usize = 32;
const ECDSA_P256_FIXED_SIG_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdsaCurve {
    P256,
    P384,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaPadding {
    Pkcs1,
    Pss,
}

pub fn validate_ecdsa_public_key(curve: EcdsaCurve, public_key: &[u8]) -> Result<(), CryptoError> {
    let algorithm = match curve {
        EcdsaCurve::P256 => &ECDSA_P256_SHA256_FIXED,
        EcdsaCurve::P384 => &ECDSA_P384_SHA384_FIXED,
    };
    UnparsedPublicKey::new(algorithm, public_key)
        .parse()
        .map(|_| ())
        .map_err(|_| CryptoError::InvalidKey("invalid ECDSA public key".into()))
}

pub fn validate_rsa_public_key(n: &[u8], e: &[u8]) -> Result<(), CryptoError> {
    if !(MIN_RSA_MODULUS_BYTES..=MAX_RSA_MODULUS_BYTES).contains(&n.len()) {
        return Err(CryptoError::InvalidKey(
            "RSA modulus length out of range".into(),
        ));
    }
    let Some(&msb) = n.first() else {
        return Err(CryptoError::InvalidKey("RSA modulus is empty".into()));
    };
    if msb == 0 || (n.len() == MIN_RSA_MODULUS_BYTES && msb < 0x80) {
        return Err(CryptoError::InvalidKey(
            "RSA modulus must have non-zero MSB and >= 2048 bits".into(),
        ));
    }
    if n.last().is_none_or(|b| (b & 1) == 0) {
        return Err(CryptoError::InvalidKey("RSA modulus must be odd".into()));
    }
    if !(1..=MAX_RSA_EXPONENT_BYTES).contains(&e.len()) {
        return Err(CryptoError::InvalidKey(
            "RSA public exponent length out of range".into(),
        ));
    }
    if e.first().copied().unwrap_or(0) == 0 || e.last().is_none_or(|b| (b & 1) == 0) {
        return Err(CryptoError::InvalidKey(
            "RSA public exponent must be canonical and odd".into(),
        ));
    }
    if e.len() == 1 && e.first().is_none_or(|b| *b < 3) {
        return Err(CryptoError::InvalidKey(
            "RSA public exponent must be at least 3".into(),
        ));
    }
    Ok(())
}

pub fn verify_ecdsa_jws(
    curve: EcdsaCurve,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let algorithm = match curve {
        EcdsaCurve::P256 => &ECDSA_P256_SHA256_FIXED,
        EcdsaCurve::P384 => &ECDSA_P384_SHA384_FIXED,
    };
    UnparsedPublicKey::new(algorithm, public_key)
        .verify(message, signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

pub fn verify_rsa_sha256(
    padding: RsaPadding,
    n: &[u8],
    e: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let algorithm = match padding {
        RsaPadding::Pkcs1 => &RSA_PKCS1_2048_8192_SHA256,
        RsaPadding::Pss => &RSA_PSS_2048_8192_SHA256,
    };
    RsaPublicKeyComponents { n, e }
        .verify(algorithm, message, signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

/// Normalize an ASN.1 DER ECDSA P-256 signature into fixed 64-byte IEEE P1363 `r || s`.
pub fn der_ecdsa_sig_to_fixed_rs(
    der: &[u8],
) -> Result<[u8; ECDSA_P256_FIXED_SIG_BYTES], CryptoError> {
    if der.first().copied() != Some(0x30) {
        return Err(CryptoError::InvalidSignature(
            "expected ASN.1 SEQUENCE tag for ECDSA signature".into(),
        ));
    }
    let (seq_len, body_start) = parse_der_length(der, 1)?;
    let seq_end = body_start
        .checked_add(seq_len)
        .ok_or_else(|| CryptoError::InvalidSignature("ASN.1 sequence length overflow".into()))?;
    if seq_end != der.len() {
        return Err(CryptoError::InvalidSignature(
            "ECDSA signature contains trailing bytes".into(),
        ));
    }
    let (r, next_pos) = parse_der_p256_integer(der, body_start)?;
    let (s, end_pos) = parse_der_p256_integer(der, next_pos)?;
    if end_pos != seq_end {
        return Err(CryptoError::InvalidSignature(
            "ECDSA ASN.1 sequence has unexpected trailing fields".into(),
        ));
    }
    let mut out = [0u8; ECDSA_P256_FIXED_SIG_BYTES];
    let (r_dst, s_dst) = out.split_at_mut(ECDSA_P256_SCALAR_BYTES);
    r_dst.copy_from_slice(&r);
    s_dst.copy_from_slice(&s);
    Ok(out)
}

fn parse_der_length(bytes: &[u8], offset: usize) -> Result<(usize, usize), CryptoError> {
    let first = *bytes
        .get(offset)
        .ok_or_else(|| CryptoError::InvalidSignature("truncated ASN.1 length".into()))?;
    let next = offset
        .checked_add(1)
        .ok_or_else(|| CryptoError::InvalidSignature("ASN.1 offset overflow".into()))?;
    if (first & 0x80) == 0 {
        return Ok((usize::from(first), next));
    }
    let num_bytes = usize::from(first & 0x7f);
    if num_bytes == 0 || num_bytes > 2 {
        return Err(CryptoError::InvalidSignature(
            "unsupported ASN.1 multi-byte length".into(),
        ));
    }
    let end = next
        .checked_add(num_bytes)
        .ok_or_else(|| CryptoError::InvalidSignature("ASN.1 length offset overflow".into()))?;
    let slice = bytes
        .get(next..end)
        .ok_or_else(|| CryptoError::InvalidSignature("truncated ASN.1 length bytes".into()))?;
    let mut len: usize = 0;
    for &b in slice {
        len = (len << 8) | usize::from(b);
    }
    let min_len = if num_bytes == 1 { 0x80 } else { 0x100 };
    if len < min_len {
        return Err(CryptoError::InvalidSignature(
            "non-canonical ASN.1 long length".into(),
        ));
    }
    Ok((len, end))
}

fn parse_der_p256_integer(
    bytes: &[u8],
    offset: usize,
) -> Result<([u8; ECDSA_P256_SCALAR_BYTES], usize), CryptoError> {
    if bytes.get(offset).copied() != Some(0x02) {
        return Err(CryptoError::InvalidSignature(
            "expected ASN.1 INTEGER tag".into(),
        ));
    }
    let len_offset = offset
        .checked_add(1)
        .ok_or_else(|| CryptoError::InvalidSignature("ASN.1 offset overflow".into()))?;
    let (len, val_start) = parse_der_length(bytes, len_offset)?;
    let val_end = val_start
        .checked_add(len)
        .ok_or_else(|| CryptoError::InvalidSignature("ASN.1 integer length overflow".into()))?;
    let val = bytes
        .get(val_start..val_end)
        .ok_or_else(|| CryptoError::InvalidSignature("truncated ASN.1 integer".into()))?;
    let Some(&first) = val.first() else {
        return Err(CryptoError::InvalidSignature("empty ASN.1 integer".into()));
    };
    if (first & 0x80) != 0 {
        return Err(CryptoError::InvalidSignature(
            "negative ASN.1 ECDSA coordinate".into(),
        ));
    }
    let trimmed = if first == 0x00 && val.len() > 1 {
        let second = val
            .get(1)
            .copied()
            .ok_or_else(|| CryptoError::InvalidSignature("invalid padded ASN.1 integer".into()))?;
        if (second & 0x80) == 0 {
            return Err(CryptoError::InvalidSignature(
                "non-minimal ASN.1 integer padding".into(),
            ));
        }
        val.get(1..)
            .ok_or_else(|| CryptoError::InvalidSignature("invalid ASN.1 slice".into()))?
    } else {
        val
    };
    if trimmed.len() > ECDSA_P256_SCALAR_BYTES {
        return Err(CryptoError::InvalidSignature(
            "P-256 scalar exceeds 32 bytes".into(),
        ));
    }
    let mut scalar = [0u8; ECDSA_P256_SCALAR_BYTES];
    let pad = ECDSA_P256_SCALAR_BYTES
        .checked_sub(trimmed.len())
        .ok_or_else(|| CryptoError::InvalidSignature("scalar length underflow".into()))?;
    let dst = scalar
        .get_mut(pad..)
        .ok_or_else(|| CryptoError::InvalidSignature("scalar copy out of range".into()))?;
    dst.copy_from_slice(trimmed);
    Ok((scalar, val_end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_ecdsa_converter_normalizes_valid_and_rejects_malformed() {
        let mut der = vec![0x30, 0x45, 0x02, 0x21, 0x00];
        der.extend_from_slice(&[0x80u8; 32]);
        der.push(0x02);
        der.push(0x20);
        der.extend_from_slice(&[0x07u8; 32]);

        let fixed = der_ecdsa_sig_to_fixed_rs(&der).unwrap();
        assert_eq!(&fixed[..32], &[0x80u8; 32]);
        assert_eq!(&fixed[32..], &[0x07u8; 32]);

        assert!(der_ecdsa_sig_to_fixed_rs(&[]).is_err());
        let mut trailing = der.clone();
        trailing.push(0x00);
        assert!(der_ecdsa_sig_to_fixed_rs(&trailing).is_err());

        // Reject negative high-bit integer without 0x00 sign pad and non-minimal padding.
        let mut neg = der;
        neg[4] = 0x7f;
        neg[3] = 0x20;
        let bad_pad = vec![0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x02];
        assert!(der_ecdsa_sig_to_fixed_rs(&bad_pad).is_err());
        let bad_neg = vec![0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x02];
        assert!(der_ecdsa_sig_to_fixed_rs(&bad_neg).is_err());
        let non_canon_len2 = vec![0x30, 0x82, 0x00, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        assert!(der_ecdsa_sig_to_fixed_rs(&non_canon_len2).is_err());
        let _ = neg;
    }
}
