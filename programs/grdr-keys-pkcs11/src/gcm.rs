// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! AES-GCM inside the HSM. A sealed secret is the 96-bit IV followed by ciphertext and tag.
//! The IV is taken from the buffer after `C_Encrypt` returns: tokens in FIPS mode generate
//! the IV themselves and write it back into the mechanism parameters.

use cryptoki::error::Error;
use cryptoki::mechanism::Mechanism;
use cryptoki::mechanism::aead::GcmParams;
use cryptoki::object::ObjectHandle;
use cryptoki::session::Session;
use cryptoki::types::Ulong;
use zeroize::Zeroizing;

use grdr_keys::malformed_envelope_error;
use grdr_ports::KeyError;

use crate::rv::hsm_error;

pub const IV_BYTES: usize = 12;
const TAG_BITS: usize = 128;
pub const TAG_BYTES: usize = TAG_BITS / 8;

/// Encrypts `secret` under `handle`, bound to `aad`.
pub fn seal(
    s: &Session,
    handle: ObjectHandle,
    aad: &[u8],
    secret: &[u8],
) -> Result<Vec<u8>, KeyError> {
    let iv_len =
        u32::try_from(IV_BYTES).map_err(|e| hsm_error("size an IV", Error::TryFromInt(e)))?;
    let raw_iv = s
        .generate_random_vec(iv_len)
        .map_err(|e| hsm_error("generate an IV", e))?;
    let iv: [u8; IV_BYTES] = raw_iv.try_into().map_err(|_| {
        KeyError::unavailable(
            "The HSM returned an IV of the wrong length.",
            "Check that the PKCS#11 token RNG is working.",
        )
    })?;
    if iv.iter().all(|&b| b == 0) {
        return Err(KeyError::unavailable(
            "The HSM returned an all-zero IV.",
            "Check that the PKCS#11 token RNG is working.",
        ));
    }
    sealed_with(iv, |iv| {
        let params = gcm(iv, aad)?;
        s.encrypt(&Mechanism::AesGcm(params), handle, secret)
            .map_err(|e| hsm_error("encrypt", e))
    })
}

/// Splits the 12-byte IV from ciphertext and tag, rejecting truncated bodies shorter than the
/// 128-bit GCM tag before calling the HSM.
pub fn split_iv_and_body(sealed: &[u8]) -> Result<([u8; IV_BYTES], &[u8]), KeyError> {
    let (iv, body) = sealed
        .split_at_checked(IV_BYTES)
        .ok_or_else(malformed_envelope_error)?;
    if body.len() < TAG_BYTES {
        return Err(malformed_envelope_error());
    }
    let iv: [u8; IV_BYTES] = iv.try_into().map_err(|_| malformed_envelope_error())?;
    Ok((iv, body))
}

/// Decrypts a pre-split IV and ciphertext+tag body. The outer error is a failing mechanism
/// parameter build; the inner one is the HSM's answer, left raw so the caller can tell a bad
/// tag from a failing device.
pub fn open(
    s: &Session,
    handle: ObjectHandle,
    aad: &[u8],
    mut iv: [u8; IV_BYTES],
    body: &[u8],
) -> Result<Result<Zeroizing<Vec<u8>>, Error>, KeyError> {
    let params = gcm(&mut iv, aad)?;
    Ok(s.decrypt(&Mechanism::AesGcm(params), handle, body)
        .map(Zeroizing::new))
}

/// Whether the key still encrypts and decrypts a probe. Tokens that report a failed tag check
/// as a general error are told apart from a failing device this way.
pub fn round_trips(s: &Session, handle: ObjectHandle, aad: &[u8], probe: &[u8]) -> bool {
    seal(s, handle, aad, probe)
        .and_then(|sealed| {
            let (iv, body) = split_iv_and_body(&sealed)?;
            open(s, handle, aad, iv, body)
        })
        .is_ok_and(|opened| opened.is_ok_and(|secret| secret.as_slice() == probe))
}

/// Runs `encrypt` with the IV buffer, then records the IV as it stands afterwards.
pub fn sealed_with(
    mut iv: [u8; IV_BYTES],
    encrypt: impl FnOnce(&mut [u8; IV_BYTES]) -> Result<Vec<u8>, KeyError>,
) -> Result<Vec<u8>, KeyError> {
    let ciphertext = encrypt(&mut iv)?;
    let mut sealed = Vec::with_capacity(IV_BYTES.saturating_add(ciphertext.len()));
    sealed.extend_from_slice(&iv);
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

fn gcm<'a>(iv: &'a mut [u8; IV_BYTES], aad: &'a [u8]) -> Result<GcmParams<'a>, KeyError> {
    let tag_bits = Ulong::try_from(TAG_BITS).map_err(|e| hsm_error("size the tag", e))?;
    GcmParams::new(iv, aad, tag_bits).map_err(|e| hsm_error("prepare AES-GCM", e))
}
