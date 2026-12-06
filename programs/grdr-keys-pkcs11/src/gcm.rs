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

/// Encrypts `secret` under `handle`, bound to `aad`.
pub fn seal(
    s: &Session,
    handle: ObjectHandle,
    aad: &[u8],
    secret: &[u8],
) -> Result<Vec<u8>, KeyError> {
    let mut iv = [0u8; IV_BYTES];
    s.generate_random_slice(&mut iv)
        .map_err(|e| hsm_error("generate an IV", e))?;
    sealed_with(iv, |iv| {
        let params = gcm(iv, aad)?;
        s.encrypt(&Mechanism::AesGcm(params), handle, secret)
            .map_err(|e| hsm_error("encrypt", e))
    })
}

/// Decrypts IV, ciphertext and tag. The outer error is a malformed envelope; the inner one is
/// the HSM's answer, left raw so the caller can tell a bad tag from a failing device.
pub fn open(
    s: &Session,
    handle: ObjectHandle,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Result<Zeroizing<Vec<u8>>, Error>, KeyError> {
    let (iv, body) = sealed
        .split_at_checked(IV_BYTES)
        .ok_or_else(malformed_envelope_error)?;
    let mut iv: [u8; IV_BYTES] = iv.try_into().map_err(|_| malformed_envelope_error())?;
    let params = gcm(&mut iv, aad)?;
    Ok(s.decrypt(&Mechanism::AesGcm(params), handle, body)
        .map(Zeroizing::new))
}

/// Whether the key still encrypts and decrypts a probe. Tokens that report a failed tag check
/// as a general error are told apart from a failing device this way.
pub fn round_trips(s: &Session, handle: ObjectHandle, aad: &[u8], probe: &[u8]) -> bool {
    seal(s, handle, aad, probe)
        .and_then(|sealed| open(s, handle, aad, &sealed))
        .is_ok_and(|opened| opened.is_ok_and(|secret| secret.as_slice() == probe))
}

/// Runs `encrypt` with the IV buffer, then records the IV as it stands afterwards.
fn sealed_with(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_envelope_keeps_the_iv_the_token_wrote_back() {
        let sealed = sealed_with([1; IV_BYTES], |iv| {
            *iv = [7; IV_BYTES];
            Ok(vec![0xC0, 0xDE])
        })
        .unwrap();
        assert_eq!(sealed.get(..IV_BYTES), Some(&[7; IV_BYTES][..]));
        assert_eq!(sealed.get(IV_BYTES..), Some(&[0xC0, 0xDE][..]));
    }

    #[test]
    fn the_envelope_keeps_an_iv_the_token_left_alone() {
        let sealed = sealed_with([3; IV_BYTES], |_| Ok(vec![1])).unwrap();
        assert_eq!(sealed, [[3; IV_BYTES].as_slice(), &[1]].concat());
    }
}
