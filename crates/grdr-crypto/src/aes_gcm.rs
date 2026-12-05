// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! AES-256-GCM sealing for key hierarchies (design 21 section 11). Each seal draws a fresh
//! 96-bit nonce, so a key must seal far fewer than 2^32 messages over its lifetime.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use zeroize::Zeroizing;

use crate::CryptoError;

pub const AES_256_KEY_LEN: usize = 32;
const FORMAT: u8 = 1;

/// A 256-bit AES-GCM key, wiped on drop and never printed.
#[derive(Clone)]
pub struct Aes256GcmKey(Zeroizing<[u8; AES_256_KEY_LEN]>);

impl std::fmt::Debug for Aes256GcmKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Aes256GcmKey([REDACTED])")
    }
}

impl Aes256GcmKey {
    pub fn from_bytes(bytes: &[u8; AES_256_KEY_LEN]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = Zeroizing::new([0u8; AES_256_KEY_LEN]);
        crate::fill_random(bytes.as_mut_slice())?;
        Ok(Self(bytes))
    }

    pub fn expose(&self) -> &[u8; AES_256_KEY_LEN] {
        &self.0
    }

    fn aead(&self) -> Result<LessSafeKey, CryptoError> {
        UnboundKey::new(&AES_256_GCM, self.0.as_slice())
            .map(LessSafeKey::new)
            .map_err(|_| CryptoError::InvalidKey("AES-256-GCM key rejected".into()))
    }

    /// `base64url(format || nonce || ciphertext || tag)`.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<String, CryptoError> {
        let mut nonce = [0u8; NONCE_LEN];
        crate::fill_random(&mut nonce)?;
        let mut body = Zeroizing::new(plaintext.to_vec());
        self.aead()?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut *body,
            )
            .map_err(|_| CryptoError::AeadEncrypt("AES-256-GCM encryption failed".into()))?;
        let mut framed = Vec::with_capacity(body.len().saturating_add(NONCE_LEN + 1));
        framed.push(FORMAT);
        framed.extend_from_slice(&nonce);
        framed.extend_from_slice(&body);
        Ok(B64.encode(framed))
    }

    /// Fails with `InvalidToken` for malformed, tampered or differently bound input.
    pub fn open(&self, aad: &[u8], token: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let mut framed = Zeroizing::new(B64.decode(token).map_err(|_| CryptoError::InvalidToken)?);
        let (head, rest) = framed.split_first_mut().ok_or(CryptoError::InvalidToken)?;
        if *head != FORMAT || rest.len() < NONCE_LEN {
            return Err(CryptoError::InvalidToken);
        }
        let (nonce, body) = rest.split_at_mut(NONCE_LEN);
        let nonce =
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::InvalidToken)?;
        let plain = self
            .aead()?
            .open_in_place(nonce, Aad::from(aad), body)
            .map_err(|_| CryptoError::InvalidToken)?;
        Ok(Zeroizing::new(plain.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_and_opens_only_under_the_same_key_and_aad() {
        let key = Aes256GcmKey::generate().unwrap();
        let token = key.seal(b"aad", b"secret").unwrap();
        assert_eq!(&*key.open(b"aad", &token).unwrap(), b"secret");
        assert!(key.open(b"other", &token).is_err());
        assert_ne!(token, key.seal(b"aad", b"secret").unwrap());
        let other = Aes256GcmKey::generate().unwrap();
        assert!(other.open(b"aad", &token).is_err());
        assert!(key.open(b"aad", "AQ").is_err());
        assert_eq!(format!("{key:?}"), "Aes256GcmKey([REDACTED])");
    }
}
