// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! A 256-bit secret kept in its own private key file, for keyed digests of stored secrets. It is
//! independent of every signing key, so replacing or moving a signing key leaves the digests
//! made with it valid.

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use zeroize::{Zeroize as _, Zeroizing};

use crate::key_file_acl::{self, KeyFileScope, MAX_KEY_FILE_BYTES, WriteOutcome};
use crate::{CryptoError, SHA256_DIGEST_LEN, domain_hmac_sha256, encode_lower_hex, fill_random};

pub const SECRET_KEY_LEN: usize = 32;

/// The secret in `path`, created from OS randomness on first use. Two processes that race to
/// create it end up with the same secret.
pub fn load_or_create_secret_key(
    path: &Path,
) -> Result<Zeroizing<[u8; SECRET_KEY_LEN]>, CryptoError> {
    if let Some(key) = read_secret_key(path)? {
        return Ok(key);
    }
    let mut key = Zeroizing::new([0_u8; SECRET_KEY_LEN]);
    fill_random(key.as_mut())?;
    let encoded = Zeroizing::new(B64.encode(key.as_ref()));
    match key_file_acl::write_private_key_bytes_inner(
        path,
        encoded.as_bytes(),
        KeyFileScope::User,
        false,
    )? {
        WriteOutcome::Written => Ok(key),
        WriteOutcome::AlreadyExists => read_secret_key(path)?
            .ok_or_else(|| CryptoError::Io(format!("key file disappeared at {}", path.display()))),
    }
}

fn read_secret_key(path: &Path) -> Result<Option<Zeroizing<[u8; SECRET_KEY_LEN]>>, CryptoError> {
    let Some(raw) =
        key_file_acl::read_verified_key_bytes(path, MAX_KEY_FILE_BYTES, KeyFileScope::User)?
    else {
        return Ok(None);
    };
    let mut decoded = B64
        .decode(raw.trim_ascii())
        .map_err(|_| CryptoError::InvalidKey("secret key file is not base64".into()))?;
    let key = <[u8; SECRET_KEY_LEN]>::try_from(decoded.as_slice())
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::InvalidKey("secret key must be 32 bytes".into()));
    decoded.zeroize();
    key.map(Some)
}

/// A keyed digest of `data` under `key` for `domain`: useless to anyone without the key, so a
/// stored digest of a secret cannot be used to test guesses offline.
#[must_use]
pub fn keyed_digest_hex(key: &[u8; SECRET_KEY_LEN], domain: &str, data: &[u8]) -> String {
    let mut mac: [u8; SHA256_DIGEST_LEN] = domain_hmac_sha256(key, domain, data);
    let digest = encode_lower_hex(&mac);
    mac.zeroize();
    digest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secret_is_created_once_and_read_back() {
        let dir = std::env::temp_dir().join(format!("grdr-secret-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("digest.key");
        let first = load_or_create_secret_key(&path).expect("create");
        let again = load_or_create_secret_key(&path).expect("read");
        assert_eq!(*first, *again);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keyed_digest_depends_on_the_key_and_the_domain() {
        let (a, b) = ([1_u8; SECRET_KEY_LEN], [2_u8; SECRET_KEY_LEN]);
        let digest = keyed_digest_hex(&a, "enrolment-key", b"secret");
        assert_eq!(digest, keyed_digest_hex(&a, "enrolment-key", b"secret"));
        assert_ne!(digest, keyed_digest_hex(&b, "enrolment-key", b"secret"));
        assert_ne!(digest, keyed_digest_hex(&a, "other", b"secret"));
        assert_ne!(digest, crate::sha256_hex(b"secret"));
    }
}
