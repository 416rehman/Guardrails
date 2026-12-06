// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The token's user PIN, read from its owner-only file at every login so a rotated PIN is
//! picked up without a restart. A PIN the token refused is remembered and never offered
//! again: each failed login counts towards locking the token, and a locked user PIN needs the
//! Security Officer.

use std::path::PathBuf;

use cryptoki::types::AuthPin;
use zeroize::Zeroizing;

use grdr_crypto::{KeyFileScope, read_verified_key_bytes};
use grdr_ports::KeyError;

const MAX_PIN_BYTES: usize = 1_024;

pub struct PinFile {
    path: PathBuf,
    refused: Option<Zeroizing<Vec<u8>>>,
}

/// A PIN read for one login.
pub struct Pin(Zeroizing<Vec<u8>>);

impl PinFile {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            refused: None,
        }
    }

    /// The PIN to log in with, or an error when the file still holds the refused one.
    pub fn read(&self) -> Result<Pin, KeyError> {
        let raw = read_verified_key_bytes(&self.path, MAX_PIN_BYTES, KeyFileScope::User)
            .map_err(|e| {
                KeyError::invalid(
                    format!("PIN file {} is unusable: {e}.", self.path.display()),
                    "Give the helper an owner-only file holding the token's user PIN.",
                )
            })?
            .ok_or_else(|| {
                KeyError::invalid(
                    format!("PIN file {} does not exist.", self.path.display()),
                    "Give the helper an owner-only file holding the token's user PIN.",
                )
            })?;
        let pin = trim_line_end(&raw);
        if std::str::from_utf8(pin).is_err() {
            return Err(KeyError::invalid(
                format!("PIN file {} is not UTF-8.", self.path.display()),
                "Write the token's user PIN as text.",
            ));
        }
        if self.refused.as_deref().is_some_and(|r| r.as_slice() == pin) {
            return Err(KeyError::invalid(
                "The token refused the PIN in the PIN file; the helper will not offer it \
                 again.",
                "Put the token's current user PIN in the PIN file.",
            ));
        }
        Ok(Pin(Zeroizing::new(pin.to_vec())))
    }

    pub fn refuse(&mut self, pin: Pin) {
        self.refused = Some(pin.0);
    }

    pub fn accept(&mut self) {
        self.refused = None;
    }
}

impl Pin {
    pub fn auth(&self) -> AuthPin {
        AuthPin::from(std::str::from_utf8(&self.0).unwrap_or_default())
    }
}

fn trim_line_end(raw: &[u8]) -> &[u8] {
    let end = raw
        .iter()
        .rposition(|b| !matches!(b, b'\r' | b'\n'))
        .map_or(0, |last| last.saturating_add(1));
    raw.get(..end).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_crypto::write_private_key_bytes;

    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn pin_file(contents: &[u8]) -> (Dir, PinFile) {
        let dir = std::env::temp_dir().join(format!("grdr-pin-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pin");
        write_private_key_bytes(&path, contents, KeyFileScope::User, true).unwrap();
        (Dir(dir), PinFile::new(path))
    }

    #[test]
    fn a_refused_pin_is_not_offered_again_until_the_file_changes() {
        let (dir, mut file) = pin_file(b"123456\n");
        let pin = file.read().unwrap();
        assert_eq!(pin.0.as_slice(), b"123456");
        file.refuse(pin);
        assert!(file.read().is_err());
        write_private_key_bytes(&dir.0.join("pin"), b"654321", KeyFileScope::User, true).unwrap();
        let pin = file.read().unwrap();
        assert_eq!(pin.0.as_slice(), b"654321");
        file.accept();
        assert!(file.refused.is_none());
    }

    #[test]
    fn line_ends_are_trimmed() {
        assert_eq!(trim_line_end(b"12 34\r\n\n"), b"12 34");
        assert_eq!(trim_line_end(b"\n"), b"");
    }
}
