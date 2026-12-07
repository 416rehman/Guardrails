// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The token's user PIN, read from its owner-only file at every login so a rotated PIN is
//! picked up without a restart. A PIN the token refused is remembered and never offered
//! again: each failed login counts towards locking the token, and a locked user PIN needs the
//! Security Officer.

use std::path::PathBuf;

use cryptoki::types::AuthPin;
use zeroize::Zeroizing;

use grdr_crypto::{CryptoError, KeyFileScope, read_verified_key_bytes};
use grdr_ports::KeyError;

pub struct PinFile {
    path: PathBuf,
    max_bytes: usize,
    state: PinState,
}

/// A PIN read for one login.
pub struct Pin(Zeroizing<String>);

enum PinState {
    Startup { refused: Option<Zeroizing<String>> },
    Established { refused: Option<Zeroizing<String>> },
}

impl PinFile {
    pub fn new(path: PathBuf, max_bytes: usize) -> Self {
        Self {
            path,
            max_bytes,
            state: PinState::Startup { refused: None },
        }
    }

    /// The PIN to log in with, or an error when the file still holds the refused one.
    pub fn read(&self) -> Result<Pin, KeyError> {
        let mut raw = match read_verified_key_bytes(&self.path, self.max_bytes, KeyFileScope::User)
        {
            Ok(Some(raw)) => raw,
            Ok(None) => return Err(self.missing_error()),
            Err(CryptoError::Io(detail)) => return Err(self.io_error(&detail)),
            Err(e) => {
                return Err(KeyError::invalid(
                    format!("PIN file {} is unusable: {e}.", self.path.display()),
                    "Give the helper an owner-only file holding the token's user PIN.",
                ));
            }
        };
        let text = Zeroizing::new(String::from_utf8(std::mem::take(&mut *raw)).map_err(|err| {
            let _wiped = Zeroizing::new(err.into_bytes());
            KeyError::invalid(
                format!("PIN file {} is not UTF-8.", self.path.display()),
                "Write the token's user PIN as text.",
            )
        })?);
        let pin = trim_line_end(&text);
        if pin.is_empty() {
            return Err(KeyError::invalid(
                format!("PIN file {} is empty.", self.path.display()),
                "Write the token's user PIN in the PIN file.",
            ));
        }
        if self.refused().is_some_and(|r| r == pin) {
            return Err(KeyError::invalid(
                "The token refused the PIN in the PIN file; the helper will not offer it \
                 again.",
                "Put the token's current user PIN in the PIN file.",
            ));
        }
        Ok(Pin(Zeroizing::new(pin.to_owned())))
    }

    pub fn refuse(&mut self, pin: Pin) {
        match &mut self.state {
            PinState::Startup { refused } | PinState::Established { refused } => {
                *refused = Some(pin.0);
            }
        }
    }

    pub fn accept(&mut self) {
        self.state = PinState::Established { refused: None };
    }

    fn refused(&self) -> Option<&str> {
        match &self.state {
            PinState::Startup { refused } | PinState::Established { refused } => {
                refused.as_deref().map(String::as_str)
            }
        }
    }

    fn missing_error(&self) -> KeyError {
        match self.state {
            PinState::Startup { .. } => KeyError::invalid(
                format!("PIN file {} does not exist.", self.path.display()),
                "Give the helper an owner-only file holding the token's user PIN.",
            ),
            PinState::Established { .. } => KeyError::unavailable(
                format!("PIN file {} is temporarily missing.", self.path.display()),
                "Keep the owner-only PIN file in place during rotation; the server retries.",
            ),
        }
    }

    fn io_error(&self, detail: &str) -> KeyError {
        match self.state {
            PinState::Startup { .. } => KeyError::invalid(
                format!("PIN file {} is unusable: {detail}.", self.path.display()),
                "Give the helper an owner-only file holding the token's user PIN.",
            ),
            PinState::Established { .. } => KeyError::unavailable(
                format!(
                    "PIN file {} could not be read: {detail}.",
                    self.path.display()
                ),
                "Keep the owner-only PIN file readable; the server retries.",
            ),
        }
    }
}

impl Pin {
    pub fn auth(&self) -> AuthPin {
        AuthPin::from(self.0.as_str())
    }
}

fn trim_line_end(raw: &str) -> &str {
    raw.trim_end_matches(['\r', '\n'])
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_crypto::write_private_key_bytes;
    use grdr_ports::KeyFailure;
    use grdr_schema::limits::load_embedded_limits;
    use std::os::unix::fs::PermissionsExt as _;

    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn max_pin_bytes() -> usize {
        usize::try_from(load_embedded_limits().unwrap().airgap.max_key_file_bytes).unwrap()
    }

    fn pin_file(contents: &[u8]) -> (Dir, PinFile) {
        let dir = std::env::temp_dir().join(format!("grdr-pin-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pin");
        write_private_key_bytes(&path, contents, KeyFileScope::User, true).unwrap();
        (Dir(dir), PinFile::new(path, max_pin_bytes()))
    }

    #[test]
    fn a_refused_pin_is_not_offered_again_until_the_file_changes() {
        let (dir, mut file) = pin_file(b"123456\n");
        let pin = file.read().unwrap();
        assert_eq!(pin.0.as_str(), "123456");
        file.refuse(pin);
        assert!(file.read().is_err());
        write_private_key_bytes(&dir.0.join("pin"), b"654321", KeyFileScope::User, true).unwrap();
        let pin = file.read().unwrap();
        assert_eq!(pin.0.as_str(), "654321");
        file.accept();
        assert!(file.refused().is_none());
    }

    #[test]
    fn empty_pin_files_are_rejected_before_login() {
        for empty in [&b""[..], b"\n", b"\r\n"] {
            let (_dir, file) = pin_file(empty);
            let err = file.read().err().unwrap();
            assert_eq!(err.failure, KeyFailure::Invalid);
        }
    }

    #[test]
    fn missing_pin_is_invalid_at_startup_and_unavailable_after_open() {
        let dir = Dir(std::env::temp_dir().join(format!("grdr-pin-{}", uuid::Uuid::now_v7())));
        std::fs::create_dir_all(&dir.0).unwrap();
        let path = dir.0.join("pin");
        let mut file = PinFile::new(path.clone(), max_pin_bytes());
        assert_eq!(file.read().err().unwrap().failure, KeyFailure::Invalid);

        write_private_key_bytes(&path, b"123456", KeyFileScope::User, true).unwrap();
        let _ = file.read().unwrap();
        file.accept();

        std::fs::remove_file(&path).unwrap();
        assert_eq!(file.read().err().unwrap().failure, KeyFailure::Unavailable);

        write_private_key_bytes(&path, b"654321", KeyFileScope::User, true).unwrap();
        assert_eq!(file.read().unwrap().0.as_str(), "654321");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(file.read().err().unwrap().failure, KeyFailure::Invalid);
    }

    #[test]
    fn line_ends_are_trimmed() {
        assert_eq!(trim_line_end("12 34\r\n\n"), "12 34");
        assert_eq!(trim_line_end("\n"), "");
    }
}
