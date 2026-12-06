// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The shared outbox key file: exactly 32 raw bytes, used as they are. Cluster servers open
//! the shared outbox with it and `grdr server migrate` seals what it imports with it, so
//! both read it here and cannot disagree on the key.

use std::fmt;
use std::io::{ErrorKind, Read};

use grdr_crypto::AeadKey;
use zeroize::Zeroizing;

pub const OUTBOX_KEY_LEN_BYTES: usize = 32;

#[derive(Debug)]
pub enum OutboxKeyError {
    Unreadable(std::io::Error),
    /// Shorter or longer than [`OUTBOX_KEY_LEN_BYTES`]; a trailing newline counts.
    WrongLength,
}

impl fmt::Display for OutboxKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(err) => write!(f, "cannot read the outbox key: {err}"),
            Self::WrongLength => write!(
                f,
                "the outbox key must be exactly {OUTBOX_KEY_LEN_BYTES} raw bytes"
            ),
        }
    }
}

/// Reads the key from an opened key file; the caller opens it with its own file checks.
pub fn read_outbox_key(mut file: impl Read) -> Result<AeadKey, OutboxKeyError> {
    let mut key = Zeroizing::new([0_u8; OUTBOX_KEY_LEN_BYTES]);
    file.read_exact(key.as_mut())
        .map_err(|err| match err.kind() {
            ErrorKind::UnexpectedEof => OutboxKeyError::WrongLength,
            _ => OutboxKeyError::Unreadable(err),
        })?;
    if file
        .read(&mut [0_u8; 1])
        .map_err(OutboxKeyError::Unreadable)?
        != 0
    {
        return Err(OutboxKeyError::WrongLength);
    }
    AeadKey::try_from_slice(key.as_slice()).map_err(|_| OutboxKeyError::WrongLength)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exactly_thirty_two_raw_bytes_are_a_key() {
        assert!(read_outbox_key(&[7_u8; 32][..]).is_ok());
        let mut with_newline = vec![7_u8; 32];
        with_newline.push(b'\n');
        for raw in [&[7_u8; 31][..], &[7_u8; 33][..], &with_newline[..], &[][..]] {
            assert!(matches!(
                read_outbox_key(raw),
                Err(OutboxKeyError::WrongLength)
            ));
        }
    }
}
