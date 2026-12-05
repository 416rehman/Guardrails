// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Protocol between the server and the `grdr-keys-pkcs11` helper. A connection carries one
//! request and one reply, each a 4-byte big-endian length followed by a JSON document of at
//! most `server.keys.kms_max_response_bytes`. Byte fields travel as base64 and are wiped when
//! dropped.

use std::fmt;
use std::io::{self, Read, Write};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use grdr_ports::{KeyError, KeyFailure};

use crate::cipher::bound_aad;

/// Raised when either side changes the meaning of a message.
pub const PROTOCOL_VERSION: u32 = 1;
const LEN_PREFIX_BYTES: usize = 4;
const WRAP_DOMAIN: &[u8] = b"grdr.keys.pkcs11.root.v1";

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperRequest {
    /// Asks for the protocol version and the identity of the root key.
    Describe,
    Wrap {
        key_ref: String,
        aad: WireBytes,
        secret: WireBytes,
    },
    Unwrap {
        key_ref: String,
        aad: WireBytes,
        ciphertext: String,
    },
    Rotate {
        key_ref: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperReply {
    Described { protocol: u32, key_ref: String },
    Wrapped { ciphertext: String },
    Unwrapped { secret: WireBytes },
    Rotated { version: u32 },
    Failed(WireError),
}

/// A `KeyError` as it crosses the socket; the code is derived from `failure` on arrival.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireError {
    pub failure: WireFailure,
    pub message: String,
    pub next_step: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireFailure {
    Unavailable,
    Denied,
    Integrity,
    Invalid,
}

/// Bytes carried as base64 and wiped on drop. `Debug` never prints them.
#[derive(Default)]
pub struct WireBytes(Zeroizing<Vec<u8>>);

#[derive(Debug)]
pub enum FrameError {
    /// The stream failed, timed out or closed early.
    Io(io::Error),
    /// The declared length exceeds the limit.
    TooLarge { declared: u64, max: usize },
    /// The document is not a message of this protocol.
    Malformed,
}

impl WireBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn copy_of(bytes: &[u8]) -> Self {
        Self::new(bytes.to_vec())
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    pub fn into_inner(mut self) -> Vec<u8> {
        std::mem::take(&mut *self.0)
    }
}

impl fmt::Debug for WireBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WireBytes({} bytes)", self.0.len())
    }
}

impl Serialize for WireBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let encoded = Zeroizing::new(B64.encode(self.expose()));
        serializer.serialize_str(&encoded)
    }
}

impl<'de> Deserialize<'de> for WireBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let encoded = Zeroizing::new(String::deserialize(deserializer)?);
        B64.decode(encoded.as_bytes())
            .map(Self::new)
            .map_err(|_| D::Error::custom("not base64"))
    }
}

impl From<KeyFailure> for WireFailure {
    fn from(value: KeyFailure) -> Self {
        match value {
            KeyFailure::Unavailable => Self::Unavailable,
            KeyFailure::Denied => Self::Denied,
            KeyFailure::Integrity => Self::Integrity,
            KeyFailure::Invalid => Self::Invalid,
        }
    }
}

impl From<&KeyError> for WireError {
    fn from(err: &KeyError) -> Self {
        Self {
            failure: err.failure.into(),
            message: err.error.message.clone(),
            next_step: err.error.next_step.clone(),
        }
    }
}

impl From<WireError> for KeyError {
    fn from(err: WireError) -> Self {
        let WireError {
            failure,
            message,
            next_step,
        } = err;
        match failure {
            WireFailure::Unavailable => KeyError::unavailable(message, next_step),
            WireFailure::Denied => KeyError::denied(message, next_step),
            WireFailure::Integrity => KeyError::integrity(message, next_step),
            WireFailure::Invalid => KeyError::invalid(message, next_step),
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::TooLarge { declared, max } => {
                write!(f, "message of {declared} bytes exceeds {max} bytes")
            }
            Self::Malformed => f.write_str("message is not part of the helper protocol"),
        }
    }
}

/// The associated data the helper authenticates: the caller's binding under a domain of its
/// own, so a PKCS#11 wrap can never be confused with another use of the same HSM key.
pub fn wrap_aad(aad: &[u8]) -> Vec<u8> {
    bound_aad(&[WRAP_DOMAIN, aad])
}

pub fn write_frame<W: Write, T: Serialize>(
    writer: &mut W,
    message: &T,
    max_bytes: usize,
) -> Result<(), FrameError> {
    let body = Zeroizing::new(serde_json::to_vec(message).map_err(|_| FrameError::Malformed)?);
    let len = u32::try_from(body.len())
        .ok()
        .filter(|_| body.len() <= max_bytes)
        .ok_or(FrameError::TooLarge {
            declared: u64::try_from(body.len()).unwrap_or(u64::MAX),
            max: max_bytes,
        })?;
    writer
        .write_all(&len.to_be_bytes())
        .and_then(|()| writer.write_all(&body))
        .and_then(|()| writer.flush())
        .map_err(FrameError::Io)
}

pub fn read_frame<R: Read, T: DeserializeOwned>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<T, FrameError> {
    let mut prefix = [0u8; LEN_PREFIX_BYTES];
    reader.read_exact(&mut prefix).map_err(FrameError::Io)?;
    let declared = u32::from_be_bytes(prefix);
    let len = usize::try_from(declared)
        .ok()
        .filter(|len| *len <= max_bytes)
        .ok_or(FrameError::TooLarge {
            declared: u64::from(declared),
            max: max_bytes,
        })?;
    let mut body = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(&mut body).map_err(FrameError::Io)?;
    serde_json::from_slice(&body).map_err(|_| FrameError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: usize = 4_096;

    fn round_trip<T: Serialize + DeserializeOwned>(message: &T) -> T {
        let mut buf = Vec::new();
        write_frame(&mut buf, message, MAX).unwrap();
        read_frame(&mut buf.as_slice(), MAX).unwrap()
    }

    #[test]
    fn requests_and_replies_round_trip() {
        let req = round_trip(&HelperRequest::Wrap {
            key_ref: "pkcs11:token=t;object=k".into(),
            aad: WireBytes::copy_of(b"aad"),
            secret: WireBytes::copy_of(b"secret"),
        });
        let HelperRequest::Wrap { aad, secret, .. } = req else {
            panic!("wrong request");
        };
        assert_eq!(aad.expose(), b"aad");
        assert_eq!(secret.expose(), b"secret");

        let reply = round_trip(&HelperReply::Failed(WireError::from(&KeyError::denied(
            "gone", "restore",
        ))));
        let HelperReply::Failed(err) = reply else {
            panic!("wrong reply");
        };
        let err = KeyError::from(err);
        assert_eq!(err.failure, KeyFailure::Denied);
        assert_eq!(err.error.code, grdr_ports::CODE_KEYS_DENIED);
    }

    #[test]
    fn oversized_and_foreign_frames_are_refused() {
        let mut huge = Vec::new();
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            read_frame::<_, HelperReply>(&mut huge.as_slice(), MAX),
            Err(FrameError::TooLarge { .. })
        ));

        let body = br#"{"op":"export_key"}"#;
        let mut foreign = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        foreign.extend_from_slice(body);
        assert!(matches!(
            read_frame::<_, HelperRequest>(&mut foreign.as_slice(), MAX),
            Err(FrameError::Malformed)
        ));

        let big = HelperRequest::Wrap {
            key_ref: String::new(),
            aad: WireBytes::new(vec![0; MAX]),
            secret: WireBytes::default(),
        };
        assert!(matches!(
            write_frame(&mut Vec::new(), &big, MAX),
            Err(FrameError::TooLarge { .. })
        ));
    }

    #[test]
    fn truncated_frames_are_io_errors() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &HelperRequest::Describe, MAX).unwrap();
        buf.pop();
        assert!(matches!(
            read_frame::<_, HelperRequest>(&mut buf.as_slice(), MAX),
            Err(FrameError::Io(_))
        ));
    }

    #[test]
    fn wire_bytes_never_print() {
        let debug = format!("{:?}", WireBytes::copy_of(b"top secret"));
        assert!(!debug.contains("top"));
    }
}
