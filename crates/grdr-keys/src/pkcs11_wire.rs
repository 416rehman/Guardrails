// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Protocol between the server and the `grdr-keys-pkcs11` helper. A connection carries one
//! request and one reply, each a 4-byte big-endian length followed by a JSON document of at
//! most `server.keys.kms_max_response_bytes`. Byte fields travel as base64 and are wiped when
//! dropped. A failure crosses as its class alone: the helper loads vendor code, so its text
//! stays in the helper's log and the server words the error itself.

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
const KEY_REF_SCHEME: &str = "pkcs11:";
/// Longest root key identity either side accepts: a token label, a key label and a key ID,
/// percent-encoded.
pub const MAX_KEY_REF_BYTES: usize = 512;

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

/// A failed request as it crosses the socket: its class only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireError {
    pub failure: WireFailure,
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

/// Counts the bytes a message serialises to without keeping them.
struct ByteCount(usize);

/// A buffer that refuses to grow past the capacity it was made with, so a secret written
/// into it is never left behind in a freed copy.
struct FixedBuffer(Zeroizing<Vec<u8>>);

/// A Unix stream whose reads and writes share one deadline, so a peer that trickles bytes
/// cannot stretch a call past it.
#[cfg(unix)]
pub struct DeadlineStream<'a> {
    stream: &'a std::os::unix::net::UnixStream,
    deadline: std::time::Instant,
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

impl Write for ByteCount {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Write for FixedBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.0.spare_capacity_mut().len() {
            return Err(io::Error::other("message grew while it was written"));
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
impl<'a> DeadlineStream<'a> {
    pub fn new(stream: &'a std::os::unix::net::UnixStream, deadline: std::time::Instant) -> Self {
        Self { stream, deadline }
    }

    fn time_left(&self) -> io::Result<std::time::Duration> {
        self.deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    }
}

#[cfg(unix)]
impl Read for DeadlineStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.time_left()?;
        ignore_macos_disconnected_timeout(left, self.stream.set_read_timeout(Some(left)))?;
        let mut stream = self.stream;
        stream.read(buf)
    }
}

#[cfg(unix)]
impl Write for DeadlineStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let left = self.time_left()?;
        ignore_macos_disconnected_timeout(left, self.stream.set_write_timeout(Some(left)))?;
        let mut stream = self.stream;
        stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut stream = self.stream;
        stream.flush()
    }
}

/// The associated data the helper authenticates: the caller's binding under a domain of its
/// own, so a PKCS#11 wrap can never be confused with another use of the same HSM key.
pub fn wrap_aad(aad: &[u8]) -> Vec<u8> {
    bound_aad(&[WRAP_DOMAIN, aad])
}

/// Whether `key_ref` can name a PKCS#11 root key: a `pkcs11:` URI of printable ASCII within
/// `MAX_KEY_REF_BYTES`.
pub fn is_valid_key_ref(key_ref: &str) -> bool {
    key_ref.len() <= MAX_KEY_REF_BYTES
        && key_ref.len() > KEY_REF_SCHEME.len()
        && key_ref.starts_with(KEY_REF_SCHEME)
        && key_ref.bytes().all(|b| b.is_ascii_graphic())
}

/// Encodes one frame into an exact-sized buffer, so the secret it may carry is never
/// copied by a growing buffer.
pub fn encode_frame<T: Serialize>(
    message: &T,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let mut count = ByteCount(0);
    serde_json::to_writer(&mut count, message).map_err(|_| FrameError::Malformed)?;
    let len = u32::try_from(count.0)
        .ok()
        .filter(|_| count.0 <= max_bytes)
        .ok_or(FrameError::TooLarge {
            declared: u64::try_from(count.0).unwrap_or(u64::MAX),
            max: max_bytes,
        })?;
    let total = LEN_PREFIX_BYTES
        .checked_add(count.0)
        .ok_or(FrameError::TooLarge {
            declared: u64::try_from(count.0).unwrap_or(u64::MAX),
            max: max_bytes,
        })?;
    let mut frame = FixedBuffer(Zeroizing::new(Vec::with_capacity(total)));
    frame.0.extend_from_slice(&len.to_be_bytes());
    serde_json::to_writer(&mut frame, message).map_err(|_| FrameError::Malformed)?;
    Ok(frame.0)
}

/// Writes one frame. The body is measured first and then serialised into a buffer of exactly
/// that size, so the secret it may carry is never copied by a growing buffer.
pub fn write_frame<W: Write, T: Serialize>(
    writer: &mut W,
    message: &T,
    max_bytes: usize,
) -> Result<(), FrameError> {
    let frame = encode_frame(message, max_bytes)?;
    writer
        .write_all(&frame)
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

/// On macOS, `setsockopt(SO_RCVTIMEO / SO_SNDTIMEO)` and `set_nonblocking` return `EINVAL`
/// (`ErrorKind::InvalidInput`) once the peer closed its half of a `UnixStream`, even when
/// buffered bytes remain readable.
#[cfg(unix)]
pub(crate) fn is_macos_disconnected_invalid_input(err: &io::Error) -> bool {
    #[cfg(target_os = "macos")]
    {
        err.kind() == io::ErrorKind::InvalidInput
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = err;
        false
    }
}

#[cfg(unix)]
fn ignore_macos_disconnected_timeout(
    dur: std::time::Duration,
    res: io::Result<()>,
) -> io::Result<()> {
    match res {
        Ok(()) => Ok(()),
        Err(err) if !dur.is_zero() && is_macos_disconnected_invalid_input(&err) => Ok(()),
        Err(err) => Err(err),
    }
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
        assert_eq!(err.failure, WireFailure::Denied);
    }

    #[test]
    fn failures_carry_no_text() {
        let mut buf = Vec::new();
        let err = KeyError::invalid("\u{1b}[31mspoofed\nline", "next");
        write_frame(&mut buf, &HelperReply::Failed(WireError::from(&err)), MAX).unwrap();
        let body = String::from_utf8(buf.split_off(LEN_PREFIX_BYTES)).unwrap();
        assert_eq!(body, r#"{"result":"failed","failure":"invalid"}"#);
        let text = br#"{"result":"failed","failure":"invalid","message":"x"}"#;
        let mut frame = u32::try_from(text.len()).unwrap().to_be_bytes().to_vec();
        frame.extend_from_slice(text);
        assert!(matches!(
            read_frame::<_, HelperReply>(&mut frame.as_slice(), MAX),
            Err(FrameError::Malformed)
        ));
    }

    #[test]
    fn frames_are_written_without_regrowing_their_buffer() {
        let reply = HelperReply::Unwrapped {
            secret: WireBytes::new(vec![0xA5; 3_000]),
        };
        let mut count = ByteCount(0);
        serde_json::to_writer(&mut count, &reply).unwrap();
        let mut exact = FixedBuffer(Zeroizing::new(Vec::with_capacity(count.0)));
        serde_json::to_writer(&mut exact, &reply).unwrap();
        assert_eq!(exact.0.len(), count.0);
        let mut short = FixedBuffer(Zeroizing::new(Vec::with_capacity(count.0 - 1)));
        assert!(serde_json::to_writer(&mut short, &reply).is_err());
        let mut buf = Vec::new();
        write_frame(&mut buf, &reply, MAX).unwrap();
        let HelperReply::Unwrapped { secret } = read_frame(&mut buf.as_slice(), MAX).unwrap()
        else {
            panic!("wrong reply");
        };
        assert_eq!(secret.expose(), &[0xA5; 3_000][..]);
    }

    #[test]
    fn key_refs_must_be_bounded_printable_pkcs11_uris() {
        assert!(is_valid_key_ref("pkcs11:token=t;object=k;id=%01"));
        for bad in [
            String::new(),
            "pkcs11:".to_owned(),
            "file:/etc/key".to_owned(),
            "pkcs11:token=t\u{1b}[0m".to_owned(),
            "pkcs11:token=a b".to_owned(),
            format!("pkcs11:{}", "a".repeat(MAX_KEY_REF_BYTES)),
        ] {
            assert!(!is_valid_key_ref(&bad), "{bad:?}");
        }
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

    #[cfg(unix)]
    #[test]
    fn deadline_stream_reads_buffered_reply_and_reports_eof_or_timeout_after_peer_closes() {
        use std::os::unix::net::UnixStream;
        use std::time::{Duration, Instant};

        let (mut writer, reader) = UnixStream::pair().unwrap();
        let reply = HelperReply::Described {
            protocol: PROTOCOL_VERSION,
            key_ref: "pkcs11:token=t;object=grdr-root;id=%00%00%00%01".into(),
        };
        write_frame(&mut writer, &reply, MAX).unwrap();
        drop(writer);

        let deadline = Instant::now().checked_add(Duration::from_secs(5)).unwrap();
        let mut io = DeadlineStream::new(&reader, deadline);
        let decoded: HelperReply = read_frame(&mut io, MAX).unwrap();
        assert!(matches!(
            decoded,
            HelperReply::Described { protocol, .. } if protocol == PROTOCOL_VERSION
        ));

        let (mut trunc_writer, trunc_reader) = UnixStream::pair().unwrap();
        trunc_writer.write_all(&100u32.to_be_bytes()).unwrap();
        trunc_writer.write_all(b"{\"result\"").unwrap();
        drop(trunc_writer);
        let mut trunc_io = DeadlineStream::new(&trunc_reader, deadline);
        assert!(matches!(
            read_frame::<_, HelperReply>(&mut trunc_io, MAX),
            Err(FrameError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof
        ));

        let (mut expired_writer, expired_reader) = UnixStream::pair().unwrap();
        write_frame(&mut expired_writer, &reply, MAX).unwrap();
        drop(expired_writer);
        let past = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(Instant::now);
        let mut expired_io = DeadlineStream::new(&expired_reader, past);
        assert!(matches!(
            read_frame::<_, HelperReply>(&mut expired_io, MAX),
            Err(FrameError::Io(e)) if e.kind() == io::ErrorKind::TimedOut
        ));

        let (closed_writer, closed_reader) = UnixStream::pair().unwrap();
        drop(closed_reader);
        let mut write_io = DeadlineStream::new(&closed_writer, deadline);
        assert!(matches!(
            write_frame(&mut write_io, &HelperRequest::Describe, MAX),
            Err(FrameError::Io(e)) if e.kind() != io::ErrorKind::InvalidInput
        ));
        let mut expired_write_io = DeadlineStream::new(&closed_writer, past);
        assert!(matches!(
            write_frame(&mut expired_write_io, &HelperRequest::Describe, MAX),
            Err(FrameError::Io(e)) if e.kind() == io::ErrorKind::TimedOut
        ));

        assert_eq!(
            ignore_macos_disconnected_timeout(
                Duration::from_millis(1),
                Err(io::Error::from(io::ErrorKind::InvalidInput)),
            )
            .is_ok(),
            cfg!(target_os = "macos")
        );
        assert!(
            ignore_macos_disconnected_timeout(
                Duration::ZERO,
                Err(io::Error::from(io::ErrorKind::InvalidInput)),
            )
            .is_err()
        );
        assert!(
            ignore_macos_disconnected_timeout(
                Duration::from_millis(1),
                Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            )
            .is_err()
        );
    }
}
