// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

pub const WSL_FRAME_MAGIC: &[u8; 4] = b"GWSL";
pub const WSL_FRAME_HEADER_BYTES: usize = 16;
pub const MAX_WSL_ENROLL_TOKEN_BYTES: usize = 256;
pub const MAX_WSL_DISTRO_BYTES: usize = 64;
pub const MAX_WSL_FRAME_BYTES: usize = 64 * 1024;
/// Sent by the host to a guest after it redeemed the enrolment token.
pub const WSL_ACK_ACCEPTED: u8 = b'A';
/// Sent by the host to a guest whose enrolment it refused.
pub const WSL_ACK_REFUSED: u8 = b'R';
/// Written to stdout by the guest helper once the host accepted it, so the plug-in can tell
/// an enrolment that took from one to retry.
pub const WSL_GUEST_ENROLLED: u8 = b'E';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WslFrame<'a> {
    /// WSL session id the plug-in passed to the guest helper.
    pub session_id: u32,
    pub pid_namespace: u32,
    pub distro: &'a str,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslFrameError {
    SizeOutOfRange(usize),
    BadMagic,
    Truncated,
    LengthMismatch,
    DistroNotUtf8,
    DistroInvalid,
    FieldTooLong,
}

impl std::fmt::Display for WslFrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::SizeOutOfRange(len) => return write!(f, "WSL frame size {len} out of range"),
            Self::BadMagic => "invalid WSL frame magic",
            Self::Truncated => "truncated WSL frame header",
            Self::LengthMismatch => "WSL frame length mismatch or trailing bytes",
            Self::DistroNotUtf8 => "WSL distro name must be valid UTF-8",
            Self::DistroInvalid => "WSL distro name must be non-empty without control characters",
            Self::FieldTooLong => "WSL frame field exceeds 65535 bytes",
        };
        f.write_str(text)
    }
}

impl std::error::Error for WslFrameError {}

pub fn encode_wsl_frame(frame: &WslFrame<'_>) -> Result<Vec<u8>, WslFrameError> {
    validate_distro(frame.distro)?;
    let distro_len = u16::try_from(frame.distro.len()).map_err(|_| WslFrameError::FieldTooLong)?;
    let payload_len =
        u16::try_from(frame.payload.len()).map_err(|_| WslFrameError::FieldTooLong)?;
    let total = WSL_FRAME_HEADER_BYTES
        .saturating_add(frame.distro.len())
        .saturating_add(frame.payload.len());
    if total > MAX_WSL_FRAME_BYTES {
        return Err(WslFrameError::SizeOutOfRange(total));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(WSL_FRAME_MAGIC);
    out.extend_from_slice(&frame.session_id.to_le_bytes());
    out.extend_from_slice(&frame.pid_namespace.to_le_bytes());
    out.extend_from_slice(&distro_len.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(frame.distro.as_bytes());
    out.extend_from_slice(frame.payload);
    Ok(out)
}

/// Length of the distro name and payload that follow a frame header, so a stream reader
/// can size its second read before it allocates anything.
pub fn frame_body_len(header: &[u8; WSL_FRAME_HEADER_BYTES]) -> Result<usize, WslFrameError> {
    if !header.starts_with(WSL_FRAME_MAGIC) {
        return Err(WslFrameError::BadMagic);
    }
    let distro_len = usize::from(read_u16_le(header, 12).ok_or(WslFrameError::Truncated)?);
    if distro_len == 0 || distro_len > MAX_WSL_DISTRO_BYTES {
        return Err(WslFrameError::DistroInvalid);
    }
    let payload_len = usize::from(read_u16_le(header, 14).ok_or(WslFrameError::Truncated)?);
    let body = distro_len.saturating_add(payload_len);
    let total = WSL_FRAME_HEADER_BYTES.saturating_add(body);
    if total > MAX_WSL_FRAME_BYTES {
        return Err(WslFrameError::SizeOutOfRange(total));
    }
    Ok(body)
}

pub fn decode_wsl_frame(bytes: &[u8]) -> Result<WslFrame<'_>, WslFrameError> {
    if bytes.len() < WSL_FRAME_HEADER_BYTES || bytes.len() > MAX_WSL_FRAME_BYTES {
        return Err(WslFrameError::SizeOutOfRange(bytes.len()));
    }
    if !bytes.starts_with(WSL_FRAME_MAGIC) {
        return Err(WslFrameError::BadMagic);
    }
    let session_id = read_u32_le(bytes, 4).ok_or(WslFrameError::Truncated)?;
    let pid_namespace = read_u32_le(bytes, 8).ok_or(WslFrameError::Truncated)?;
    let distro_len = usize::from(read_u16_le(bytes, 12).ok_or(WslFrameError::Truncated)?);
    let payload_len = usize::from(read_u16_le(bytes, 14).ok_or(WslFrameError::Truncated)?);
    let distro_end = WSL_FRAME_HEADER_BYTES.saturating_add(distro_len);
    let total_end = distro_end.saturating_add(payload_len);
    if total_end != bytes.len() {
        return Err(WslFrameError::LengthMismatch);
    }
    let distro_raw = bytes
        .get(WSL_FRAME_HEADER_BYTES..distro_end)
        .ok_or(WslFrameError::Truncated)?;
    let distro = std::str::from_utf8(distro_raw).map_err(|_| WslFrameError::DistroNotUtf8)?;
    validate_distro(distro)?;
    let payload = bytes
        .get(distro_end..total_end)
        .ok_or(WslFrameError::Truncated)?;
    Ok(WslFrame {
        session_id,
        pid_namespace,
        distro,
        payload,
    })
}

pub fn is_valid_distro(distro: &str) -> bool {
    !distro.is_empty()
        && distro.len() <= MAX_WSL_DISTRO_BYTES
        && distro
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn validate_distro(distro: &str) -> Result<(), WslFrameError> {
    if !is_valid_distro(distro) {
        return Err(WslFrameError::DistroInvalid);
    }
    Ok(())
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.saturating_add(4))?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.saturating_add(2))?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample<'a>() -> WslFrame<'a> {
        WslFrame {
            session_id: 7,
            pid_namespace: 4_026_531_836,
            distro: "Ubuntu",
            payload: b"event",
        }
    }

    #[test]
    fn encode_then_decode_round_trips() {
        let bytes = encode_wsl_frame(&sample()).expect("encode");
        assert_eq!(decode_wsl_frame(&bytes).expect("decode"), sample());
    }

    #[test]
    fn body_length_comes_from_the_header_alone() {
        let bytes = encode_wsl_frame(&sample()).expect("encode");
        let header: [u8; WSL_FRAME_HEADER_BYTES] =
            bytes[..WSL_FRAME_HEADER_BYTES].try_into().expect("header");
        assert_eq!(frame_body_len(&header), Ok("Ubuntu".len() + "event".len()));
        let mut bad = header;
        bad[0] = 0;
        assert_eq!(frame_body_len(&bad), Err(WslFrameError::BadMagic));
    }

    #[test]
    fn decode_rejects_trailing_bytes_bad_magic_and_control_characters() {
        let mut bytes = encode_wsl_frame(&sample()).expect("encode");
        bytes.push(0);
        assert_eq!(decode_wsl_frame(&bytes), Err(WslFrameError::LengthMismatch));

        let mut bad_magic = encode_wsl_frame(&sample()).expect("encode");
        bad_magic[0] = b'X';
        assert_eq!(decode_wsl_frame(&bad_magic), Err(WslFrameError::BadMagic));

        let control = WslFrame {
            distro: "Ub\n1",
            ..sample()
        };
        assert_eq!(
            encode_wsl_frame(&control),
            Err(WslFrameError::DistroInvalid)
        );
        for bad_distro in [
            "",
            " Ubuntu",
            "Ubuntu:24",
            "Ubuntu\u{202E}evil",
            "Ubuntu\u{200B}",
            "Ubuntu 24.04",
            &"a".repeat(MAX_WSL_DISTRO_BYTES + 1),
        ] {
            let bad = WslFrame {
                distro: bad_distro,
                ..sample()
            };
            assert_eq!(
                encode_wsl_frame(&bad),
                Err(WslFrameError::DistroInvalid),
                "expected reject for {bad_distro:?}"
            );
        }
        let mut oversized_distro_header: [u8; WSL_FRAME_HEADER_BYTES] = encode_wsl_frame(&sample())
            .expect("encode")[..WSL_FRAME_HEADER_BYTES]
            .try_into()
            .expect("header");
        let bad_len = u16::try_from(MAX_WSL_DISTRO_BYTES + 1).expect("u16");
        oversized_distro_header[12..14].copy_from_slice(&bad_len.to_le_bytes());
        assert_eq!(
            frame_body_len(&oversized_distro_header),
            Err(WslFrameError::DistroInvalid)
        );
        let mut zero_distro_header = oversized_distro_header;
        zero_distro_header[12..14].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            frame_body_len(&zero_distro_header),
            Err(WslFrameError::DistroInvalid)
        );
        assert!(matches!(
            decode_wsl_frame(&[0u8; 4]),
            Err(WslFrameError::SizeOutOfRange(4))
        ));
    }
}
