// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The gVisor `seccheck` remote sink wire format. The sandbox connects to a `SOCK_SEQPACKET` UNIX
//! socket and sends a `Handshake`; the consumer answers with its own. Every later packet is an
//! 8-byte header (`header_size`, `message_type`, `dropped_count`, host byte order, which is little
//! endian on the amd64 and arm64 hosts gVisor runs on) followed by one protobuf point that starts
//! at `header_size`. Field numbers follow gVisor `pkg/sentry/seccheck/points/*.proto` and
//! `sinks/remote/wire/wire.go`; every other field and point type is skipped.

#![deny(clippy::arithmetic_side_effects)]

use prost::Message;

use crate::SensorError;

/// The protocol version this consumer speaks (`wire.CurrentVersion`).
pub const SECCHECK_WIRE_VERSION: u32 = 1;
/// The size of the fixed header (`wire.HeaderStructSize`); a sandbox may send a longer one.
pub const SECCHECK_HEADER_BYTES: usize = 8;

pub const MESSAGE_CONTAINER_START: u16 = 1;
pub const MESSAGE_SENTRY_EXEC: u16 = 3;
pub const MESSAGE_SYSCALL_OPEN: u16 = 7;
pub const MESSAGE_SYSCALL_CONNECT: u16 = 10;
pub const MESSAGE_SYSCALL_EXECVE: u16 = 11;

#[derive(Clone, PartialEq, Message)]
pub struct Handshake {
    #[prost(uint32, tag = "1")]
    pub version: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ContextData {
    #[prost(int64, tag = "1")]
    pub time_ns: i64,
    #[prost(int32, tag = "2")]
    pub thread_id: i32,
    #[prost(int32, tag = "4")]
    pub thread_group_id: i32,
    #[prost(string, tag = "6")]
    pub container_id: String,
    #[prost(string, tag = "8")]
    pub cwd: String,
    #[prost(string, tag = "9")]
    pub process_name: String,
    #[prost(bool, tag = "11")]
    pub is_exec_session: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct Exit {
    #[prost(int64, tag = "1")]
    pub result: i64,
    #[prost(int64, tag = "2")]
    pub errorno: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ContainerStart {
    #[prost(message, optional, tag = "1")]
    pub context_data: Option<ContextData>,
    #[prost(string, tag = "2")]
    pub id: String,
    #[prost(string, tag = "3")]
    pub cwd: String,
    #[prost(string, repeated, tag = "4")]
    pub args: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ExecveInfo {
    #[prost(message, optional, tag = "1")]
    pub context_data: Option<ContextData>,
    #[prost(string, tag = "2")]
    pub binary_path: String,
    #[prost(string, repeated, tag = "3")]
    pub argv: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Open {
    #[prost(message, optional, tag = "1")]
    pub context_data: Option<ContextData>,
    #[prost(message, optional, tag = "2")]
    pub exit: Option<Exit>,
    #[prost(string, tag = "5")]
    pub fd_path: String,
    #[prost(string, tag = "6")]
    pub pathname: String,
    #[prost(uint32, tag = "7")]
    pub flags: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct Connect {
    #[prost(message, optional, tag = "1")]
    pub context_data: Option<ContextData>,
    #[prost(message, optional, tag = "2")]
    pub exit: Option<Exit>,
    #[prost(bytes = "vec", tag = "6")]
    pub address: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Execve {
    #[prost(message, optional, tag = "1")]
    pub context_data: Option<ContextData>,
    #[prost(message, optional, tag = "2")]
    pub exit: Option<Exit>,
    #[prost(string, tag = "5")]
    pub fd_path: String,
    #[prost(string, tag = "6")]
    pub pathname: String,
    #[prost(string, repeated, tag = "7")]
    pub argv: Vec<String>,
}

/// One decoded point. The sandbox emits a point only for the trace points its pod-init config
/// enables; the types this consumer does not read stay `Skipped`, so they cost no decode.
#[derive(Debug, Clone, PartialEq)]
pub enum SeccheckPoint {
    ContainerStart(ContainerStart),
    SentryExec(ExecveInfo),
    Open(Open),
    Connect(Connect),
    Execve(Execve),
    Skipped(u16),
}

/// A packet after its header: the point, and how many points the sandbox dropped so far (it
/// wraps at `u32::MAX`).
#[derive(Debug, Clone, PartialEq)]
pub struct SeccheckFrame {
    pub dropped_count: u32,
    pub point: SeccheckPoint,
}

fn wire_error(detail: impl Into<String>) -> SensorError {
    SensorError::SeccheckParse {
        detail: detail.into(),
    }
}

fn le_u16(packet: &[u8], at: usize) -> Option<u16> {
    let bytes = packet.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

fn le_u32(packet: &[u8], at: usize) -> Option<u32> {
    let bytes = packet.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// Reads the sandbox's opening packet. A sandbox that speaks another version is refused, as
/// gVisor's own reference server does.
pub fn decode_handshake(packet: &[u8]) -> Result<Handshake, SensorError> {
    let handshake = Handshake::decode(packet)
        .map_err(|err| wire_error(format!("seccheck handshake: {err}")))?;
    if handshake.version != SECCHECK_WIRE_VERSION {
        return Err(wire_error(format!(
            "seccheck handshake version {} is not {SECCHECK_WIRE_VERSION}",
            handshake.version
        )));
    }
    Ok(handshake)
}

/// The consumer's answer to a handshake.
pub fn encode_handshake() -> Vec<u8> {
    Handshake {
        version: SECCHECK_WIRE_VERSION,
    }
    .encode_to_vec()
}

/// Splits one packet into its header and point and decodes the point.
pub fn decode_frame(packet: &[u8]) -> Result<SeccheckFrame, SensorError> {
    let (Some(header_size), Some(message_type), Some(dropped_count)) =
        (le_u16(packet, 0), le_u16(packet, 2), le_u32(packet, 4))
    else {
        return Err(wire_error(format!(
            "seccheck packet of {} bytes is shorter than its {SECCHECK_HEADER_BYTES}-byte header",
            packet.len()
        )));
    };
    let header_size = usize::from(header_size);
    if header_size < SECCHECK_HEADER_BYTES {
        return Err(wire_error(format!(
            "seccheck header_size {header_size} is below {SECCHECK_HEADER_BYTES}"
        )));
    }
    let payload = packet.get(header_size..).ok_or_else(|| {
        wire_error(format!(
            "seccheck header_size {header_size} runs past the {}-byte packet",
            packet.len()
        ))
    })?;
    let decode_err =
        |err: prost::DecodeError| wire_error(format!("seccheck point type {message_type}: {err}"));
    let point = match message_type {
        MESSAGE_CONTAINER_START => {
            SeccheckPoint::ContainerStart(ContainerStart::decode(payload).map_err(decode_err)?)
        }
        MESSAGE_SENTRY_EXEC => {
            SeccheckPoint::SentryExec(ExecveInfo::decode(payload).map_err(decode_err)?)
        }
        MESSAGE_SYSCALL_OPEN => SeccheckPoint::Open(Open::decode(payload).map_err(decode_err)?),
        MESSAGE_SYSCALL_CONNECT => {
            SeccheckPoint::Connect(Connect::decode(payload).map_err(decode_err)?)
        }
        MESSAGE_SYSCALL_EXECVE => {
            SeccheckPoint::Execve(Execve::decode(payload).map_err(decode_err)?)
        }
        other => SeccheckPoint::Skipped(other),
    };
    Ok(SeccheckFrame {
        dropped_count,
        point,
    })
}

/// Builds a packet the way the gVisor remote sink does, for tests that play the sandbox.
pub fn encode_frame(message_type: u16, dropped_count: u32, payload: &impl Message) -> Vec<u8> {
    let mut packet =
        Vec::with_capacity(SECCHECK_HEADER_BYTES.saturating_add(payload.encoded_len()));
    packet.extend_from_slice(&8u16.to_le_bytes());
    packet.extend_from_slice(&message_type.to_le_bytes());
    packet.extend_from_slice(&dropped_count.to_le_bytes());
    packet.extend_from_slice(&payload.encode_to_vec());
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(container: &str) -> Option<ContextData> {
        Some(ContextData {
            time_ns: 1_700_000_000_000_000_000,
            thread_id: 7,
            thread_group_id: 7,
            container_id: container.into(),
            cwd: "/work".into(),
            process_name: "python3".into(),
            is_exec_session: false,
        })
    }

    #[test]
    fn a_handshake_of_the_current_version_is_accepted_and_others_are_refused() {
        let ours = encode_handshake();
        assert_eq!(
            decode_handshake(&ours).unwrap().version,
            SECCHECK_WIRE_VERSION
        );
        let newer = Handshake { version: 2 }.encode_to_vec();
        assert!(decode_handshake(&newer).is_err());
        assert!(
            decode_handshake(&[]).is_err(),
            "a version 0 handshake is refused"
        );
    }

    #[test]
    fn a_length_prefixed_point_decodes_after_its_header() {
        let open = Open {
            context_data: context("cid-1"),
            exit: Some(Exit {
                result: 3,
                errorno: 0,
            }),
            fd_path: String::new(),
            pathname: "/etc/shadow".into(),
            flags: 0o1,
        };
        let frame = decode_frame(&encode_frame(MESSAGE_SYSCALL_OPEN, 4, &open)).unwrap();
        assert_eq!(frame.dropped_count, 4);
        assert_eq!(frame.point, SeccheckPoint::Open(open));
    }

    #[test]
    fn a_longer_header_is_skipped_by_its_declared_size() {
        let exec = ExecveInfo {
            context_data: context("cid-2"),
            binary_path: "/bin/sh".into(),
            argv: vec!["sh".into(), "-c".into(), "env".into()],
        };
        let mut packet = Vec::new();
        packet.extend_from_slice(&12u16.to_le_bytes());
        packet.extend_from_slice(&MESSAGE_SENTRY_EXEC.to_le_bytes());
        packet.extend_from_slice(&0u32.to_le_bytes());
        packet.extend_from_slice(&[0xAA; 4]);
        exec.encode(&mut packet).unwrap();
        assert_eq!(
            decode_frame(&packet).unwrap().point,
            SeccheckPoint::SentryExec(exec)
        );
    }

    #[test]
    fn short_truncated_and_malformed_packets_are_refused() {
        assert!(
            decode_frame(&[8, 0, 7, 0]).is_err(),
            "shorter than the header"
        );
        let mut short_header = encode_frame(MESSAGE_SYSCALL_OPEN, 0, &Open::default());
        short_header[0] = 4;
        assert!(decode_frame(&short_header).is_err(), "header_size below 8");
        let mut past_end = encode_frame(MESSAGE_SYSCALL_OPEN, 0, &Open::default());
        past_end[0] = 200;
        assert!(
            decode_frame(&past_end).is_err(),
            "header_size past the packet"
        );
        let mut garbage = encode_frame(MESSAGE_SYSCALL_CONNECT, 0, &Connect::default());
        garbage.extend_from_slice(&[0xFF, 0xFF, 0xFF]);
        assert!(
            decode_frame(&garbage).is_err(),
            "a malformed protobuf point"
        );
    }

    #[test]
    fn point_types_this_consumer_does_not_read_are_skipped_without_decoding() {
        let mut packet = encode_frame(38, 0, &Open::default());
        packet.extend_from_slice(&[0xFF, 0xFF]);
        assert_eq!(
            decode_frame(&packet).unwrap().point,
            SeccheckPoint::Skipped(38)
        );
    }
}
