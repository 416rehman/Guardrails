// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::process::ExitCode;

use grdr_windows_wire::wsl_frame::{
    MAX_WSL_ENROLL_TOKEN_BYTES, WSL_ACK_ACCEPTED, WSL_ACK_REFUSED, WSL_GUEST_ENROLLED, WslFrame,
    encode_wsl_frame,
};
use zeroize::Zeroize;

const ENROLL_ARG: &str = "--enroll-stdin";
const VSOCK_PORT_ARG: &str = "--vsock-port";
const TIMEOUT_ARG: &str = "--timeout-ms";
const SESSION_ARG: &str = "--session-id";
const PID_NAMESPACE_PATH: &str = "/proc/self/ns/pid";
const DISTRO_ENV: &str = "WSL_DISTRO_NAME";
const MAX_DISTRO_BYTES: usize = 64;
const MILLIS_PER_SECOND: u32 = 1_000;
const MICROS_PER_MILLI: u32 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnrollFault {
    Usage,
    Token,
    Connect,
    Send,
    Refused,
    NoAck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EnrollArgs {
    port: u32,
    timeout_ms: u32,
    session_id: u32,
}

impl EnrollFault {
    const fn exit_code(self) -> u8 {
        match self {
            Self::Usage => 2,
            Self::Token => 3,
            Self::Connect => 4,
            Self::Send => 5,
            Self::Refused => 6,
            Self::NoAck => 7,
        }
    }

    const fn detail(self) -> &'static str {
        match self {
            Self::Usage => {
                "expected --enroll-stdin --vsock-port <port> --timeout-ms <ms> --session-id <id>"
            }
            Self::Token => "enrollment token missing or too long on stdin",
            Self::Connect => "host daemon is not reachable over vsock",
            Self::Send => "enrollment frame could not be sent",
            Self::Refused => "host daemon refused the enrollment",
            Self::NoAck => "host daemon did not acknowledge the enrollment",
        }
    }
}

/// A guest the host accepted: the open connection it keeps streaming on, and its WSL session.
pub(crate) struct EnrolledGuest {
    pub stream: File,
    pub session_id: u32,
}

/// Enrols with the host and tells the plug-in it took. A fault is reported on stderr and
/// becomes the exit code.
pub(crate) fn run(args: impl Iterator<Item = String>) -> Result<EnrolledGuest, ExitCode> {
    enroll(args).map_err(|fault| {
        eprintln!("GRDR-WINSENS-0008: {}", fault.detail());
        ExitCode::from(fault.exit_code())
    })
}

fn enroll(args: impl Iterator<Item = String>) -> Result<EnrolledGuest, EnrollFault> {
    let args = parse_args(args)?;
    let mut token = read_token(std::io::stdin().lock())?;
    let distro = distro_name();
    let encoded = encode_wsl_frame(&WslFrame {
        session_id: args.session_id,
        pid_namespace: pid_namespace_id(),
        distro: &distro,
        payload: &token,
    });
    token.zeroize();
    let mut frame = encoded.map_err(|_| EnrollFault::Token)?;
    let sent = connect_host(args).and_then(|mut stream| {
        stream.write_all(&frame).map_err(|_| EnrollFault::Send)?;
        await_ack(&mut stream).map(|()| stream)
    });
    frame.zeroize();
    let stream = sent?;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&[WSL_GUEST_ENROLLED])
        .and_then(|()| stdout.flush())
        .map_err(|_| EnrollFault::Send)?;
    Ok(EnrolledGuest {
        stream,
        session_id: args.session_id,
    })
}

fn await_ack(stream: &mut impl Read) -> Result<(), EnrollFault> {
    let mut ack = [0u8; 1];
    match stream.read(&mut ack) {
        Ok(1) if ack == [WSL_ACK_ACCEPTED] => Ok(()),
        Ok(1) if ack == [WSL_ACK_REFUSED] => Err(EnrollFault::Refused),
        _ => Err(EnrollFault::NoAck),
    }
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<EnrollArgs, EnrollFault> {
    if args.next().as_deref() != Some(ENROLL_ARG) {
        return Err(EnrollFault::Usage);
    }
    let mut value_of = |flag: &str| -> Result<u32, EnrollFault> {
        match (args.next(), args.next()) {
            (Some(name), Some(value)) if name == flag => {
                value.parse().map_err(|_| EnrollFault::Usage)
            }
            _ => Err(EnrollFault::Usage),
        }
    };
    let port = value_of(VSOCK_PORT_ARG)?;
    let timeout_ms = value_of(TIMEOUT_ARG)?;
    let session_id = value_of(SESSION_ARG)?;
    if args.next().is_some() {
        return Err(EnrollFault::Usage);
    }
    Ok(EnrollArgs {
        port,
        timeout_ms,
        session_id,
    })
}

fn read_token(mut input: impl Read) -> Result<Vec<u8>, EnrollFault> {
    let limit = u64::try_from(MAX_WSL_ENROLL_TOKEN_BYTES).map_err(|_| EnrollFault::Token)?;
    let mut token = Vec::new();
    input
        .by_ref()
        .take(limit)
        .read_to_end(&mut token)
        .map_err(|_| EnrollFault::Token)?;
    let mut extra = [0u8; 1];
    let more = input.read(&mut extra).map_err(|_| EnrollFault::Token)?;
    if token.is_empty() || token.len() >= MAX_WSL_ENROLL_TOKEN_BYTES || more != 0 {
        token.zeroize();
        return Err(EnrollFault::Token);
    }
    Ok(token)
}

fn distro_name() -> String {
    std::env::var(DISTRO_ENV)
        .ok()
        .filter(|name| {
            !name.is_empty()
                && name.len() <= MAX_DISTRO_BYTES
                && name.bytes().all(|b| b.is_ascii_graphic())
        })
        .unwrap_or_else(|| "wsl2".to_string())
}

fn pid_namespace_id() -> u32 {
    std::fs::metadata(PID_NAMESPACE_PATH)
        .ok()
        .and_then(|meta| u32::try_from(meta.ino()).ok())
        .unwrap_or(0)
}

fn send_timeout(timeout_ms: u32) -> libc::timeval {
    libc::timeval {
        tv_sec: libc::time_t::from(timeout_ms.checked_div(MILLIS_PER_SECOND).unwrap_or(0)),
        tv_usec: libc::suseconds_t::from(
            (timeout_ms % MILLIS_PER_SECOND).saturating_mul(MICROS_PER_MILLI),
        ),
    }
}

fn connect_host(args: EnrollArgs) -> Result<File, EnrollFault> {
    #[allow(
        unsafe_code,
        reason = "Create an AF_VSOCK stream socket; the returned descriptor is owned immediately."
    )]
    // SAFETY: socket takes no pointers; a non-negative result is a fresh descriptor owned only here.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(EnrollFault::Connect);
    }
    #[allow(
        unsafe_code,
        reason = "Take ownership of the freshly created socket descriptor."
    )]
    // SAFETY: fd is a valid descriptor returned by socket above and is not used elsewhere.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let timeout = send_timeout(args.timeout_ms);
    let timeval_len = libc::socklen_t::try_from(std::mem::size_of::<libc::timeval>())
        .map_err(|_| EnrollFault::Connect)?;
    for option in [libc::SO_SNDTIMEO, libc::SO_RCVTIMEO] {
        #[allow(
            unsafe_code,
            reason = "Bound blocking send and receive time on the vsock socket."
        )]
        // SAFETY: owned is a live socket and timeout is a valid timeval of the stated size.
        let timeout_rc = unsafe {
            libc::setsockopt(
                owned.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&timeout as *const libc::timeval).cast(),
                timeval_len,
            )
        };
        if timeout_rc != 0 {
            return Err(EnrollFault::Connect);
        }
    }

    let family = libc::sa_family_t::try_from(libc::AF_VSOCK).map_err(|_| EnrollFault::Connect)?;
    let addr = libc::sockaddr_vm {
        svm_family: family,
        svm_reserved1: 0,
        svm_port: args.port,
        svm_cid: libc::VMADDR_CID_HOST,
        svm_zero: [0; 4],
    };
    let addr_len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_vm>())
        .map_err(|_| EnrollFault::Connect)?;
    #[allow(unsafe_code, reason = "Connect the vsock socket to the host daemon.")]
    // SAFETY: owned is a live socket and addr is a fully initialised sockaddr_vm of the stated size.
    let rc = unsafe {
        libc::connect(
            owned.as_raw_fd(),
            (&addr as *const libc::sockaddr_vm).cast(),
            addr_len,
        )
    };
    if rc != 0 {
        return Err(EnrollFault::Connect);
    }
    Ok(File::from(owned))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(parts: &[&str]) -> impl Iterator<Item = String> {
        parts
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn parses_only_the_documented_arguments() {
        let ok = args(&[
            "--enroll-stdin",
            "--vsock-port",
            "1234",
            "--timeout-ms",
            "2000",
            "--session-id",
            "9",
        ]);
        assert_eq!(
            parse_args(ok),
            Ok(EnrollArgs {
                port: 1234,
                timeout_ms: 2000,
                session_id: 9,
            })
        );
        assert_eq!(
            parse_args(args(&["--enroll-stdin"])),
            Err(EnrollFault::Usage)
        );
        let extra = args(&[
            "--enroll-stdin",
            "--vsock-port",
            "1",
            "--timeout-ms",
            "2",
            "--session-id",
            "3",
            "x",
        ]);
        assert_eq!(parse_args(extra), Err(EnrollFault::Usage));
        let bad = args(&[
            "--enroll-stdin",
            "--vsock-port",
            "no",
            "--timeout-ms",
            "2",
            "--session-id",
            "3",
        ]);
        assert_eq!(parse_args(bad), Err(EnrollFault::Usage));
        let missing_session = args(&["--enroll-stdin", "--vsock-port", "1", "--timeout-ms", "2"]);
        assert_eq!(parse_args(missing_session), Err(EnrollFault::Usage));
        let swapped = args(&[
            "--enroll-stdin",
            "--timeout-ms",
            "2",
            "--vsock-port",
            "1",
            "--session-id",
            "3",
        ]);
        assert_eq!(parse_args(swapped), Err(EnrollFault::Usage));
    }

    #[test]
    fn token_must_be_present_and_below_the_frame_limit() {
        assert_eq!(read_token(&b"tok"[..]).expect("token"), b"tok");
        assert_eq!(read_token(&b""[..]), Err(EnrollFault::Token));
        let at_limit = vec![b'a'; MAX_WSL_ENROLL_TOKEN_BYTES];
        assert_eq!(read_token(&at_limit[..]), Err(EnrollFault::Token));
        let over = vec![b'a'; MAX_WSL_ENROLL_TOKEN_BYTES + 5];
        assert_eq!(read_token(&over[..]), Err(EnrollFault::Token));
    }

    #[test]
    fn only_the_hosts_accept_byte_counts_as_enrolled() {
        assert_eq!(await_ack(&mut &[WSL_ACK_ACCEPTED][..]), Ok(()));
        assert_eq!(
            await_ack(&mut &[WSL_ACK_REFUSED][..]),
            Err(EnrollFault::Refused)
        );
        assert_eq!(await_ack(&mut &b"?"[..]), Err(EnrollFault::NoAck));
        assert_eq!(await_ack(&mut &b""[..]), Err(EnrollFault::NoAck));
    }

    #[test]
    fn send_timeout_splits_milliseconds() {
        let t = send_timeout(2_500);
        assert_eq!((t.tv_sec, t.tv_usec), (2, 500_000));
    }
}
