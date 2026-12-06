// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The helper's Unix socket. Connections are served one at a time, after the kernel-reported
//! user of the peer is checked against the allowed users. Each connection has one deadline,
//! the request timeout from accept, for reading the request and writing the reply. A request
//! is dropped without touching the HSM once its deadline has passed or its caller has hung
//! up, so a caller that timed out and retried never has its first request run late. The HSM
//! session is shared, so serving in parallel would not be faster. Failure detail goes to
//! stderr; the reply carries only its class.

use std::fs;
use std::io::{ErrorKind, Read};
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use grdr_keys::foreign_key_error;
use grdr_keys::pkcs11_wire::{
    DeadlineStream, HelperReply, HelperRequest, PROTOCOL_VERSION, WireBytes, WireError, read_frame,
    write_frame,
};
use grdr_peer_os::unix_peer::read_unix_socket_peer_ids;
use grdr_ports::{CODE_KEYS_UNAVAILABLE, KeyError};

use crate::hsm::HsmRoot;

/// Owner-only socket when only the helper's own user may connect; otherwise the peer check
/// alone decides, so other users can reach the socket.
const OWNER_ONLY_MODE: u32 = 0o600;
const SHARED_MODE: u32 = 0o666;

pub struct ServeSettings {
    pub socket: PathBuf,
    pub own_uid: u32,
    pub allowed_uids: Vec<u32>,
    pub timeout: Duration,
    pub max_frame_bytes: usize,
}

pub fn bind(settings: &ServeSettings) -> Result<UnixListener, KeyError> {
    clear_stale_socket(&settings.socket)?;
    let listener = UnixListener::bind(&settings.socket).map_err(|e| {
        socket_error(
            &settings.socket,
            &format!("cannot be listened on: {e}"),
            "Check that the socket's directory exists and the helper may write to it.",
        )
    })?;
    let mode = if settings
        .allowed_uids
        .iter()
        .all(|uid| *uid == settings.own_uid)
    {
        OWNER_ONLY_MODE
    } else {
        SHARED_MODE
    };
    fs::set_permissions(&settings.socket, fs::Permissions::from_mode(mode)).map_err(|e| {
        socket_error(
            &settings.socket,
            &format!("cannot have its permissions set: {e}"),
            "Check that the helper owns the socket's directory.",
        )
    })?;
    Ok(listener)
}

pub fn serve(listener: &UnixListener, root: &HsmRoot, settings: &ServeSettings) {
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => serve_one(stream, root, settings),
            Err(e) => eprintln!("{CODE_KEYS_UNAVAILABLE}: accepting a connection failed: {e}"),
        }
    }
}

fn serve_one(stream: UnixStream, root: &HsmRoot, settings: &ServeSettings) {
    let Some(deadline) = Instant::now().checked_add(settings.timeout) else {
        return;
    };
    let mut io = DeadlineStream::new(&stream, deadline);
    let reply = match read_unix_socket_peer_ids(stream.as_fd()) {
        Ok((uid, _)) if settings.allowed_uids.contains(&uid) => {
            let Ok(request) = read_frame::<_, HelperRequest>(&mut io, settings.max_frame_bytes)
            else {
                return;
            };
            if Instant::now() >= deadline || !caller_waiting(&stream) {
                eprintln!(
                    "{CODE_KEYS_UNAVAILABLE}: dropped a {} request whose caller stopped waiting",
                    op_name(&request)
                );
                return;
            }
            answer(root, request)
        }
        Ok((uid, _)) => refuse(&KeyError::invalid(
            format!("User {uid} may not use the PKCS#11 helper."),
            "Run the server as the helper's user, or add its uid with --allow-uid.",
        )),
        Err(e) => refuse(&KeyError::invalid(
            format!("The PKCS#11 helper could not identify its caller: {e}."),
            "Connect over the helper's Unix socket on the same host.",
        )),
    };
    let _ = write_frame(&mut io, &reply, settings.max_frame_bytes);
}

fn answer(root: &HsmRoot, request: HelperRequest) -> HelperReply {
    let op = op_name(&request);
    let result = match request {
        HelperRequest::Describe => Ok(HelperReply::Described {
            protocol: PROTOCOL_VERSION,
            key_ref: root.key_ref().to_owned(),
        }),
        HelperRequest::Wrap {
            key_ref,
            aad,
            secret,
        } => same_key(root, &key_ref)
            .and_then(|()| root.wrap(aad.expose(), secret.expose()))
            .map(|ciphertext| HelperReply::Wrapped { ciphertext }),
        HelperRequest::Unwrap {
            key_ref,
            aad,
            ciphertext,
        } => same_key(root, &key_ref)
            .and_then(|()| root.unwrap(aad.expose(), &ciphertext))
            .map(|secret| HelperReply::Unwrapped {
                secret: WireBytes::copy_of(&secret),
            }),
        HelperRequest::Rotate { key_ref } => same_key(root, &key_ref)
            .and_then(|()| root.rotate())
            .map(|version| HelperReply::Rotated { version }),
    };
    result.unwrap_or_else(|e| {
        eprintln!("grdr-keys-pkcs11: {op} failed: {e} {}", e.error.next_step);
        refuse(&e)
    })
}

fn op_name(request: &HelperRequest) -> &'static str {
    match request {
        HelperRequest::Describe => "describe",
        HelperRequest::Wrap { .. } => "wrap",
        HelperRequest::Unwrap { .. } => "unwrap",
        HelperRequest::Rotate { .. } => "rotate",
    }
}

/// Whether the caller is still waiting for the reply: it sends one request and then only
/// reads, so a readable end of stream means it gave up, and more bytes break the protocol.
fn caller_waiting(stream: &UnixStream) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let mut probe = [0u8; 1];
    let mut reader = stream;
    let waiting = matches!(reader.read(&mut probe), Err(e) if e.kind() == ErrorKind::WouldBlock);
    stream.set_nonblocking(false).is_ok() && waiting
}

fn same_key(root: &HsmRoot, key_ref: &str) -> Result<(), KeyError> {
    if key_ref == root.key_ref() {
        Ok(())
    } else {
        Err(foreign_key_error())
    }
}

fn refuse(err: &KeyError) -> HelperReply {
    HelperReply::Failed(WireError::from(err))
}

/// Removes a socket left by a stopped helper. A live helper, or a path that is not a socket,
/// is left alone and stops this one from starting.
fn clear_stale_socket(path: &Path) -> Result<(), KeyError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(socket_error(
                path,
                &format!("cannot be inspected: {e}"),
                "Check the permissions of the socket's directory.",
            ));
        }
    };
    if !meta.file_type().is_socket() {
        return Err(socket_error(
            path,
            "exists and is not a socket; the helper will not replace it",
            "Point --socket at a path of its own.",
        ));
    }
    if UnixStream::connect(path).is_ok() {
        return Err(socket_error(
            path,
            "is already served by another PKCS#11 helper",
            "Stop the other helper, or give this one its own --socket.",
        ));
    }
    fs::remove_file(path).map_err(|e| {
        socket_error(
            path,
            &format!("is left from a stopped helper and cannot be removed: {e}"),
            "Remove the stale socket.",
        )
    })
}

fn socket_error(path: &Path, problem: &str, next_step: &str) -> KeyError {
    KeyError::invalid(format!("Socket {} {problem}.", path.display()), next_step)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn a_caller_that_hung_up_or_sent_more_is_not_served() {
        let (server, client) = UnixStream::pair().unwrap();
        assert!(caller_waiting(&server));
        drop(client);
        assert!(!caller_waiting(&server));

        let (server, mut client) = UnixStream::pair().unwrap();
        client.write_all(b"x").unwrap();
        assert!(!caller_waiting(&server));
    }
}
