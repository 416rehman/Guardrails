// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The helper's Unix socket. Connections are served one at a time, each bounded by the
//! request timeout, after the kernel-reported user of the peer is checked against the
//! allowed users. The HSM session is shared, so serving in parallel would not be faster.

use std::fs;
use std::io::ErrorKind;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use grdr_keys::foreign_key_error;
use grdr_keys::pkcs11_wire::{
    HelperReply, HelperRequest, PROTOCOL_VERSION, WireBytes, WireError, read_frame, write_frame,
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

pub fn bind(settings: &ServeSettings) -> Result<UnixListener, String> {
    clear_stale_socket(&settings.socket)?;
    let listener = UnixListener::bind(&settings.socket)
        .map_err(|e| format!("cannot listen on {}: {e}", settings.socket.display()))?;
    let mode = if settings
        .allowed_uids
        .iter()
        .all(|uid| *uid == settings.own_uid)
    {
        OWNER_ONLY_MODE
    } else {
        SHARED_MODE
    };
    fs::set_permissions(&settings.socket, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("cannot set {} permissions: {e}", settings.socket.display()))?;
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

fn serve_one(mut stream: UnixStream, root: &HsmRoot, settings: &ServeSettings) {
    let timeout = Some(settings.timeout);
    if stream
        .set_read_timeout(timeout)
        .and_then(|()| stream.set_write_timeout(timeout))
        .is_err()
    {
        return;
    }
    let reply = match read_unix_socket_peer_ids(stream.as_fd()) {
        Ok((uid, _)) if settings.allowed_uids.contains(&uid) => {
            match read_frame::<_, HelperRequest>(&mut stream, settings.max_frame_bytes) {
                Ok(request) => answer(root, request),
                Err(_) => return,
            }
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
    let _ = write_frame(&mut stream, &reply, settings.max_frame_bytes);
}

fn answer(root: &HsmRoot, request: HelperRequest) -> HelperReply {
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
    result.unwrap_or_else(|e| refuse(&e))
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
fn clear_stale_socket(path: &Path) -> Result<(), String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("cannot inspect {}: {e}", path.display())),
    };
    if !meta.file_type().is_socket() {
        return Err(format!(
            "{} exists and is not a socket; refusing to replace it",
            path.display()
        ));
    }
    if UnixStream::connect(path).is_ok() {
        return Err(format!(
            "another PKCS#11 helper is already serving {}",
            path.display()
        ));
    }
    fs::remove_file(path).map_err(|e| format!("cannot remove stale {}: {e}", path.display()))
}
