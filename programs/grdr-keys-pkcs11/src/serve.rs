// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The helper's Unix socket. Connections are served one at a time, after the kernel-reported
//! user of the peer is checked against the allowed users. Each connection has one deadline,
//! the request timeout from accept, for reading the request and writing the reply. A request
//! is dropped without touching the HSM once its deadline has passed or its caller has hung
//! up, so a caller that timed out and retried never has its first request run late. The HSM
//! session is shared, so serving in parallel would not be faster. Failure detail goes to
//! stderr; the reply carries only its class.

use std::fs::{self, DirBuilder};
use std::io::{ErrorKind, Read};
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use grdr_keys::foreign_key_error;
use grdr_keys::pkcs11_wire::{
    DeadlineStream, HelperReply, HelperRequest, PROTOCOL_VERSION, WireBytes, WireError, read_frame,
    write_frame,
};
use grdr_peer_os::fs_open::check_no_ancestor_symlinks;
use grdr_peer_os::unix_peer::{
    current_effective_ids, inspect_unix_directory_live, read_unix_socket_peer_ids,
    refresh_unix_directory_post_check,
};
use grdr_ports::{CODE_KEYS_UNAVAILABLE, KeyError};
use grdr_wire::endpoint::{PathExpectation, check_directory_path};
use grdr_wire::peer_auth::Profile;

use crate::hsm::HsmRoot;

const OWNER_ONLY_MODE: u32 = 0o600;
const GROUP_MODE: u32 = 0o660;
const OWNER_DIR_MODE: u32 = 0o700;
const GROUP_DIR_MODE: u32 = 0o750;
const STAGE_ATTEMPTS: usize = 16;

static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

pub struct ServeSettings {
    pub socket: PathBuf,
    pub own_uid: u32,
    pub allowed_uids: Vec<u32>,
    pub timeout: Duration,
    pub max_frame_bytes: usize,
}

struct StageDir(PathBuf);

impl Drop for StageDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn bind(settings: &ServeSettings) -> Result<UnixListener, KeyError> {
    if !settings.socket.is_absolute() {
        return Err(socket_error(
            &settings.socket,
            "must be an absolute path",
            "Pass an absolute --socket path without `.` or `..` segments.",
        ));
    }
    check_no_ancestor_symlinks(&settings.socket).map_err(|e| {
        socket_error(
            &settings.socket,
            &format!("has an unsafe path: {e}"),
            "Place --socket in a real directory with no symbolic links or traversal segments.",
        )
    })?;
    let parent = settings
        .socket
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            socket_error(
                &settings.socket,
                "has no parent directory",
                "Pass a full file path for --socket.",
            )
        })?;
    if settings.socket.file_name().is_none() {
        return Err(socket_error(
            &settings.socket,
            "has no socket filename",
            "Pass a socket filename under its directory.",
        ));
    }

    let owner_only = is_owner_only(settings);
    let mode = if owner_only {
        OWNER_ONLY_MODE
    } else {
        GROUP_MODE
    };
    let dir_mode = if owner_only {
        OWNER_DIR_MODE
    } else {
        GROUP_DIR_MODE
    };
    verify_parent_dir(&settings.socket, parent, dir_mode)?;
    clear_stale_socket(&settings.socket)?;
    bind_staged(&settings.socket, parent, mode)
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

fn is_owner_only(settings: &ServeSettings) -> bool {
    settings
        .allowed_uids
        .iter()
        .all(|uid| *uid == settings.own_uid)
}

fn verify_parent_dir(socket: &Path, parent: &Path, create_mode: u32) -> Result<(), KeyError> {
    check_no_ancestor_symlinks(parent).map_err(|e| {
        socket_error(
            socket,
            &format!("has an unsafe parent directory: {e}"),
            "Place --socket in a real directory with no symbolic links.",
        )
    })?;
    if matches!(fs::symlink_metadata(parent), Err(e) if e.kind() == ErrorKind::NotFound) {
        DirBuilder::new()
            .recursive(true)
            .mode(create_mode)
            .create(parent)
            .map_err(|e| {
                socket_error(
                    socket,
                    &format!("could not create its parent directory: {e}"),
                    "Create the socket directory with owner-only or group-restricted permissions.",
                )
            })?;
    }
    let (own_uid, own_gid) = current_effective_ids().ok_or_else(|| {
        KeyError::invalid(
            "The helper cannot read its own user.",
            "Run grdr-keys-pkcs11 as an ordinary service user.",
        )
    })?;
    let mut facts = inspect_unix_directory_live(parent).map_err(|e| {
        socket_error(
            socket,
            &format!("has an unsafe parent directory: {e}"),
            "Check that the socket directory and its ancestors exist and are owned by the \
             helper or root.",
        )
    })?;
    refresh_unix_directory_post_check(&mut facts, parent).map_err(|e| {
        socket_error(
            socket,
            &format!("parent directory changed during checks: {e}"),
            "Ensure no concurrent process is modifying the socket directory.",
        )
    })?;
    check_directory_path(
        &facts,
        &PathExpectation {
            profile: Profile::User,
            trusted_owner_uids: vec![0, own_uid],
            trusted_group_gids: vec![0, own_gid],
            allow_world_writable_socket_leaf: false,
        },
    )
    .map_err(|e| {
        socket_error(
            socket,
            &format!("has an unsafe parent directory: {e}"),
            "Place --socket in a non-world-writable directory owned by the helper or root.",
        )
    })
}

/// Removes a socket left by a stopped helper only when a connect probe reports `ConnectionRefused`.
/// Any active listener, non-socket, symlink, or ambiguous probe error leaves the path untouched.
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
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(socket_error(
            path,
            "exists and is not a socket; the helper will not replace it",
            "Point --socket at a path of its own.",
        ));
    }
    match UnixStream::connect(path) {
        Ok(_) => Err(socket_error(
            path,
            "is already served by another PKCS#11 helper",
            "Stop the other helper, or give this one its own --socket.",
        )),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(rem) if rem.kind() == ErrorKind::NotFound => Ok(()),
            Err(rem) => Err(socket_error(
                path,
                &format!("is left from a stopped helper and cannot be removed: {rem}"),
                "Remove the stale socket.",
            )),
        },
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(socket_error(
            path,
            &format!("cannot be verified as stale: {e}"),
            "Stop any running helper or inspect the socket before restarting.",
        )),
    }
}

/// Binds inside an `0o700` staging directory, sets the target socket permissions (`0o600` or
/// `0o660`), and renames into `socket` so the path never exists under process `umask`.
fn bind_staged(socket: &Path, parent: &Path, mode: u32) -> Result<UnixListener, KeyError> {
    let stage = create_stage_dir(socket, parent)?;
    let stage_sock = stage.0.join("s");
    let listener = UnixListener::bind(&stage_sock).map_err(|e| {
        let hint = if e.kind() == ErrorKind::InvalidInput {
            "Use a shorter --socket path."
        } else {
            "Check that the socket's directory exists and the helper may write to it."
        };
        socket_error(socket, &format!("cannot be listened on: {e}"), hint)
    })?;
    fs::set_permissions(&stage_sock, fs::Permissions::from_mode(mode)).map_err(|e| {
        socket_error(
            socket,
            &format!("cannot have its permissions set: {e}"),
            "Check that the helper owns the socket's directory.",
        )
    })?;
    fs::rename(&stage_sock, socket).map_err(|e| {
        socket_error(
            socket,
            &format!("cannot be published from its staging directory: {e}"),
            "Check that the helper owns the socket's directory.",
        )
    })?;
    Ok(listener)
}

fn create_stage_dir(socket: &Path, parent: &Path) -> Result<StageDir, KeyError> {
    for _ in 0..STAGE_ATTEMPTS {
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = parent.join(format!(".s-{}-{seq}", std::process::id()));
        match DirBuilder::new().mode(OWNER_DIR_MODE).create(&dir) {
            Ok(()) => return Ok(StageDir(dir)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(socket_error(
                    socket,
                    &format!("cannot create staging directory: {e}"),
                    "Check that the helper may write to the socket's directory.",
                ));
            }
        }
    }
    Err(socket_error(
        socket,
        "cannot create a unique staging directory",
        "Remove stale `.s-*` staging directories in the socket's parent directory.",
    ))
}

fn socket_error(path: &Path, problem: &str, next_step: &str) -> KeyError {
    KeyError::invalid(format!("Socket {} {problem}.", path.display()), next_step)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
            let base = ["XDG_RUNTIME_DIR", "HOME"]
                .into_iter()
                .find_map(|key| {
                    std::env::var_os(key).and_then(|val| {
                        let p = PathBuf::from(val);
                        (!p.as_os_str().is_empty()
                            && p.is_absolute()
                            && p.is_dir()
                            && p.to_string_lossy().len() <= 65)
                            .then_some(p)
                    })
                })
                .unwrap_or_else(std::env::temp_dir);
            let dir = base.join(format!("gp-srv-{}-{seq}", std::process::id()));
            DirBuilder::new()
                .recursive(true)
                .mode(OWNER_DIR_MODE)
                .create(&dir)
                .unwrap();
            Self(dir)
        }

        fn socket(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            assert!(
                path.to_string_lossy().len() < 100,
                "test socket path exceeds 100 bytes: {}",
                path.display()
            );
            path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn settings_for(socket: PathBuf, allow_extra_uid: bool) -> ServeSettings {
        let (own_uid, _) = current_effective_ids().unwrap();
        let allowed_uids = if allow_extra_uid {
            vec![own_uid, own_uid.saturating_add(1)]
        } else {
            vec![own_uid]
        };
        ServeSettings {
            socket,
            own_uid,
            allowed_uids,
            timeout: Duration::from_secs(1),
            max_frame_bytes: 4096,
        }
    }

    fn leftover_stage_dirs(parent: &Path) -> usize {
        fs::read_dir(parent)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".s-"))
            .count()
    }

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

    #[test]
    fn bind_uses_0600_for_owner_only_and_0660_when_uids_are_allowed() {
        let dir = TestDir::new();
        let owner_sock = dir.socket("owner.sock");
        let l1 = bind(&settings_for(owner_sock.clone(), false)).unwrap();
        let m1 = fs::symlink_metadata(&owner_sock)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(m1, OWNER_ONLY_MODE);
        assert_eq!(leftover_stage_dirs(&dir.0), 0);
        drop(l1);

        let group_sock = dir.socket("group.sock");
        let l2 = bind(&settings_for(group_sock.clone(), true)).unwrap();
        let m2 = fs::symlink_metadata(&group_sock)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(m2, GROUP_MODE);
        assert_eq!(leftover_stage_dirs(&dir.0), 0);
        drop(l2);
    }

    #[test]
    fn bind_rejects_world_writable_and_symlink_parents() {
        let dir = TestDir::new();
        let open_dir = dir.0.join("open");
        fs::create_dir(&open_dir).unwrap();
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(bind(&settings_for(open_dir.join("k.sock"), false)).is_err());
        let _ = fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o700));

        let real_dir = dir.0.join("real");
        fs::create_dir(&real_dir).unwrap();
        let link_dir = dir.0.join("link");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
        assert!(bind(&settings_for(link_dir.join("k.sock"), false)).is_err());

        assert!(bind(&settings_for(PathBuf::from("relative.sock"), false)).is_err());
    }

    #[test]
    fn bind_replaces_connection_refused_stale_socket_and_preserves_active_or_unprobeable_sockets() {
        let dir = TestDir::new();
        let sock = dir.socket("k.sock");

        let stale_listener = UnixListener::bind(&sock).unwrap();
        drop(stale_listener);
        let rebound = bind(&settings_for(sock.clone(), false)).unwrap();
        assert!(fs::symlink_metadata(&sock).unwrap().file_type().is_socket());

        assert!(bind(&settings_for(sock.clone(), false)).is_err());
        assert!(fs::symlink_metadata(&sock).is_ok());
        drop(rebound);

        let (own_uid, _) = current_effective_ids().unwrap();
        if own_uid != 0 {
            let unprobeable = dir.socket("denied.sock");
            let live = UnixListener::bind(&unprobeable).unwrap();
            fs::set_permissions(&unprobeable, fs::Permissions::from_mode(0o000)).unwrap();
            assert!(bind(&settings_for(unprobeable.clone(), false)).is_err());
            assert!(
                fs::symlink_metadata(&unprobeable).is_ok(),
                "PermissionDenied probe must not unlink the socket"
            );
            let _ = fs::set_permissions(&unprobeable, fs::Permissions::from_mode(0o600));
            drop(live);
        }

        let regular = dir.0.join("regular");
        fs::write(&regular, b"keep").unwrap();
        assert!(bind(&settings_for(regular.clone(), false)).is_err());
        assert_eq!(fs::read(&regular).unwrap(), b"keep");
    }
}
