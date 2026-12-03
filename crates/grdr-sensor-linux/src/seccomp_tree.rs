// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! What the supervisor takes from a launched tree: bytes of its memory, a duplicate of one of its
//! sockets, and the destination it asked for. Each step checks that the notification is still
//! live, so nothing is read from a process that took the pid over.

use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};
use std::path::Path;

use crate::SensorError;
use crate::fs_safe::current_euid;
use crate::kernel_trust::open_no_symlinks;
use crate::seccomp_broker::{SeccompNotif, notif_id_valid};
use crate::seccomp_connect::{CheckedAddress, ConnectPolicy, encode_sockaddr};

const PTRACE_SCOPE_FILE: &str = "/proc/sys/kernel/yama/ptrace_scope";
const PTRACE_SCOPE_ADMIN_ONLY: u32 = 2;
const PROBE_FD: libc::c_long = 2;
/// `pidfd_open` flag for a pidfd of one thread; it shares its value with `O_EXCL`.
const PIDFD_THREAD: libc::c_long = 0o200;

/// A destination the policy allows, ready for `connect` or `sendto`. For a UNIX path it holds the
/// descriptor that pins the socket, so the address is the descriptor and not a name that could
/// be swapped after the check.
pub(crate) struct Destination {
    _pinned: Option<OwnedFd>,
    pub(crate) sockaddr: Vec<u8>,
}

fn errno_of(err: &std::io::Error) -> i32 {
    err.raw_os_error().unwrap_or(libc::EIO)
}

/// The thread group id in the text of `/proc/<tid>/status`.
fn parse_tgid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Tgid:"))
        .and_then(|rest| rest.trim().parse().ok())
}

/// The notification names a thread, and `pidfd_open` takes a thread group leader, so a call made
/// by any other thread would fail with `EINVAL`.
fn tgid_of(tid: u32) -> Result<u32, i32> {
    let status =
        std::fs::read_to_string(format!("/proc/{tid}/status")).map_err(|err| errno_of(&err))?;
    parse_tgid(&status).ok_or(libc::ESRCH)
}

/// Reads `len` bytes at `addr` in the tree. The notification must still be live before and after.
pub(crate) fn read_target_memory(
    listener: i32,
    notif: &SeccompNotif,
    addr: u64,
    len: usize,
) -> Result<Vec<u8>, i32> {
    if notif.pid == 0 || !notif_id_valid(listener, notif.id) {
        return Err(libc::ENOENT);
    }
    let memory = File::open(format!("/proc/{}/mem", notif.pid)).map_err(|err| errno_of(&err))?;
    let mut bytes = vec![0u8; len];
    memory
        .read_exact_at(&mut bytes, addr)
        .map_err(|_| libc::EFAULT)?;
    if !notif_id_valid(listener, notif.id) {
        return Err(libc::ENOENT);
    }
    Ok(bytes)
}

#[allow(
    unsafe_code,
    reason = "pidfd_open takes a pid and flags and returns a new descriptor that is owned at once"
)]
fn pidfd_open(pid: u32, flags: libc::c_long) -> Result<OwnedFd, i32> {
    // SAFETY: pidfd_open takes a pid and flags and returns a new descriptor or -1.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::c_long::from(pid), flags) };
    let pidfd = i32::try_from(pidfd)
        .ok()
        .filter(|fd| *fd >= 0)
        .ok_or_else(|| errno_of(&std::io::Error::last_os_error()))?;
    // SAFETY: `pidfd` was just returned by the kernel and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(pidfd) })
}

/// A pidfd for the thread that made the call. Kernels from 6.9 open one for the thread itself
/// with `PIDFD_THREAD`; older kernels refuse the flag with `EINVAL` and the pidfd is opened for
/// the thread group, which shares the descriptor table the supervisor reads from.
fn pidfd_of_caller(tid: u32) -> Result<OwnedFd, i32> {
    match pidfd_open(tid, PIDFD_THREAD) {
        Err(libc::EINVAL) => pidfd_open(tgid_of(tid)?, 0),
        other => other,
    }
}

#[allow(
    unsafe_code,
    reason = "pidfd_getfd duplicates the tree's socket; the descriptor is owned at once"
)]
pub(crate) fn duplicate_target_fd(
    listener: i32,
    notif: &SeccompNotif,
    target_fd: i32,
) -> Result<OwnedFd, i32> {
    let pidfd = pidfd_of_caller(notif.pid)?;
    if !notif_id_valid(listener, notif.id) {
        return Err(libc::ENOENT);
    }
    // SAFETY: pidfd_getfd takes a pidfd, a target descriptor number and flags, and returns a new
    // descriptor or -1.
    let socket = unsafe {
        libc::syscall(
            libc::SYS_pidfd_getfd,
            libc::c_long::from(pidfd.as_raw_fd()),
            libc::c_long::from(target_fd),
            0,
        )
    };
    let socket = i32::try_from(socket)
        .ok()
        .filter(|fd| *fd >= 0)
        .ok_or_else(|| errno_of(&std::io::Error::last_os_error()))?;
    // SAFETY: `socket` was just returned by the kernel and nothing else owns it.
    let socket = unsafe { OwnedFd::from_raw_fd(socket) };
    if notif_id_valid(listener, notif.id) {
        Ok(socket)
    } else {
        Err(libc::ENOENT)
    }
}

/// Pins the socket at `requested` and checks what was pinned. The path is opened with `openat2`,
/// which refuses a symlink anywhere on it, as `O_PATH`, and the descriptor is then examined: a
/// socket owned by this user with a single name, one the launcher bound itself, at a place the
/// policy allows. A rename or a symlink put in its place
/// afterwards changes nothing, because the connection goes to the descriptor.
pub(crate) fn open_allowed_unix_socket(
    requested: &Path,
    policy: &ConnectPolicy,
) -> Result<OwnedFd, i32> {
    let pinned = open_no_symlinks(requested, libc::O_PATH | libc::O_CLOEXEC)
        .map_err(|err| errno_of(&err))?;
    let file = File::from(pinned);
    let meta = file.metadata().map_err(|err| errno_of(&err))?;
    if !meta.file_type().is_socket()
        || meta.uid() != current_euid()
        || meta.nlink() != 1
        || !policy.known_sockets.is_known(meta.dev(), meta.ino())
    {
        return Err(libc::EPERM);
    }
    let at = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_err(|err| errno_of(&err))?;
    if !policy.allows_unix(&at) {
        return Err(libc::EPERM);
    }
    Ok(OwnedFd::from(file))
}

/// Makes the checked address something the supervisor can use without trusting a name again.
pub(crate) fn resolve_destination(
    address: &CheckedAddress,
    policy: &ConnectPolicy,
) -> Result<Destination, i32> {
    match address {
        CheckedAddress::Inet(_) => Ok(Destination {
            _pinned: None,
            sockaddr: encode_sockaddr(address).ok_or(libc::EINVAL)?,
        }),
        CheckedAddress::Unix(requested) => {
            let pinned = open_allowed_unix_socket(requested, policy)?;
            let through =
                CheckedAddress::Unix(format!("/proc/self/fd/{}", pinned.as_raw_fd()).into());
            Ok(Destination {
                sockaddr: encode_sockaddr(&through).ok_or(libc::ENAMETOOLONG)?,
                _pinned: Some(pinned),
            })
        }
    }
}

/// Whether a supervisor with this ptrace scope can reach a tree it launched. Scope 2 lets only
/// root attach; 3 lets no one.
fn scope_allows_supervisor(scope: Option<u32>, is_root: bool) -> bool {
    match scope {
        None => true,
        Some(value) if value < PTRACE_SCOPE_ADMIN_ONLY => true,
        Some(value) => value == PTRACE_SCOPE_ADMIN_ONLY && is_root,
    }
}

/// Checks that the supervisor can do its job before a launch relies on it: the ptrace scope lets it
/// read the tree's memory, and `pidfd_open` and `pidfd_getfd` exist and are allowed.
#[allow(
    unsafe_code,
    reason = "a trial pidfd_open and pidfd_getfd on this process; both descriptors are owned at once"
)]
pub fn probe_supervisor_prerequisites() -> Result<(), SensorError> {
    let scope = std::fs::read_to_string(PTRACE_SCOPE_FILE)
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok());
    if !scope_allows_supervisor(scope, current_euid() == 0) {
        return Err(SensorError::KernelProbe {
            path: PTRACE_SCOPE_FILE.into(),
            detail: format!("ptrace scope {scope:?} stops the supervisor from reading the tree"),
        });
    }
    // SAFETY: pidfd_open takes a pid and flags and returns a new descriptor or -1.
    let pidfd = unsafe {
        libc::syscall(
            libc::SYS_pidfd_open,
            libc::c_long::from(std::process::id()),
            0,
        )
    };
    let pidfd = i32::try_from(pidfd)
        .ok()
        .filter(|fd| *fd >= 0)
        .ok_or_else(|| SensorError::KernelProbe {
            path: "pidfd_open".into(),
            detail: std::io::Error::last_os_error().to_string(),
        })?;
    // SAFETY: `pidfd` was just returned by the kernel and nothing else owns it.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
    // SAFETY: pidfd_getfd takes a pidfd, a descriptor number and flags; EBADF for a closed
    // descriptor still proves the call exists.
    let duplicate = unsafe {
        libc::syscall(
            libc::SYS_pidfd_getfd,
            libc::c_long::from(pidfd.as_raw_fd()),
            PROBE_FD,
            0,
        )
    };
    if duplicate >= 0 {
        // SAFETY: the kernel just returned `duplicate` as a descriptor nothing else owns.
        drop(unsafe { OwnedFd::from_raw_fd(i32::try_from(duplicate).unwrap_or(-1)) });
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EBADF) {
        return Ok(());
    }
    Err(SensorError::KernelProbe {
        path: "pidfd_getfd".into(),
        detail: err.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::sync::Arc;

    use super::*;
    use crate::seccomp_connect::UnixSocketRule;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("grdr-tree-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch directory");
        std::fs::canonicalize(dir).expect("scratch path")
    }

    fn bridge_policy(base: &Path, known: &[&Path]) -> ConnectPolicy {
        let identities: BTreeSet<(u64, u64)> = known
            .iter()
            .map(|path| {
                let meta = std::fs::symlink_metadata(path).expect("known socket");
                (meta.dev(), meta.ino())
            })
            .collect();
        ConnectPolicy {
            loopback_ports: Vec::new(),
            unix_sockets: vec![UnixSocketRule {
                prefix: base.join(format!("grdr-bridge-{}-", std::process::id())),
                file_name: "proxy.sock".into(),
            }],
            known_sockets: Arc::new(identities),
        }
    }

    fn bridge_socket(base: &Path) -> (PathBuf, UnixListener) {
        let dir = base.join(format!("grdr-bridge-{}-1", std::process::id()));
        std::fs::create_dir_all(&dir).expect("bridge directory");
        let path = dir.join("proxy.sock");
        let listener = UnixListener::bind(&path).expect("bridge socket");
        (path, listener)
    }

    #[test]
    fn the_thread_group_comes_from_the_status_text() {
        assert_eq!(
            parse_tgid("Name:\tx\nTgid:\t4242\nPid:\t4250\n"),
            Some(4242)
        );
        assert_eq!(parse_tgid("Name:\tx\n"), None);
    }

    #[test]
    fn a_pidfd_opens_for_a_thread_that_is_not_the_group_leader() {
        let worker = std::thread::spawn(|| {
            let task = std::fs::read_link("/proc/thread-self").expect("thread-self link");
            let tid: u32 = task
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.parse().ok())
                .expect("thread id");
            assert_ne!(tid, std::process::id());
            pidfd_of_caller(tid).map(|_| ())
        });
        assert_eq!(worker.join().expect("worker thread"), Ok(()));
    }

    #[test]
    fn this_threads_group_is_this_process() {
        assert_eq!(tgid_of(std::process::id()), Ok(std::process::id()));
    }

    #[test]
    fn the_ptrace_scope_decides_whether_a_supervisor_can_reach_its_tree() {
        assert!(scope_allows_supervisor(None, false));
        assert!(scope_allows_supervisor(Some(1), false));
        assert!(!scope_allows_supervisor(Some(2), false));
        assert!(scope_allows_supervisor(Some(2), true));
        assert!(!scope_allows_supervisor(Some(3), true));
    }

    #[test]
    fn a_socket_swapped_for_a_symlink_after_the_check_is_not_the_one_connected() {
        let base = scratch("swap");
        let (path, genuine) = bridge_socket(&base);
        let policy = bridge_policy(&base, &[&path]);
        let decoy_path = base.join("decoy.sock");
        let decoy = UnixListener::bind(&decoy_path).expect("decoy socket");
        let pinned = open_allowed_unix_socket(&path, &policy).expect("the bridge socket pins");

        std::fs::remove_file(&path).expect("remove the socket name");
        std::os::unix::fs::symlink(&decoy_path, &path).expect("put a symlink in its place");
        assert!(
            open_allowed_unix_socket(&path, &policy).is_err(),
            "a symlink is refused when it is opened"
        );

        let through = format!("/proc/self/fd/{}", pinned.as_raw_fd());
        let _client = UnixStream::connect(&through).expect("connect through the pinned descriptor");
        genuine.set_nonblocking(true).expect("nonblocking");
        decoy.set_nonblocking(true).expect("nonblocking");
        assert!(
            genuine.accept().is_ok(),
            "the connection reached the checked socket"
        );
        assert!(decoy.accept().is_err(), "the decoy saw nothing");
        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn only_a_socket_of_the_allowed_shape_pins() {
        let base = scratch("shape");
        let (path, _listener) = bridge_socket(&base);
        let policy = bridge_policy(&base, &[&path]);
        let elsewhere = base.join("elsewhere.sock");
        let _other = UnixListener::bind(&elsewhere).expect("other socket");
        assert_eq!(
            open_allowed_unix_socket(&elsewhere, &policy).err(),
            Some(libc::EPERM)
        );

        let dir = base.join(format!("grdr-bridge-{}-2", std::process::id()));
        std::fs::create_dir_all(&dir).expect("directory");
        let regular = dir.join("proxy.sock");
        std::fs::write(&regular, b"not a socket").expect("regular file");
        assert_eq!(
            open_allowed_unix_socket(&regular, &policy).err(),
            Some(libc::EPERM)
        );
        assert_eq!(
            open_allowed_unix_socket(&dir.join("absent.sock"), &policy).err(),
            Some(libc::ENOENT)
        );
        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn a_socket_the_launcher_did_not_bind_is_refused_even_hardlinked_into_the_bridge_directory() {
        let base = scratch("link");
        let (path, _listener) = bridge_socket(&base);
        let policy = bridge_policy(&base, &[&path]);
        assert!(
            open_allowed_unix_socket(&path, &policy).is_ok(),
            "the bound socket pins"
        );

        let foreign = base.join("foreign.sock");
        let _foreign_listener = UnixListener::bind(&foreign).expect("foreign socket");
        let second = base.join(format!("grdr-bridge-{}-3", std::process::id()));
        std::fs::create_dir_all(&second).expect("second directory");
        let linked = second.join("proxy.sock");
        std::fs::hard_link(&foreign, &linked).expect("hardlink the foreign socket");
        assert_eq!(
            open_allowed_unix_socket(&linked, &policy).err(),
            Some(libc::EPERM),
            "a foreign socket under the bridge base is not a bridge socket"
        );

        let genuine_link = second.join("again.sock");
        std::fs::hard_link(&path, &genuine_link).expect("hardlink the bound socket");
        assert_eq!(
            open_allowed_unix_socket(&path, &policy).err(),
            Some(libc::EPERM),
            "a socket with two names is refused"
        );
        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn this_host_can_run_the_supervisor() {
        probe_supervisor_prerequisites().expect("pidfd_getfd and the ptrace scope allow it");
    }
}
