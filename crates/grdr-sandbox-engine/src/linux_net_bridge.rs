// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use crate::SandboxError;
#[cfg(unix)]
use crate::limits::sandbox;

#[cfg(unix)]
use std::collections::BTreeSet;
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::thread::{self, JoinHandle};
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
static BRIDGE_DIR_SEQ: AtomicU64 = AtomicU64::new(1);
/// The (device, inode) of every bridge socket this process has bound and not yet removed.
#[cfg(unix)]
static BRIDGE_SOCKETS: Mutex<BTreeSet<(u64, u64)>> = Mutex::new(BTreeSet::new());

pub const PROXY_BRIDGE_SOCKET_NAME: &str = "proxy.sock";
#[cfg(unix)]
const BRIDGE_DIR_PREFIX: &str = "grdr-bridge-";

#[derive(Debug)]
pub struct LinuxUnixProxyBridge {
    socket_dir: PathBuf,
    socket_path: PathBuf,
    target_port: u16,
    #[cfg(unix)]
    identity: (u64, u64),
    #[cfg(unix)]
    shutdown: Arc<AtomicBool>,
    #[cfg(unix)]
    accept_thread: Option<JoinHandle<()>>,
}

#[cfg(unix)]
fn bridge_io_timeout() -> Duration {
    Duration::from_secs(u64::from(sandbox(|limits| limits.bridge_io_timeout_s)))
}

#[cfg(unix)]
fn accept_poll_interval() -> Duration {
    Duration::from_millis(u64::from(sandbox(|limits| limits.bridge_accept_poll_ms)))
}

#[cfg(unix)]
fn max_active_bridge_conns() -> usize {
    sandbox(|limits| limits.bridge_connections_max) as usize
}

impl LinuxUnixProxyBridge {
    pub fn start(target_port: u16) -> Result<Self, SandboxError> {
        if target_port == 0 {
            return Err(SandboxError::ContainmentSetup(
                "unix proxy bridge requires a non-zero local proxy port".into(),
            ));
        }
        #[cfg(unix)]
        {
            Self::start_unix(target_port)
        }
        #[cfg(not(unix))]
        {
            Err(SandboxError::ContainmentSetup(format!(
                "unix proxy bridge unsupported on non-Unix host (port {target_port})"
            )))
        }
    }

    #[cfg(unix)]
    fn start_unix(target_port: u16) -> Result<Self, SandboxError> {
        let socket_dir = create_private_bridge_dir()?;
        let socket_path = socket_dir.join(PROXY_BRIDGE_SOCKET_NAME);
        let bind_res = (|| -> Result<UnixListener, SandboxError> {
            let listener = UnixListener::bind(&socket_path).map_err(|err| {
                SandboxError::ContainmentSetup(format!(
                    "bind proxy bridge socket `{}`: {err}",
                    socket_path.display()
                ))
            })?;
            fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).map_err(
                |err| SandboxError::ContainmentSetup(format!("chmod proxy bridge socket: {err}")),
            )?;
            listener.set_nonblocking(true).map_err(|err| {
                SandboxError::ContainmentSetup(format!("set proxy bridge nonblocking: {err}"))
            })?;
            Ok(listener)
        })();
        let listener = match bind_res {
            Ok(l) => l,
            Err(err) => {
                let _ = fs::remove_file(&socket_path);
                let _ = fs::remove_dir_all(&socket_dir);
                return Err(err);
            }
        };

        let identity = match fs::symlink_metadata(&socket_path) {
            Ok(meta) => (meta.dev(), meta.ino()),
            Err(err) => {
                let _ = fs::remove_file(&socket_path);
                let _ = fs::remove_dir_all(&socket_dir);
                return Err(SandboxError::ContainmentSetup(format!(
                    "stat proxy bridge socket: {err}"
                )));
            }
        };
        if let Ok(mut known) = BRIDGE_SOCKETS.lock() {
            known.insert(identity);
        }
        let shutdown = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&shutdown);
        let target_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, target_port));
        let handle = thread::Builder::new()
            .name("grdr-net-bridge".into())
            .spawn(move || run_bridge_accept_loop(listener, target_addr, stop_flag))
            .map_err(|err| {
                if let Ok(mut known) = BRIDGE_SOCKETS.lock() {
                    known.remove(&identity);
                }
                let _ = fs::remove_file(&socket_path);
                let _ = fs::remove_dir_all(&socket_dir);
                SandboxError::ContainmentSetup(format!("spawn proxy bridge thread: {err}"))
            })?;

        Ok(Self {
            socket_dir,
            socket_path,
            target_port,
            identity,
            shutdown,
            accept_thread: Some(handle),
        })
    }

    pub fn socket_dir(&self) -> &Path {
        &self.socket_dir
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub const fn target_port(&self) -> u16 {
        self.target_port
    }
}

/// Whether `(device, inode)` is a socket one of this process's proxy bridges bound. A supervisor
/// accepts a UNIX socket only when it is one, so a socket of another origin placed under the
/// bridge directory by a hardlink or a copy does not pass.
#[cfg(unix)]
pub fn is_proxy_bridge_socket(device: u64, inode: u64) -> bool {
    BRIDGE_SOCKETS
        .lock()
        .is_ok_and(|known| known.contains(&(device, inode)))
}

impl Drop for LinuxUnixProxyBridge {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            if let Ok(mut known) = BRIDGE_SOCKETS.lock() {
                known.remove(&self.identity);
            }
            self.shutdown.store(true, Ordering::Release);
            if let Some(handle) = self.accept_thread.take() {
                let _ = handle.join();
            }
        }
        let _ = fs::remove_file(&self.socket_path);
        let _ = fs::remove_dir_all(&self.socket_dir);
    }
}

#[cfg(unix)]
fn is_safe_private_base(dir: &Path, euid: u32) -> bool {
    if dir.starts_with("/tmp") || dir.starts_with("/var/tmp") {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    !meta.file_type().is_symlink()
        && meta.is_dir()
        && meta.uid() == euid
        && (meta.permissions().mode() & 0o077) == 0
}

#[cfg(unix)]
fn resolve_private_bridge_base() -> Result<PathBuf, SandboxError> {
    let euid = crate::linux_sys::current_euid();
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from)
        && is_safe_private_base(&xdg, euid)
    {
        return Ok(xdg);
    }
    let run_user = PathBuf::from(format!("/run/user/{euid}"));
    if is_safe_private_base(&run_user, euid) {
        return Ok(run_user);
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
        && !home.starts_with("/tmp")
        && !home.starts_with("/var/tmp")
        && crate::linux_bwrap::verify_no_symlink_chain(&home, "proxy HOME").is_ok()
        && let Ok(home_meta) = fs::symlink_metadata(&home)
        && !home_meta.file_type().is_symlink()
        && home_meta.is_dir()
        && (home_meta.uid() == euid || home_meta.uid() == 0)
    {
        let local_dir = home.join(".local");
        let state_root = local_dir.join("state");
        let state_dir = state_root.join("grdr");
        if crate::linux_bwrap::verify_no_symlink_chain(&state_dir, "proxy state dir").is_ok() {
            for (step, mode) in [
                (&local_dir, 0o700),
                (&state_root, 0o700),
                (&state_dir, 0o700),
            ] {
                match fs::symlink_metadata(step) {
                    Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        let mut builder = fs::DirBuilder::new();
                        builder.recursive(false).mode(mode);
                        if builder.create(step).is_err() {
                            return Err(SandboxError::ContainmentSetup(format!(
                                "create private proxy state dir `{}` failed",
                                state_dir.display()
                            )));
                        }
                    }
                    _ => {
                        return Err(SandboxError::ContainmentSetup(format!(
                            "unsafe proxy state dir component `{}`",
                            step.display()
                        )));
                    }
                }
            }
            if crate::linux_bwrap::verify_no_symlink_chain(&state_dir, "proxy state dir").is_ok()
                && is_safe_private_base(&state_dir, euid)
            {
                return Ok(state_dir);
            }
        }
    }
    Err(SandboxError::ContainmentSetup(
        "unix proxy bridge requires a private non-/tmp runtime dir (XDG_RUNTIME_DIR or HOME)"
            .into(),
    ))
}

/// Where the proxy bridge sockets of this process live: `<base>/grdr-bridge-<pid>-`, followed by a
/// sequence number, a slash and [`PROXY_BRIDGE_SOCKET_NAME`]. A supervisor allows a tree to connect
/// only to a path of that shape.
#[cfg(unix)]
pub fn proxy_bridge_socket_prefix() -> Result<PathBuf, SandboxError> {
    let base = resolve_private_bridge_base()?;
    Ok(base.join(format!("{BRIDGE_DIR_PREFIX}{}-", std::process::id())))
}

#[cfg(unix)]
fn create_private_bridge_dir() -> Result<PathBuf, SandboxError> {
    let base = resolve_private_bridge_base()?;
    let seq = BRIDGE_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let unique = format!("{BRIDGE_DIR_PREFIX}{}-{seq}", std::process::id());
    let dir = base.join(unique);
    let mut builder = fs::DirBuilder::new();
    builder.recursive(false).mode(0o700);
    builder.create(&dir).map_err(|err| {
        SandboxError::ContainmentSetup(format!(
            "create proxy bridge dir `{}`: {err}",
            dir.display()
        ))
    })?;
    Ok(dir)
}

#[cfg(unix)]
fn run_bridge_accept_loop(
    listener: UnixListener,
    target_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
) {
    let max_conns = max_active_bridge_conns();
    let poll_interval = accept_poll_interval();
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                let current = active.load(Ordering::Acquire);
                if current >= max_conns {
                    drop(stream);
                    continue;
                }
                active.fetch_add(1, Ordering::AcqRel);
                let active_ref = Arc::clone(&active);
                if thread::Builder::new()
                    .name("grdr-net-relay".into())
                    .spawn(move || {
                        let _ = relay_unix_to_loopback(stream, target_addr);
                        active_ref.fetch_sub(1, Ordering::AcqRel);
                    })
                    .is_err()
                {
                    active.fetch_sub(1, Ordering::AcqRel);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(poll_interval);
            }
            Err(_) => break,
        }
    }
}

#[cfg(unix)]
fn relay_unix_to_loopback(unix_stream: UnixStream, target_addr: SocketAddr) -> io::Result<()> {
    let io_timeout = bridge_io_timeout();
    unix_stream.set_nonblocking(false)?;
    unix_stream.set_read_timeout(Some(io_timeout))?;
    unix_stream.set_write_timeout(Some(io_timeout))?;
    let tcp = TcpStream::connect_timeout(&target_addr, io_timeout)?;
    tcp.set_read_timeout(Some(io_timeout))?;
    tcp.set_write_timeout(Some(io_timeout))?;

    let mut unix_reader = unix_stream.try_clone()?;
    let mut tcp_writer = tcp.try_clone()?;
    let mut unix_writer = unix_stream;
    let mut tcp_reader = tcp;

    let forward = thread::spawn(move || {
        let _ = io::copy(&mut unix_reader, &mut tcp_writer);
        let _ = tcp_writer.shutdown(std::net::Shutdown::Write);
    });
    let _ = io::copy(&mut tcp_reader, &mut unix_writer);
    let _ = unix_writer.shutdown(std::net::Shutdown::Write);
    let _ = forward.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    static BRIDGE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn rejects_zero_proxy_port() {
        assert!(matches!(
            LinuxUnixProxyBridge::start(0),
            Err(SandboxError::ContainmentSetup(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn only_a_socket_a_live_bridge_bound_is_known_as_a_bridge_socket() {
        let _guard = BRIDGE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let bridge = LinuxUnixProxyBridge::start(18080).unwrap();
        let meta = fs::symlink_metadata(bridge.socket_path()).unwrap();
        assert!(is_proxy_bridge_socket(meta.dev(), meta.ino()));
        assert!(!is_proxy_bridge_socket(
            meta.dev(),
            meta.ino().wrapping_add(1)
        ));
        assert!(!is_proxy_bridge_socket(
            meta.dev().wrapping_add(1),
            meta.ino()
        ));

        let foreign = bridge.socket_path().with_file_name("foreign.sock");
        let _foreign_listener = UnixListener::bind(&foreign).unwrap();
        let foreign_meta = fs::symlink_metadata(&foreign).unwrap();
        assert!(
            !is_proxy_bridge_socket(foreign_meta.dev(), foreign_meta.ino()),
            "a socket put beside the bridge's is not the bridge's"
        );
    }

    #[cfg(unix)]
    #[test]
    fn relays_unix_socket_traffic_to_loopback_proxy() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let _guard = BRIDGE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = upstream.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut conn, _) = upstream.accept().unwrap();
            let mut buf = [0u8; 4];
            conn.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"PING");
            conn.write_all(b"PONG").unwrap();
        });

        let bridge = LinuxUnixProxyBridge::start(port).unwrap();
        let mut client = UnixStream::connect(bridge.socket_path()).unwrap();
        client.write_all(b"PING").unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"PONG");
        drop(client);
        drop(bridge);
        server.join().unwrap();
    }
}
