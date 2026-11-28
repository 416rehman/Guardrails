// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use crate::SandboxError;

#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(unix)]
use std::thread::{self, JoinHandle};
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
static BRIDGE_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub struct LinuxUnixProxyBridge {
    socket_dir: PathBuf,
    socket_path: PathBuf,
    target_port: u16,
    #[cfg(unix)]
    shutdown: Arc<AtomicBool>,
    #[cfg(unix)]
    accept_thread: Option<JoinHandle<()>>,
}

#[cfg(unix)]
fn bridge_io_timeout() -> Duration {
    let secs = crate::policy::embedded_limit_u64("uplink.schedule", "spine_max_interval_s")
        .unwrap_or(30)
        .clamp(5, 120);
    Duration::from_secs(secs)
}

#[cfg(unix)]
fn accept_poll_interval() -> Duration {
    let ms = crate::policy::embedded_limit_u64("endpoint.latency_ms", "hook_linux_p50")
        .unwrap_or(10)
        .clamp(5, 100);
    Duration::from_millis(ms)
}

#[cfg(unix)]
fn max_active_bridge_conns() -> usize {
    crate::policy::embedded_limit_u64("broker", "max_worker_threads")
        .and_then(|v| usize::try_from(v.saturating_mul(4)).ok())
        .unwrap_or(32)
        .clamp(8, 128)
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
        let socket_path = socket_dir.join("proxy.sock");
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

        let shutdown = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&shutdown);
        let target_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, target_port));
        let handle = thread::Builder::new()
            .name("grdr-net-bridge".into())
            .spawn(move || run_bridge_accept_loop(listener, target_addr, stop_flag))
            .map_err(|err| {
                let _ = fs::remove_file(&socket_path);
                let _ = fs::remove_dir_all(&socket_dir);
                SandboxError::ContainmentSetup(format!("spawn proxy bridge thread: {err}"))
            })?;

        Ok(Self {
            socket_dir,
            socket_path,
            target_port,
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

impl Drop for LinuxUnixProxyBridge {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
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

#[cfg(unix)]
fn create_private_bridge_dir() -> Result<PathBuf, SandboxError> {
    let base = resolve_private_bridge_base()?;
    let seq = BRIDGE_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let unique = format!("grdr-bridge-{}-{seq}", std::process::id());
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

    #[test]
    fn rejects_zero_proxy_port() {
        assert!(matches!(
            LinuxUnixProxyBridge::start(0),
            Err(SandboxError::ContainmentSetup(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn relays_unix_socket_traffic_to_loopback_proxy() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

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
