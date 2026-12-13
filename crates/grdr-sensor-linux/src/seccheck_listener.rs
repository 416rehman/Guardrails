// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The `SOCK_SEQPACKET` socket the gVisor remote sink connects to. The socket sits in a directory
//! only its owner can enter and accepts peers running as that owner or as root, which is how
//! `runsc` runs. Each connection is one sandbox: [`SeccheckConnection::handshake`] answers its
//! version, then [`SeccheckConnection::receive`] returns one packet at a time.

#![deny(clippy::arithmetic_side_effects)]

use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use socket2::{Domain, SockAddr, Socket, Type};

use crate::SensorError;
use crate::fs_safe::{
    current_euid, verify_ancestor_chain_non_symlink, verify_non_symlink_dir,
    verify_unix_owner_and_mode, verify_unix_stream_peer_owner,
};
use crate::seccheck_wire::{SeccheckFrame, decode_frame, decode_handshake, encode_handshake};

const LISTEN_BACKLOG: i32 = 64;

#[derive(Debug)]
pub struct SeccheckListener {
    socket_path: PathBuf,
    socket: Socket,
}

/// A sandbox that connected and passed the owner check, before any buffer is allocated for it.
#[derive(Debug)]
pub struct SeccheckPeer {
    socket: Socket,
    pid: i32,
}

/// Ends one sandbox's stream from another thread.
#[derive(Debug)]
pub struct SeccheckStopper {
    socket: Socket,
}

/// One sandbox's stream. `buffer` is one byte longer than the largest packet admitted, so a
/// packet the kernel had to cut short is seen as too long rather than decoded in part.
#[derive(Debug)]
pub struct SeccheckConnection {
    socket: Socket,
    buffer: Vec<u8>,
    frame_max_bytes: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Received {
    Frame(SeccheckFrame),
    /// Nothing arrived within the read timeout; the connection stays open.
    Idle,
    /// One packet was too long or not a point; the stream goes on.
    Rejected(SensorError),
    /// The sandbox closed its end: it has exited.
    Closed,
}

/// What one read returned: the length of a whole packet in the buffer, or why there is none.
enum Packet {
    Data(usize),
    Oversized,
    Idle,
    Closed,
}

fn seccheck_error(detail: impl Into<String>) -> SensorError {
    SensorError::SeccheckParse {
        detail: detail.into(),
    }
}

fn prepare_private_parent(parent: &Path) -> Result<(), SensorError> {
    use std::os::unix::fs::DirBuilderExt;
    verify_ancestor_chain_non_symlink(parent, true, "seccheck socket parent")?;
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    if let Err(err) = builder.create(parent)
        && err.kind() != ErrorKind::AlreadyExists
    {
        return Err(seccheck_error(format!(
            "create seccheck socket parent: {err}"
        )));
    }
    verify_non_symlink_dir(parent, "seccheck socket dir")?;
    let meta = std::fs::symlink_metadata(parent)
        .map_err(|err| seccheck_error(format!("stat seccheck socket parent: {err}")))?;
    verify_unix_owner_and_mode(
        &meta,
        current_euid(),
        0o077,
        parent,
        "seccheck socket parent",
    )
}

/// A socket left by an earlier run is replaced; anything else at the path is refused.
fn remove_stale_socket(socket_path: &Path) -> Result<(), SensorError> {
    use std::os::unix::fs::FileTypeExt;
    let Ok(meta) = std::fs::symlink_metadata(socket_path) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(seccheck_error(format!(
            "refusing to replace non-socket seccheck path `{}`",
            socket_path.display()
        )));
    }
    std::fs::remove_file(socket_path).map_err(|err| {
        seccheck_error(format!(
            "unlink stale seccheck socket `{}`: {err}",
            socket_path.display()
        ))
    })
}

impl SeccheckListener {
    pub fn bind(socket_path: &Path) -> Result<Self, SensorError> {
        use std::os::unix::fs::PermissionsExt;
        let parent = socket_path
            .parent()
            .ok_or_else(|| seccheck_error("seccheck socket path needs a parent directory"))?;
        prepare_private_parent(parent)?;
        remove_stale_socket(socket_path)?;
        let io = |what: &str, err: std::io::Error| {
            seccheck_error(format!(
                "{what} seccheck socket `{}`: {err}",
                socket_path.display()
            ))
        };
        let socket = Socket::new(Domain::UNIX, Type::SEQPACKET.cloexec(), None)
            .map_err(|err| io("create", err))?;
        let address = SockAddr::unix(socket_path).map_err(|err| io("address", err))?;
        socket.bind(&address).map_err(|err| io("bind", err))?;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|err| io("chmod", err))?;
        socket
            .listen(LISTEN_BACKLOG)
            .map_err(|err| io("listen", err))?;
        socket
            .set_nonblocking(true)
            .map_err(|err| io("set nonblocking", err))?;
        Ok(Self {
            socket_path: socket_path.to_path_buf(),
            socket,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Takes one waiting sandbox, or `None` when none waits. A peer that is neither this
    /// process's owner nor root is refused and closed. Nothing is allocated for the peer until
    /// [`SeccheckPeer::into_connection`], so a peer over the caller's bound costs no buffer.
    pub fn accept(&self) -> Result<Option<SeccheckPeer>, SensorError> {
        let socket = match self.socket.accept() {
            Ok((socket, _)) => socket,
            Err(err) if err.kind() == ErrorKind::WouldBlock => return Ok(None),
            Err(err) => return Err(seccheck_error(format!("accept seccheck peer: {err}"))),
        };
        let pid = verify_unix_stream_peer_owner(&socket, "seccheck peer")?;
        Ok(Some(SeccheckPeer { socket, pid }))
    }
}

impl SeccheckPeer {
    /// The peer's pid as the kernel recorded it at `connect`, in this process's pid namespace.
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Makes the peer a stream: blocking reads that wait at most `read_timeout`, into a buffer
    /// one byte longer than `frame_max_bytes`.
    pub fn into_connection(
        self,
        read_timeout: Duration,
        frame_max_bytes: usize,
    ) -> Result<SeccheckConnection, SensorError> {
        self.socket
            .set_nonblocking(false)
            .and_then(|()| self.socket.set_read_timeout(Some(read_timeout)))
            .map_err(|err| seccheck_error(format!("configure seccheck peer: {err}")))?;
        Ok(SeccheckConnection {
            socket: self.socket,
            buffer: vec![0; frame_max_bytes.saturating_add(1)],
            frame_max_bytes,
        })
    }
}

impl SeccheckStopper {
    /// Shuts the stream down both ways, so a read blocked on it returns at once.
    pub fn stop(&self) {
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
    }
}

impl Drop for SeccheckListener {
    /// A socket that cannot be removed now is replaced by the next [`SeccheckListener::bind`].
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl SeccheckConnection {
    /// A handle that ends this stream from another thread.
    pub fn stopper(&self) -> Result<SeccheckStopper, SensorError> {
        self.socket
            .try_clone()
            .map(|socket| SeccheckStopper { socket })
            .map_err(|err| seccheck_error(format!("clone seccheck peer: {err}")))
    }

    /// Reads the sandbox's handshake and answers with this consumer's version.
    pub fn handshake(&mut self) -> Result<(), SensorError> {
        let Packet::Data(len) = self.read_packet()? else {
            return Err(seccheck_error("seccheck peer sent no handshake in time"));
        };
        decode_handshake(self.buffer.get(..len).unwrap_or_default())?;
        (&self.socket)
            .write_all(&encode_handshake())
            .map_err(|err| seccheck_error(format!("answer seccheck handshake: {err}")))
    }

    pub fn receive(&mut self) -> Result<Received, SensorError> {
        match self.read_packet()? {
            Packet::Data(len) => Ok(
                match decode_frame(self.buffer.get(..len).unwrap_or_default()) {
                    Ok(frame) => Received::Frame(frame),
                    Err(err) => Received::Rejected(err),
                },
            ),
            Packet::Oversized => Ok(Received::Rejected(seccheck_error(format!(
                "seccheck packet exceeds {} bytes",
                self.frame_max_bytes
            )))),
            Packet::Idle => Ok(Received::Idle),
            Packet::Closed => Ok(Received::Closed),
        }
    }

    fn read_packet(&mut self) -> Result<Packet, SensorError> {
        let read = match (&self.socket).read(&mut self.buffer) {
            Ok(0) => return Ok(Packet::Closed),
            Ok(read) => read,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Ok(Packet::Idle);
            }
            Err(err) => return Err(seccheck_error(format!("read seccheck packet: {err}"))),
        };
        if read > self.frame_max_bytes {
            return Ok(Packet::Oversized);
        }
        Ok(Packet::Data(read))
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use super::*;
    use crate::seccheck_wire::{
        Handshake, MESSAGE_SYSCALL_OPEN, Open, SeccheckPoint, encode_frame,
    };
    use prost::Message;

    fn socket_dir(name: &str) -> PathBuf {
        let base = std::fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir");
        let dir = base.join(format!("grdr-seccheck-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn sandbox(path: &Path) -> Socket {
        let socket = Socket::new(Domain::UNIX, Type::SEQPACKET, None).expect("sandbox socket");
        socket
            .connect(&SockAddr::unix(path).expect("address"))
            .expect("connect");
        socket
    }

    fn accept(listener: &SeccheckListener, frame_max: usize) -> SeccheckConnection {
        for _ in 0..100 {
            if let Some(peer) = listener.accept().expect("accept") {
                assert_eq!(
                    peer.pid(),
                    i32::try_from(std::process::id()).expect("pid"),
                    "the peer pid comes from SO_PEERCRED"
                );
                return peer
                    .into_connection(Duration::from_millis(200), frame_max)
                    .expect("connection");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the sandbox never connected");
    }

    #[test]
    fn a_sandbox_handshakes_then_streams_points_until_it_closes() {
        let dir = socket_dir("stream");
        let path = dir.join("seccheck.sock");
        let listener = SeccheckListener::bind(&path).expect("bind");
        assert!(listener.accept().unwrap().is_none());
        let peer = sandbox(&path);
        let mut connection = accept(&listener, 4096);

        (&peer)
            .write_all(&Handshake { version: 1 }.encode_to_vec())
            .unwrap();
        connection.handshake().expect("handshake");
        let mut answer = [0u8; 16];
        let read = (&peer).read(&mut answer).unwrap();
        assert_eq!(Handshake::decode(&answer[..read]).unwrap().version, 1);

        let open = Open {
            pathname: "/etc/passwd".into(),
            ..Open::default()
        };
        (&peer)
            .write_all(&encode_frame(MESSAGE_SYSCALL_OPEN, 2, &open))
            .unwrap();
        assert_eq!(
            connection.receive().unwrap(),
            Received::Frame(SeccheckFrame {
                dropped_count: 2,
                point: SeccheckPoint::Open(open),
            })
        );
        assert_eq!(connection.receive().unwrap(), Received::Idle);
        drop(peer);
        assert_eq!(connection.receive().unwrap(), Received::Closed);
        drop(listener);
        assert!(!path.exists(), "the listener removes its socket");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_wrong_version_and_an_oversized_packet_are_refused() {
        let dir = socket_dir("refuse");
        let path = dir.join("seccheck.sock");
        let listener = SeccheckListener::bind(&path).expect("bind");
        let peer = sandbox(&path);
        let mut connection = accept(&listener, 64);
        (&peer)
            .write_all(&Handshake { version: 9 }.encode_to_vec())
            .unwrap();
        assert!(connection.handshake().is_err());
        (&peer).write_all(&[0u8; 65]).unwrap();
        assert!(matches!(
            connection.receive(),
            Ok(Received::Rejected(SensorError::SeccheckParse { .. }))
        ));
        (&peer).write_all(&[8, 0, 7, 0, 0, 0, 0, 0, 0xFF]).unwrap();
        assert!(matches!(connection.receive(), Ok(Received::Rejected(_))));
        (&peer)
            .write_all(&encode_frame(MESSAGE_SYSCALL_OPEN, 0, &Open::default()))
            .unwrap();
        assert!(
            matches!(connection.receive(), Ok(Received::Frame(_))),
            "the stream goes on after a rejected packet"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_or_link_at_the_socket_path_is_never_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = socket_dir("stale");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("seccheck.sock");
        std::fs::write(&path, b"not a socket").unwrap();
        assert!(SeccheckListener::bind(&path).is_err());
        assert!(path.exists());
        std::fs::remove_file(&path).unwrap();
        let other = UnixDatagram::bind(dir.join("other.sock")).unwrap();
        std::os::unix::fs::symlink(dir.join("other.sock"), &path).unwrap();
        assert!(SeccheckListener::bind(&path).is_err());
        drop(other);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_shared_or_linked_socket_directory_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = socket_dir("parent");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            SeccheckListener::bind(&dir.join("seccheck.sock")).is_err(),
            "a directory other users can write is refused"
        );
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(
            SeccheckListener::bind(&link.join("seccheck.sock")).is_err(),
            "a socket directory reached through a link is refused"
        );
        assert!(!real.join("seccheck.sock").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
