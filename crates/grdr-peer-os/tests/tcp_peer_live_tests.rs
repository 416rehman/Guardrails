// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![cfg(any(target_os = "linux", target_os = "macos", windows))]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use grdr_peer_os::tcp_peer::{
    LoopbackPeer, LoopbackPeerPolicy, resolve_loopback_peer, resolve_loopback_peer_with_policy,
};

const CHILD_ADDRESS: &str = "GRDR_TEST_LOOPBACK_CHILD_ADDRESS";
const WAIT: Duration = Duration::from_secs(10);

struct RunningChild(Child);

impl Drop for RunningChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn loopback_client_child() {
    let Some(address) = std::env::var_os(CHILD_ADDRESS) else {
        return;
    };
    let address: SocketAddr = address.to_str().unwrap().parse().unwrap();
    let mut client = TcpStream::connect_timeout(&address, WAIT).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    client.read_exact(&mut [0]).unwrap();
}

#[test]
fn attributes_ipv4_and_ipv6_to_the_connecting_child() {
    for address in [
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
    ] {
        let listener = TcpListener::bind(address).unwrap();
        listener.set_nonblocking(true).unwrap();
        let server = listener.local_addr().unwrap();
        let mut child = RunningChild(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "loopback_client_child"])
                .env(CHILD_ADDRESS, server.to_string())
                .spawn()
                .unwrap(),
        );

        let deadline = Instant::now() + WAIT;
        let (mut accepted, client) = loop {
            match listener.accept() {
                Ok(connection) => break connection,
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    assert!(
                        child.0.try_wait().unwrap().is_none(),
                        "child exited before connect"
                    );
                    assert!(
                        Instant::now() < deadline,
                        "child did not connect to {server}"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("accept failed: {err}"),
            }
        };
        let peer = resolve_loopback_peer(server, client).unwrap();
        let LoopbackPeer::SamePrincipal {
            process: Some(process),
            ..
        } = peer
        else {
            panic!("expected a process for the live {client} to {server} connection, got {peer:?}");
        };
        assert_eq!(process.pid, child.0.id());
        assert_ne!(process.started_at_ticks, 0);

        let protected_peer = resolve_loopback_peer_with_policy(
            server,
            client,
            LoopbackPeerPolicy::ServiceToDesktopUser,
        )
        .unwrap();
        assert_eq!(protected_peer, peer);

        let other = TcpListener::bind(address).unwrap().local_addr().unwrap();
        assert_eq!(
            resolve_loopback_peer(other, client).unwrap(),
            LoopbackPeer::Unattributed,
        );

        accepted.write_all(&[1]).unwrap();
        assert!(child.0.wait().unwrap().success());
        assert_eq!(
            resolve_loopback_peer(server, client).unwrap(),
            LoopbackPeer::Unattributed,
        );
    }
}
