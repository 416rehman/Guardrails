// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! The supervisor of a launched tree's `connect(2)` calls (design 10 section 4). The launcher
//! installs a notify filter in the child just before exec and sends the listener over this
//! supervisor's socketpair; the supervisor thread answers every `connect` of the tree, so the
//! tree reaches only the proxy port on loopback and the proxy bridge socket.

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use grdr_sandbox_engine::linux_net_bridge::{
    PROXY_BRIDGE_SOCKET_NAME, is_proxy_bridge_socket, proxy_bridge_socket_prefix,
};
use grdr_sandbox_engine::linux_sys::set_process_not_dumpable;
use grdr_sandbox_engine::policy::SeccompNotifyRequest;
use grdr_sensor_linux::SensorError;
use grdr_sensor_linux::seccomp_broker::SeccompBrokerStats;
use grdr_sensor_linux::seccomp_connect::{
    ConnectPolicy, KnownSockets, UnixSocketRule, probe_supervisor_prerequisites,
    serve_connect_notifications,
};

use crate::RunError;

const NOTIFY_SYSCALLS: [&str; 1] = ["connect"];
const JOIN_GRACE: Duration = Duration::from_secs(2);
const JOIN_POLL: Duration = Duration::from_millis(10);

/// A running supervisor. Its socketpair end stays open here until [`ConnectSupervisor::finish`],
/// so the child can send the listener; if the launch fails first, closing it ends the thread.
pub struct ConnectSupervisor {
    child_end: UnixStream,
    thread: JoinHandle<Result<SeccompBrokerStats, SensorError>>,
}

/// What the supervisor did over a launch. `None` when the thread outlived the tree, as when a
/// daemonised grandchild still holds the filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectOutcome {
    pub stats: Option<SeccompBrokerStats>,
    pub failure: Option<String>,
}

/// The bridge sockets this process has bound.
#[derive(Debug)]
struct BoundBridgeSockets;

impl KnownSockets for BoundBridgeSockets {
    fn is_known(&self, device: u64, inode: u64) -> bool {
        is_proxy_bridge_socket(device, inode)
    }
}

/// The policy of a launch whose tree may reach only its proxy.
pub fn proxy_only_policy(allowed_tcp_ports: &[u16]) -> ConnectPolicy {
    let unix_sockets = proxy_bridge_socket_prefix()
        .map(|prefix| {
            vec![UnixSocketRule {
                prefix,
                file_name: PROXY_BRIDGE_SOCKET_NAME.to_string(),
            }]
        })
        .unwrap_or_default();
    ConnectPolicy {
        loopback_ports: allowed_tcp_ports.to_vec(),
        unix_sockets,
        known_sockets: Arc::new(BoundBridgeSockets),
    }
}

impl ConnectSupervisor {
    /// Checks that this host can run a supervisor, makes this process undumpable, and starts
    /// the thread. A host that cannot is refused with a coded error: the launch is never run
    /// without the supervisor it was planned with.
    pub fn start(policy: ConnectPolicy) -> Result<Self, RunError> {
        probe_supervisor_prerequisites()
            .map_err(|err| RunError::SupervisorUnavailable(err.to_string()))?;
        set_process_not_dumpable()
            .map_err(|err| RunError::SupervisorUnavailable(err.to_string()))?;
        let (parent_end, child_end) = UnixStream::pair().map_err(|err| {
            RunError::SpawnFailed(format!("create the seccomp socketpair: {err}"))
        })?;
        let thread = std::thread::Builder::new()
            .name("grdr-connect-supervisor".into())
            .spawn(move || serve_connect_notifications(&parent_end, &policy))
            .map_err(|err| RunError::SpawnFailed(format!("start the connect supervisor: {err}")))?;
        Ok(Self { child_end, thread })
    }

    /// The part of the launch options that makes the launcher install the notify filter.
    pub fn request(&self) -> SeccompNotifyRequest {
        SeccompNotifyRequest {
            socket_fd: self.child_end.as_raw_fd(),
            syscalls: NOTIFY_SYSCALLS.map(String::from).to_vec(),
        }
    }

    /// Call after the launch returns. Closing the child end lets a supervisor that never received
    /// a listener stop; one that did stops when the last process of the tree is gone.
    pub fn finish(self) -> ConnectOutcome {
        let Self { child_end, thread } = self;
        drop(child_end);
        let deadline = Instant::now().checked_add(JOIN_GRACE);
        while !thread.is_finished() && deadline.is_some_and(|limit| Instant::now() < limit) {
            std::thread::sleep(JOIN_POLL);
        }
        if !thread.is_finished() {
            return ConnectOutcome {
                stats: None,
                failure: None,
            };
        }
        match thread.join() {
            Ok(Ok(stats)) => ConnectOutcome {
                stats: Some(stats),
                failure: None,
            },
            Ok(Err(err)) => ConnectOutcome {
                stats: None,
                failure: Some(err.to_string()),
            },
            Err(_) => ConnectOutcome {
                stats: None,
                failure: Some("the connect supervisor panicked".into()),
            },
        }
    }
}
