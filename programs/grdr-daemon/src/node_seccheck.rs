// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The gVisor `seccheck` front: the node's consumer of the `runsc` remote sink. One thread takes
//! sandboxes as they connect and gives each its own thread, up to `seccheck_connections_max`.
//! Points become actions of the node with their pod attached, and wait in a bounded queue for the
//! next poll. Points the sandbox dropped, the queue had no room for, or that did not decode are
//! counted, so the node reports the loss instead of a silent gap.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use grdr_model::ActionAttempt;
use grdr_sensor_linux::limits::EndpointLinuxSensorLimits;
use grdr_sensor_linux::seccheck::{SeccheckNode, point_attempt};
use grdr_sensor_linux::seccheck_listener::{Received, SeccheckConnection, SeccheckListener};

use crate::node_fronts::FrontThread;
use crate::node_workloads::ContainerWorkloads;
use crate::sensor_health::{SensorReason, SensorReasonCode};

/// What the connection threads hand to the daemon poll.
#[derive(Clone)]
pub(crate) struct SeccheckFeed {
    queue: Arc<Mutex<VecDeque<ActionAttempt>>>,
    lost: Arc<AtomicU64>,
    queue_max: usize,
}

/// The bounds one front runs with, from `[endpoint.linux_sensor]`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SeccheckBounds {
    pub(crate) connections_max: usize,
    pub(crate) frame_max_bytes: usize,
    pub(crate) container_id_max_bytes: usize,
    pub(crate) read_timeout: Duration,
    pub(crate) accept_poll: Duration,
}

/// Everything a connection thread needs besides its socket.
#[derive(Clone)]
struct ConnectionContext {
    node: Arc<SeccheckNode>,
    workloads: ContainerWorkloads,
    feed: SeccheckFeed,
    container_id_max_bytes: usize,
}

impl SeccheckFeed {
    pub(crate) fn new(queue_max: usize) -> Self {
        Self {
            queue: Arc::new(Mutex::new(VecDeque::new())),
            lost: Arc::new(AtomicU64::new(0)),
            queue_max,
        }
    }

    fn push(&self, attempt: ActionAttempt) {
        let Ok(mut queue) = self.queue.lock() else {
            self.lose(1);
            return;
        };
        if queue.len() >= self.queue_max {
            self.lose(1);
            return;
        }
        queue.push_back(attempt);
    }

    fn lose(&self, count: u64) {
        self.lost.fetch_add(count, Ordering::Relaxed);
    }

    /// Takes up to `max` queued actions, oldest first.
    pub(crate) fn drain(&self, max: usize) -> Vec<ActionAttempt> {
        let Ok(mut queue) = self.queue.lock() else {
            return Vec::new();
        };
        let take = max.min(queue.len());
        queue.drain(..take).collect()
    }

    /// The points lost since this front started.
    pub(crate) fn lost(&self) -> u64 {
        self.lost.load(Ordering::Relaxed)
    }
}

impl SeccheckBounds {
    pub(crate) fn from_limits(limits: &EndpointLinuxSensorLimits) -> Self {
        let to_usize = |value: u32| usize::try_from(value).unwrap_or(usize::MAX);
        Self {
            connections_max: to_usize(limits.seccheck_connections_max),
            frame_max_bytes: to_usize(limits.seccheck_frame_max_bytes),
            container_id_max_bytes: limits.cri_field_max_bytes,
            read_timeout: Duration::from_millis(u64::from(limits.seccheck_read_timeout_ms)),
            accept_poll: Duration::from_millis(u64::from(limits.seccheck_accept_poll_ms)),
        }
    }
}

/// Binds the socket the `runsc` pod-init config names and starts taking sandboxes.
pub(crate) fn start_seccheck_front(
    socket: &Path,
    node: SeccheckNode,
    workloads: ContainerWorkloads,
    feed: SeccheckFeed,
    bounds: SeccheckBounds,
) -> Result<FrontThread, String> {
    let listener = SeccheckListener::bind(socket).map_err(|err| err.to_string())?;
    let context = ConnectionContext {
        node: Arc::new(node),
        workloads,
        feed,
        container_id_max_bytes: bounds.container_id_max_bytes,
    };
    Ok(FrontThread::spawn(move |stop| {
        accept_until_stopped(&listener, &context, bounds, stop);
    }))
}

fn accept_until_stopped(
    listener: &SeccheckListener,
    context: &ConnectionContext,
    bounds: SeccheckBounds,
    stop: &AtomicBool,
) {
    let mut sandboxes: Vec<FrontThread> = Vec::new();
    while !stop.load(Ordering::SeqCst) {
        sandboxes.retain(|sandbox| !sandbox.is_finished());
        match listener.accept(bounds.read_timeout, bounds.frame_max_bytes) {
            Ok(Some(connection)) if sandboxes.len() < bounds.connections_max => {
                let context = context.clone();
                sandboxes.push(FrontThread::spawn(move |stop| {
                    serve_sandbox(connection, &context, stop);
                }));
            }
            Ok(Some(_refused)) => {
                tracing::warn!(
                    connections_max = bounds.connections_max,
                    "a gVisor sandbox was refused: the seccheck front is at its connection bound"
                );
            }
            Ok(None) => std::thread::sleep(bounds.accept_poll),
            Err(err) => {
                tracing::warn!(error = %err, "a seccheck peer was refused");
            }
        }
    }
}

fn serve_sandbox(
    mut connection: SeccheckConnection,
    context: &ConnectionContext,
    stop: &AtomicBool,
) {
    if let Err(err) = connection.handshake() {
        tracing::warn!(error = %err, "a gVisor sandbox failed the seccheck handshake");
        return;
    }
    let mut sandbox_dropped = 0u32;
    while !stop.load(Ordering::SeqCst) {
        match connection.receive() {
            Ok(Received::Frame(frame)) => {
                // The sandbox's own count wraps at u32::MAX; only its growth is new loss.
                let dropped = frame.dropped_count.wrapping_sub(sandbox_dropped);
                sandbox_dropped = frame.dropped_count;
                if dropped > 0 {
                    context.feed.lose(u64::from(dropped));
                }
                let attempt = context.workloads.lock().ok().and_then(|workloads| {
                    point_attempt(
                        &frame.point,
                        &workloads,
                        &context.node,
                        context.container_id_max_bytes,
                    )
                });
                if let Some(attempt) = attempt {
                    context.feed.push(attempt);
                }
            }
            Ok(Received::Rejected(err)) => {
                tracing::debug!(error = %err, "a seccheck packet was rejected");
                context.feed.lose(1);
            }
            Ok(Received::Idle) => {}
            Ok(Received::Closed) => return,
            Err(err) => {
                tracing::warn!(error = %err, "a gVisor sandbox's seccheck stream failed");
                return;
            }
        }
    }
}

/// A loss since the last poll reduces the front's coverage for that poll.
pub(crate) fn seccheck_loss(last: &mut u64, now: u64) -> Option<SensorReason> {
    let lost = now.saturating_sub(*last);
    *last = now;
    (lost > 0).then(|| {
        SensorReason::with_detail(
            SensorReasonCode::SeccheckDrops,
            &format!("{lost} gVisor points lost"),
        )
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::time::Instant;

    use grdr_sensor_linux::seccheck_wire::{
        ContextData, ExecveInfo, Handshake, MESSAGE_SENTRY_EXEC, encode_frame,
    };
    use prost::Message;
    use socket2::{Domain, SockAddr, Socket, Type};

    use super::*;

    fn bounds() -> SeccheckBounds {
        SeccheckBounds {
            connections_max: 1,
            frame_max_bytes: 65_536,
            container_id_max_bytes: 512,
            read_timeout: Duration::from_millis(50),
            accept_poll: Duration::from_millis(10),
        }
    }

    fn exec_packet(dropped: u32) -> Vec<u8> {
        encode_frame(
            MESSAGE_SENTRY_EXEC,
            dropped,
            &ExecveInfo {
                context_data: Some(ContextData {
                    time_ns: 1,
                    thread_id: 3,
                    thread_group_id: 3,
                    container_id: "abcdef123456".into(),
                    cwd: "/".into(),
                    process_name: "sh".into(),
                    is_exec_session: false,
                }),
                binary_path: "/bin/sh".into(),
                argv: Vec::new(),
            },
        )
    }

    fn connect(path: &Path) -> Socket {
        let socket = Socket::new(Domain::UNIX, Type::SEQPACKET, None).expect("socket");
        socket
            .connect(&SockAddr::unix(path).expect("addr"))
            .expect("connect");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        socket
    }

    fn wait_for(feed: &SeccheckFeed, count: usize) -> Vec<ActionAttempt> {
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(5))
            .expect("deadline");
        let mut got = Vec::new();
        while got.len() < count && Instant::now() < deadline {
            got.extend(feed.drain(count));
            std::thread::sleep(Duration::from_millis(10));
        }
        got
    }

    #[test]
    fn a_sandbox_stream_reaches_the_feed_as_node_actions_and_its_drops_are_counted() {
        let base = std::fs::canonicalize(std::env::temp_dir()).expect("temp");
        let dir = base.join(format!("grdr-seccheck-front-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("seccheck.sock");
        let feed = SeccheckFeed::new(8);
        let node = SeccheckNode {
            device_id: "dev_node".into(),
            device_name: "node-a".into(),
            cluster: "prod".into(),
            node: "node-a".into(),
        };
        let workloads: ContainerWorkloads = Arc::new(Mutex::new(BTreeMap::new()));
        let front = start_seccheck_front(&path, node, workloads, feed.clone(), bounds())
            .expect("front starts");

        let sandbox = connect(&path);
        (&sandbox)
            .write_all(&Handshake { version: 1 }.encode_to_vec())
            .expect("handshake");
        let mut answer = [0u8; 16];
        let read = (&sandbox).read(&mut answer).expect("answer");
        assert_eq!(
            Handshake::decode(&answer[..read]).expect("decode").version,
            1
        );
        (&sandbox).write_all(&exec_packet(0)).expect("point");
        (&sandbox).write_all(&exec_packet(3)).expect("point");

        let got = wait_for(&feed, 2);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].device_id, "dev_node");
        assert_eq!(
            got[0].workload.as_ref().map(|w| w.node.as_str()),
            Some("node-a")
        );
        assert_eq!(feed.lost(), 3, "the sandbox's dropped count is loss");

        let second = connect(&path);
        let _closed_early = (&second).write_all(&Handshake { version: 1 }.encode_to_vec());
        let mut refused = [0u8; 16];
        assert_eq!(
            (&second).read(&mut refused).unwrap_or(0),
            0,
            "a sandbox beyond the connection bound is closed unanswered"
        );
        drop(front);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_full_queue_counts_what_it_cannot_hold_and_drains_oldest_first() {
        let feed = SeccheckFeed::new(2);
        for id in ["a", "b", "c"] {
            feed.push(ActionAttempt {
                id: id.into(),
                ..ActionAttempt::default()
            });
        }
        assert_eq!(feed.lost(), 1);
        let drained: Vec<String> = feed.drain(8).into_iter().map(|a| a.id).collect();
        assert_eq!(drained, ["a", "b"]);
        assert!(feed.drain(8).is_empty());
    }

    #[test]
    fn loss_reduces_coverage_only_for_the_poll_it_happened_in() {
        let mut last = 0;
        assert_eq!(seccheck_loss(&mut last, 0), None);
        let reason = seccheck_loss(&mut last, 5).expect("loss is reported");
        assert_eq!(reason.code, SensorReasonCode::SeccheckDrops);
        assert!(reason.detail.contains('5'));
        assert_eq!(seccheck_loss(&mut last, 5), None);
    }
}
