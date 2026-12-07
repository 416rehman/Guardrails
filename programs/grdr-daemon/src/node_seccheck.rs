// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The gVisor `seccheck` front: the node's consumer of the `runsc` remote sink. One thread takes
//! sandboxes as they connect. Each peer is bound to its pod (`seccheck_peer`) before anything is
//! allocated for it, and gets its own thread (`node_seccheck_stream`) up to
//! `seccheck_connections_max`. Actions wait in a bounded queue for the next poll. Every point
//! that does not become an action is counted: points the sandbox dropped, the queue or a hold had
//! no room for, or that did not decode are loss; points that name no container, a container of
//! another pod, or a container the runtime never lists are unattributed. The node reports both
//! instead of a silent gap. Stopping the front stops every sandbox thread at once: the stop flag
//! is shared and each stream is shut down, so a blocked read returns without its timeout.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use grdr_model::ActionAttempt;
use grdr_sensor_linux::limits::EndpointLinuxSensorLimits;
use grdr_sensor_linux::seccheck::SeccheckNode;
use grdr_sensor_linux::seccheck_listener::{SeccheckListener, SeccheckPeer, SeccheckStopper};
use grdr_sensor_linux::seccheck_peer::{PeerSandbox, sandbox_of_peer};

use crate::node_fronts::FrontThread;
use crate::node_seccheck_stream::{SandboxStream, StreamContext};
use crate::node_workloads::ContainerWorkloads;
use crate::sensor_health::{SensorReason, SensorReasonCode};

/// How often a repeating front warning is logged.
const WARN_EVERY: Duration = Duration::from_secs(60);

/// What the connection threads hand to the daemon poll.
#[derive(Clone)]
pub(crate) struct SeccheckFeed {
    queue: Arc<Mutex<VecDeque<ActionAttempt>>>,
    lost: Arc<AtomicU64>,
    unattributed: Arc<AtomicU64>,
    connected: Arc<Mutex<BTreeMap<u64, String>>>,
    next_connection: Arc<AtomicU64>,
    queue_max: usize,
}

/// Holds a pod in the connected set for as long as its stream lives.
pub(crate) struct ConnectedPod {
    feed: SeccheckFeed,
    key: u64,
}

/// The bounds one front runs with, from `[endpoint.linux_sensor]` and the ingest skew window.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SeccheckBounds {
    pub(crate) connections_max: usize,
    pub(crate) frame_max_bytes: usize,
    pub(crate) container_id_max_bytes: usize,
    pub(crate) pending_max: usize,
    pub(crate) read_timeout: Duration,
    pub(crate) accept_poll: Duration,
    pub(crate) max_skew: Duration,
}

/// Binds a peer pid to its pod, or says why it is refused.
pub(crate) type PeerResolver = Arc<dyn Fn(i32) -> Result<PeerSandbox, String> + Send + Sync>;

/// A warning that repeats is logged once per [`WARN_EVERY`], with how many were held back.
pub(crate) struct WarnGate {
    last: Option<Instant>,
    held: u64,
}

/// A sandbox thread and the handle that ends its stream.
struct Sandbox {
    thread: JoinHandle<()>,
    stopper: SeccheckStopper,
}

impl SeccheckFeed {
    pub(crate) fn new(queue_max: usize) -> Self {
        Self {
            queue: Arc::new(Mutex::new(VecDeque::new())),
            lost: Arc::new(AtomicU64::new(0)),
            unattributed: Arc::new(AtomicU64::new(0)),
            connected: Arc::new(Mutex::new(BTreeMap::new())),
            next_connection: Arc::new(AtomicU64::new(0)),
            queue_max,
        }
    }

    pub(crate) fn push(&self, attempt: ActionAttempt) {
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

    pub(crate) fn lose(&self, count: u64) {
        self.lost.fetch_add(count, Ordering::Relaxed);
    }

    pub(crate) fn unattributed(&self, count: u64) {
        self.unattributed.fetch_add(count, Ordering::Relaxed);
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

    /// The points no container of the peer's pod could be found for since this front started.
    pub(crate) fn unattributed_count(&self) -> u64 {
        self.unattributed.load(Ordering::Relaxed)
    }

    /// Marks `pod_uid` as streaming until the returned guard drops.
    pub(crate) fn connect(&self, pod_uid: &str) -> ConnectedPod {
        let key = self.next_connection.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut connected) = self.connected.lock() {
            connected.insert(key, pod_uid.to_string());
        }
        ConnectedPod {
            feed: self.clone(),
            key,
        }
    }

    /// The pods with a live stream. A poisoned set names none, so every gVisor pod is reported.
    pub(crate) fn connected_pods(&self) -> BTreeSet<String> {
        self.connected
            .lock()
            .map(|connected| connected.values().cloned().collect())
            .unwrap_or_default()
    }
}

impl Drop for ConnectedPod {
    fn drop(&mut self) {
        if let Ok(mut connected) = self.feed.connected.lock() {
            connected.remove(&self.key);
        }
    }
}

impl SeccheckBounds {
    pub(crate) fn from_limits(limits: &EndpointLinuxSensorLimits, max_skew: Duration) -> Self {
        let to_usize = |value: u32| usize::try_from(value).unwrap_or(usize::MAX);
        Self {
            connections_max: to_usize(limits.seccheck_connections_max),
            frame_max_bytes: to_usize(limits.seccheck_frame_max_bytes),
            container_id_max_bytes: limits.cri_field_max_bytes,
            pending_max: to_usize(limits.seccheck_pending_max),
            read_timeout: Duration::from_millis(u64::from(limits.seccheck_read_timeout_ms)),
            accept_poll: Duration::from_millis(u64::from(limits.seccheck_accept_poll_ms)),
            max_skew,
        }
    }
}

impl WarnGate {
    pub(crate) const fn new() -> Self {
        Self {
            last: None,
            held: 0,
        }
    }

    /// `Some(held)` when the warning may be logged now, with the count held back since the last.
    pub(crate) fn open(&mut self, now: Instant) -> Option<u64> {
        let due = self
            .last
            .is_none_or(|last| now.saturating_duration_since(last) >= WARN_EVERY);
        if !due {
            self.held = self.held.saturating_add(1);
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.held))
    }
}

/// Binds each peer through `/proc`: its executable must be one of `exe_names` and its cgroup
/// must name a pod.
pub(crate) fn proc_peer_resolver(exe_names: Vec<String>, cgroup_max_bytes: usize) -> PeerResolver {
    let proc_root = PathBuf::from("/proc");
    Arc::new(move |pid| {
        sandbox_of_peer(&proc_root, pid, &exe_names, cgroup_max_bytes)
            .map_err(|err| err.to_string())
    })
}

/// Binds the socket the `runsc` pod-init config names and starts taking sandboxes.
pub(crate) fn start_seccheck_front(
    socket: &Path,
    context: StreamContext,
    resolve_peer: PeerResolver,
) -> Result<FrontThread, String> {
    let listener = SeccheckListener::bind(socket).map_err(|err| err.to_string())?;
    Ok(FrontThread::spawn(move |stop| {
        accept_until_stopped(&listener, &context, &resolve_peer, stop);
    }))
}

fn accept_until_stopped(
    listener: &SeccheckListener,
    context: &StreamContext,
    resolve_peer: &PeerResolver,
    stop: &AtomicBool,
) {
    let bounds = context.bounds;
    let sandbox_stop = Arc::new(AtomicBool::new(false));
    let mut sandboxes: Vec<Sandbox> = Vec::new();
    let mut accept_warn = WarnGate::new();
    let mut refuse_warn = WarnGate::new();
    while !stop.load(Ordering::SeqCst) {
        sandboxes.retain(|sandbox| !sandbox.thread.is_finished());
        match listener.accept() {
            Ok(Some(peer)) if sandboxes.len() < bounds.connections_max => {
                match admit(peer, context, resolve_peer, &sandbox_stop) {
                    Ok(sandbox) => sandboxes.push(sandbox),
                    Err(err) => {
                        if let Some(held) = refuse_warn.open(Instant::now()) {
                            tracing::warn!(error = %err, held, "a seccheck peer was refused");
                        }
                    }
                }
            }
            Ok(Some(_refused)) => {
                if let Some(held) = refuse_warn.open(Instant::now()) {
                    tracing::warn!(
                        connections_max = bounds.connections_max,
                        held,
                        "a gVisor sandbox was refused: the seccheck front is at its connection bound"
                    );
                }
            }
            Ok(None) => std::thread::sleep(bounds.accept_poll),
            Err(err) => {
                if let Some(held) = accept_warn.open(Instant::now()) {
                    tracing::warn!(error = %err, held, "accepting a seccheck peer failed");
                }
                std::thread::sleep(bounds.accept_poll);
            }
        }
    }
    sandbox_stop.store(true, Ordering::SeqCst);
    for sandbox in &sandboxes {
        sandbox.stopper.stop();
    }
    for sandbox in sandboxes {
        if sandbox.thread.join().is_err() {
            tracing::warn!("a seccheck sandbox thread panicked");
        }
    }
}

/// Binds the peer to its pod, then gives it a buffer and a thread.
fn admit(
    peer: SeccheckPeer,
    context: &StreamContext,
    resolve_peer: &PeerResolver,
    stop: &Arc<AtomicBool>,
) -> Result<Sandbox, String> {
    let sandbox = resolve_peer(peer.pid())?;
    let connection = peer
        .into_connection(context.bounds.read_timeout, context.bounds.frame_max_bytes)
        .map_err(|err| err.to_string())?;
    let stopper = connection.stopper().map_err(|err| err.to_string())?;
    let stream = SandboxStream::new(connection, sandbox, context.clone());
    let stop = Arc::clone(stop);
    Ok(Sandbox {
        thread: std::thread::spawn(move || stream.serve(&stop)),
        stopper,
    })
}

/// A count that grew since the last poll reduces the front's coverage for that poll.
pub(crate) fn seccheck_delta(
    last: &mut u64,
    now: u64,
    code: SensorReasonCode,
    what: &str,
) -> Option<SensorReason> {
    let grown = now.saturating_sub(*last);
    *last = now;
    (grown > 0).then(|| SensorReason::with_detail(code, &format!("{grown} {what}")))
}

/// gVisor pods the runtime lists that have no live stream: their sandboxes started before the
/// front, were refused, or lost their connection, and `runsc` does not reconnect.
pub(crate) fn unconnected_pods(
    expected: &BTreeSet<String>,
    connected: &BTreeSet<String>,
) -> Option<SensorReason> {
    let missing = expected.difference(connected).count();
    (missing > 0).then(|| {
        SensorReason::with_detail(
            SensorReasonCode::SeccheckUnconnected,
            &format!("{missing} gVisor pods stream no seccheck points"),
        )
    })
}

/// The front that serves this node: the node, the containers the runtime lists and the feed.
pub(crate) fn stream_context(
    node: SeccheckNode,
    workloads: ContainerWorkloads,
    feed: SeccheckFeed,
    bounds: SeccheckBounds,
) -> StreamContext {
    StreamContext {
        node: Arc::new(node),
        workloads,
        feed,
        bounds,
    }
}

#[cfg(test)]
#[path = "node_seccheck_tests.rs"]
mod tests;
