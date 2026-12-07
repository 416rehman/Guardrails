// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! One gVisor sandbox's stream. The connection is bound to one pod; a point names a container,
//! and only a container the runtime lists in that pod is accepted. A point for a container the
//! runtime has not listed yet is held, up to `seccheck_pending_max`, until two more listings
//! have passed: the first may have begun before the container existed. Only agent pods are
//! forwarded. Each action's id is the connection's random nonce, its sequence on the stream and
//! the point type, so two points never share one, whatever the sandbox puts in its context.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use jiff::Timestamp;

use grdr_sensor_linux::cri::CriWorkloadIdentity;
use grdr_sensor_linux::seccheck::{
    PointRead, PointStamp, SandboxAction, SeccheckNode, point_attempt, read_point,
};
use grdr_sensor_linux::seccheck_listener::{Received, SeccheckConnection};
use grdr_sensor_linux::seccheck_peer::PeerSandbox;

use crate::linux_seccheck::{SeccheckBounds, SeccheckFeed, WarnGate};
use crate::linux_workloads::{ContainerWorkloads, WorkloadSnapshot};

/// Listings that must pass before a held point's container counts as never listed.
const LISTINGS_TO_WAIT: u64 = 2;

/// Everything a sandbox thread needs besides its socket.
#[derive(Clone)]
pub(crate) struct StreamContext {
    pub(crate) node: Arc<SeccheckNode>,
    pub(crate) workloads: ContainerWorkloads,
    pub(crate) feed: SeccheckFeed,
    pub(crate) bounds: SeccheckBounds,
}

pub(crate) struct SandboxStream {
    connection: SeccheckConnection,
    sandbox: PeerSandbox,
    context: StreamContext,
    nonce: String,
    sequence: u64,
    held: VecDeque<Held>,
    foreign_warn: WarnGate,
}

/// A point whose container the runtime has not listed yet.
struct Held {
    action: SandboxAction,
    sequence: u64,
    received: Timestamp,
    generation: u64,
}

/// What a listing says about a point's container.
enum Placement<'a> {
    Pod(&'a CriWorkloadIdentity),
    Foreign,
    Unlisted,
}

impl SandboxStream {
    pub(crate) fn new(
        connection: SeccheckConnection,
        sandbox: PeerSandbox,
        context: StreamContext,
    ) -> Self {
        Self {
            connection,
            sandbox,
            context,
            nonce: uuid::Uuid::now_v7().simple().to_string(),
            sequence: 0,
            held: VecDeque::new(),
            foreign_warn: WarnGate::new(),
        }
    }

    /// Answers the handshake, then reads points until the sandbox exits or `stop` is set.
    pub(crate) fn serve(mut self, stop: &AtomicBool) {
        if let Err(err) = self.connection.handshake() {
            tracing::warn!(error = %err, "a gVisor sandbox failed the seccheck handshake");
            return;
        }
        let _connected = self.context.feed.connect(&self.sandbox.pod_uid);
        let mut sandbox_dropped = 0u32;
        while !stop.load(Ordering::SeqCst) {
            match self.connection.receive() {
                Ok(Received::Frame(frame)) => {
                    // The sandbox's own count wraps at u32::MAX; only its growth is new loss.
                    let dropped = frame.dropped_count.wrapping_sub(sandbox_dropped);
                    sandbox_dropped = frame.dropped_count;
                    if dropped > 0 {
                        self.context.feed.lose(u64::from(dropped));
                    }
                    self.sequence = self.sequence.saturating_add(1);
                    match read_point(&frame.point, self.context.bounds.container_id_max_bytes) {
                        Ok(action) => self.place(action, self.sequence, Timestamp::now()),
                        Err(PointRead::Unattributed) => self.context.feed.unattributed(1),
                        Err(PointRead::Ignored) => {}
                    }
                }
                Ok(Received::Rejected(err)) => {
                    tracing::debug!(error = %err, "a seccheck packet was rejected");
                    self.context.feed.lose(1);
                }
                Ok(Received::Idle) => {}
                Ok(Received::Closed) => break,
                Err(err) => {
                    tracing::warn!(error = %err, "a gVisor sandbox's seccheck stream failed");
                    break;
                }
            }
            self.release_held();
        }
        let never_placed = u64::try_from(self.held.len()).unwrap_or(u64::MAX);
        self.context.feed.unattributed(never_placed);
    }

    fn place(&mut self, action: SandboxAction, sequence: u64, received: Timestamp) {
        let Ok(snapshot) = self.context.workloads.read() else {
            self.context.feed.unattributed(1);
            return;
        };
        match placement(&snapshot, &self.sandbox, &action.container_id) {
            Placement::Pod(identity) => {
                forward(
                    &self.context,
                    &self.nonce,
                    &action,
                    identity,
                    sequence,
                    received,
                );
            }
            Placement::Foreign => {
                self.context.feed.unattributed(1);
                if let Some(held) = self.foreign_warn.open(Instant::now()) {
                    tracing::warn!(
                        held,
                        "a gVisor sandbox named a container of another pod; the point was dropped"
                    );
                }
            }
            Placement::Unlisted if self.held.len() < self.context.bounds.pending_max => {
                self.held.push_back(Held {
                    action,
                    sequence,
                    received,
                    generation: snapshot.generation,
                });
            }
            Placement::Unlisted => self.context.feed.lose(1),
        }
    }

    fn release_held(&mut self) {
        if self.held.is_empty() {
            return;
        }
        let Ok(snapshot) = self.context.workloads.read() else {
            return;
        };
        let context = &self.context;
        let nonce = &self.nonce;
        let sandbox = &self.sandbox;
        self.held.retain(
            |held| match placement(&snapshot, sandbox, &held.action.container_id) {
                Placement::Pod(identity) => {
                    forward(
                        context,
                        nonce,
                        &held.action,
                        identity,
                        held.sequence,
                        held.received,
                    );
                    false
                }
                Placement::Foreign => {
                    context.feed.unattributed(1);
                    false
                }
                Placement::Unlisted => {
                    let waited = snapshot.generation.saturating_sub(held.generation);
                    if waited >= LISTINGS_TO_WAIT {
                        context.feed.unattributed(1);
                        return false;
                    }
                    true
                }
            },
        );
    }
}

fn placement<'a>(
    snapshot: &'a WorkloadSnapshot,
    sandbox: &PeerSandbox,
    container_id: &str,
) -> Placement<'a> {
    match snapshot.by_container.get(container_id) {
        Some(identity) if identity.pod_uid == sandbox.pod_uid => Placement::Pod(identity),
        Some(_) => Placement::Foreign,
        None => Placement::Unlisted,
    }
}

/// Queues the action of an agent pod; other pods' points are not collected.
fn forward(
    context: &StreamContext,
    nonce: &str,
    action: &SandboxAction,
    identity: &CriWorkloadIdentity,
    sequence: u64,
    received: Timestamp,
) {
    if !identity.agent {
        return;
    }
    let stamp = PointStamp {
        stream: nonce,
        sequence,
        received,
        max_skew: context.bounds.max_skew,
    };
    context
        .feed
        .push(point_attempt(action, identity, &context.node, &stamp));
}
