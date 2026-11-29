// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The agent-facing end of a streamed MITM response (SSE, EventStream, pass-through). Everything
//! a stream can hold is charged to its session in one reservation: a fixed flow charge taken
//! when it starts covers the upstream window, the queued slices and hyper's send buffer, and the
//! inspection buffers grow it as they fill. Every queued slice carries the reservation, so it is
//! released only when hyper has dropped the last slice, not when the pump that produced them
//! ends. A peer that stops reading cannot keep a stream alive for longer than the delivery
//! deadline: a queue that stays full that long cuts the connection, and once the pump is done a
//! timer covers the slices still queued.

use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use axum::body::Bytes;
use bytes::BytesMut;
use hyper::body::Frame;
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::ProxyError;
use crate::mitm_budget::{BodyReservation, BufferError, SessionBudget};
use crate::mitm_delivery::{DeliveryTimer, DeliveryWatch};

pub(crate) type StreamItem = Result<Frame<Bytes>, ProxyError>;

/// The receiving side hung up, or stopped reading for longer than the delivery deadline.
#[derive(Debug)]
pub(crate) struct StreamClosed;

/// What the pump and every queued slice keep alive.
struct StreamHold {
    reservation: Mutex<BodyReservation>,
    budget: SessionBudget,
    tail_timer: OnceLock<DeliveryTimer>,
}

/// A stream's reservation, shared by its pump and its queued slices.
#[derive(Clone)]
pub(crate) struct StreamCharge {
    hold: Arc<StreamHold>,
}

struct HeldSlice {
    bytes: Bytes,
    _hold: Arc<StreamHold>,
}

pub(crate) struct StreamOut {
    tx: mpsc::Sender<StreamItem>,
    slice_bytes: usize,
    stall_deadline: Duration,
    delivery: DeliveryWatch,
    charge: StreamCharge,
}

impl AsRef<[u8]> for HeldSlice {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl StreamCharge {
    /// Reserves the stream's flow charge, or says why the session cannot take another stream.
    pub(crate) fn start(budget: SessionBudget) -> Result<Self, BufferError> {
        let mut reservation = BodyReservation::default();
        reservation.grow(&budget, budget.config().stream_flow_bytes())?;
        Ok(Self {
            hold: Arc::new(StreamHold {
                reservation: Mutex::new(reservation),
                budget,
                tail_timer: OnceLock::new(),
            }),
        })
    }

    /// Appends `chunk` to one of the stream's inspection buffers, reserving what it grows by.
    /// A buffer that is later sliced into queued frames stays charged until the last slice goes.
    pub(crate) fn extend(
        &self,
        buf: &mut Vec<u8>,
        chunk: &[u8],
        limit: usize,
    ) -> Result<(), ProxyError> {
        let mut reservation = self
            .hold
            .reservation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        crate::mitm_body::extend_charged(buf, chunk, limit, &mut reservation, &self.hold.budget)
            .map_err(|err| match err {
                BufferError::Rejected(err) => err,
                _ => ProxyError::Transport(
                    "stream inspection buffer could not be reserved from the body budget".into(),
                ),
            })
    }
}

impl StreamOut {
    pub(crate) fn new(
        tx: mpsc::Sender<StreamItem>,
        charge: StreamCharge,
        delivery: DeliveryWatch,
    ) -> Self {
        let config = charge.hold.budget.config();
        Self {
            tx,
            slice_bytes: config.delivery_slice_bytes.max(1),
            stall_deadline: config.response_delivery_deadline,
            delivery,
            charge,
        }
    }

    /// Queues `item`, cutting data frames into slices so the queue's size in bytes is bounded
    /// by its length in frames.
    pub(crate) async fn send(&self, item: StreamItem) -> Result<(), StreamClosed> {
        let Ok(frame) = item else {
            return self.push(item).await;
        };
        let mut data = match frame.into_data() {
            Ok(data) => data,
            Err(other) => return self.push(Ok(other)).await,
        };
        while data.len() > self.slice_bytes {
            let slice = data.split_to(self.slice_bytes);
            self.push(Ok(Frame::data(slice))).await?;
        }
        self.push(Ok(Frame::data(data))).await
    }

    /// Queues the frames one inspection step produced as one frame, so a chunk that held many
    /// small events costs one DATA frame instead of one per event.
    pub(crate) async fn send_batch(&self, frames: Vec<Frame<Bytes>>) -> Result<(), StreamClosed> {
        let mut merged = BytesMut::new();
        for frame in frames {
            match frame.into_data() {
                Ok(data) => merged.extend_from_slice(&data),
                Err(other) => {
                    self.flush(&mut merged).await?;
                    self.push(Ok(other)).await?;
                }
            }
        }
        self.flush(&mut merged).await
    }

    async fn flush(&self, merged: &mut BytesMut) -> Result<(), StreamClosed> {
        if merged.is_empty() {
            return Ok(());
        }
        self.send(Ok(Frame::data(merged.split().freeze()))).await
    }

    /// Resolves when the agent side has dropped the response body.
    pub(crate) async fn closed(&self) {
        self.tx.closed().await;
    }

    async fn push(&self, item: StreamItem) -> Result<(), StreamClosed> {
        let item = item.map(|frame| match frame.into_data() {
            Ok(data) => Frame::data(Bytes::from_owner(HeldSlice {
                bytes: data,
                _hold: Arc::clone(&self.charge.hold),
            })),
            Err(other) => other,
        });
        match timeout(self.stall_deadline, self.tx.send(item)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(StreamClosed),
            Err(_) => {
                self.delivery.raise();
                Err(StreamClosed)
            }
        }
    }
}

impl Drop for StreamOut {
    /// The pump is done, so the stall deadline in `push` no longer runs. Whatever is still
    /// queued gets the same deadline from here, and the timer is dropped with the last slice.
    fn drop(&mut self) {
        self.charge
            .hold
            .tail_timer
            .get_or_init(|| DeliveryTimer::start(self.delivery.clone(), self.stall_deadline));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mitm_budget::{MitmBodyBudget, MitmBudgetConfig};

    fn budget(slice: usize) -> MitmBodyBudget {
        MitmBodyBudget::new(MitmBudgetConfig {
            total_bytes: 10_000,
            session_cap_bytes: 10_000,
            blocking_slots: 1,
            read_deadline: Duration::from_secs(1),
            read_idle: Duration::from_secs(1),
            response_delivery_deadline: Duration::from_millis(150),
            upstream_request_deadline: Duration::from_secs(1),
            delivery_slice_bytes: slice,
            h2_max_concurrent_streams: 1,
            h2_stream_window: 100,
            h2_connection_window: 100,
            stream_channel_frames: 4,
            max_tunnels: 1,
            max_tunnels_per_session: 1,
        })
    }

    #[tokio::test]
    async fn the_charge_outlives_the_pump_until_the_last_queued_slice_is_dropped() {
        let pool = budget(10);
        let session = pool.session("a");
        let charge = StreamCharge::start(session).ok().unwrap();
        let flow = pool.config().stream_flow_bytes();
        let (tx, mut rx) = mpsc::channel(4);
        let out = StreamOut::new(tx, charge.clone(), DeliveryWatch::new());
        out.send(Ok(Frame::data(Bytes::from(vec![1u8; 25]))))
            .await
            .unwrap();
        drop(out);
        drop(charge);
        assert_eq!(
            pool.available_bytes(),
            10_000 - flow,
            "slices still hold it"
        );

        let mut queued = Vec::new();
        while let Ok(item) = rx.try_recv() {
            queued.push(item);
        }
        assert_eq!(queued.len(), 3);
        drop(queued);
        assert_eq!(pool.available_bytes(), 10_000);
    }

    #[tokio::test]
    async fn a_tail_nobody_reads_raises_the_overrun_after_the_pump_has_gone() {
        let pool = budget(10);
        let charge = StreamCharge::start(pool.session("a")).ok().unwrap();
        let watch = DeliveryWatch::new();
        let (tx, rx) = mpsc::channel(4);
        let out = StreamOut::new(tx, charge, watch.clone());
        out.send(Ok(Frame::data(Bytes::from(vec![1u8; 25]))))
            .await
            .unwrap();
        drop(out);
        tokio::time::timeout(Duration::from_secs(5), watch.overrun())
            .await
            .expect("an unread tail must be cut by the deadline");
        drop(rx);
        assert_eq!(pool.available_bytes(), 10_000);
    }

    #[tokio::test]
    async fn a_flushed_tail_never_raises_the_overrun() {
        let pool = budget(10);
        let charge = StreamCharge::start(pool.session("a")).ok().unwrap();
        let watch = DeliveryWatch::new();
        let (tx, mut rx) = mpsc::channel(4);
        let out = StreamOut::new(tx, charge, watch.clone());
        out.send(Ok(Frame::data(Bytes::from(vec![1u8; 25]))))
            .await
            .unwrap();
        drop(out);
        while rx.try_recv().is_ok() {}
        assert!(
            tokio::time::timeout(Duration::from_millis(400), watch.overrun())
                .await
                .is_err()
        );
    }
}
