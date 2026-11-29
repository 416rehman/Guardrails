// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Handing a buffered body to hyper while its budget reservation stays charged until the bytes
//! are really gone. The body is cut into slices that hyper pulls as flow control allows, every
//! slice keeps the reservation alive, and a deadline cuts the connection when the peer stops
//! reading, so a client that never opens its window cannot park memory off the books.

use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::ProxyError;
use crate::mitm_budget::BodyReservation;
use crate::mitm_http::MitmBoxBody;

/// Raised by a body that overran its delivery deadline; the connection serving it ends.
#[derive(Debug, Clone)]
pub(crate) struct DeliveryWatch {
    overrun: Arc<watch::Sender<bool>>,
}

/// Aborts the deadline task when the last byte of the body has been released.
pub(crate) struct DeliveryTimer {
    task: JoinHandle<()>,
}

/// Everything that must outlive the last slice hyper still holds.
struct Charge {
    _reservation: BodyReservation,
    timer: OnceLock<DeliveryTimer>,
}

struct ChargedSlice {
    bytes: Bytes,
    _charge: Arc<Charge>,
}

/// A buffered body served in slices of at most `slice_bytes`.
struct SlicedBody {
    watch: DeliveryWatch,
    deadline: Duration,
    rest: Bytes,
    slice_bytes: usize,
    charge: Option<Arc<Charge>>,
}

impl DeliveryWatch {
    pub(crate) fn new() -> Self {
        Self {
            overrun: Arc::new(watch::channel(false).0),
        }
    }

    pub(crate) async fn overrun(&self) {
        let mut seen = self.overrun.subscribe();
        if seen.wait_for(|over| *over).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    pub(crate) fn raise(&self) {
        self.overrun.send_replace(true);
    }
}

impl DeliveryTimer {
    pub(crate) fn start(watch: DeliveryWatch, deadline: Duration) -> Self {
        Self {
            task: tokio::spawn(async move {
                tokio::time::sleep(deadline).await;
                watch.raise();
            }),
        }
    }
}

impl Drop for DeliveryTimer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl AsRef<[u8]> for ChargedSlice {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Body for SlicedBody {
    type Data = Bytes;
    type Error = ProxyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let Some(charge) = self.charge.as_ref().map(Arc::clone) else {
            return Poll::Ready(None);
        };
        if self.rest.is_empty() {
            self.charge = None;
            return Poll::Ready(None);
        }
        charge
            .timer
            .get_or_init(|| DeliveryTimer::start(self.watch.clone(), self.deadline));
        let take = self.rest.len().min(self.slice_bytes.max(1));
        let slice = self.rest.split_to(take);
        if self.rest.is_empty() {
            self.charge = None;
        }
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_owner(ChargedSlice {
            bytes: slice,
            _charge: charge,
        })))))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(u64::try_from(self.rest.len()).unwrap_or(u64::MAX))
    }
}

/// When a body's delivery deadline starts counting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeadlineStart {
    /// As soon as the body exists.
    Now,
    /// When hyper first asks for a slice, i.e. once the body has been handed to a stream, so a
    /// request queued behind other streams is not cut for waiting.
    OnFirstSlice,
}

/// Wraps `bytes` so its `reservation` is released only when hyper has dropped the last slice,
/// and runs `deadline` from `start`: if the body is still not gone by then, `watch` is raised.
pub(crate) fn charged_body(
    bytes: Bytes,
    reservation: BodyReservation,
    slice_bytes: usize,
    deadline: Duration,
    start: DeadlineStart,
    watch: &DeliveryWatch,
) -> MitmBoxBody {
    let charge = Arc::new(Charge {
        _reservation: reservation,
        timer: OnceLock::new(),
    });
    if start == DeadlineStart::Now {
        charge
            .timer
            .get_or_init(|| DeliveryTimer::start(watch.clone(), deadline));
    }
    SlicedBody {
        watch: watch.clone(),
        deadline,
        rest: bytes,
        slice_bytes,
        charge: Some(charge),
    }
    .boxed()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mitm_budget::{BodyReservation, MitmBodyBudget, MitmBudgetConfig};

    fn budget() -> MitmBodyBudget {
        MitmBodyBudget::new(MitmBudgetConfig {
            total_bytes: 1000,
            session_cap_bytes: 1000,
            blocking_slots: 1,
            read_deadline: Duration::from_secs(1),
            read_idle: Duration::from_secs(1),
            response_delivery_deadline: Duration::from_secs(1),
            upstream_request_deadline: Duration::from_secs(1),
            delivery_slice_bytes: 10,
            h2_max_concurrent_streams: 4,
            h2_stream_window: 64,
            h2_connection_window: 256,
            stream_channel_frames: 2,
            max_tunnels: 4,
            max_tunnels_per_session: 2,
        })
    }

    #[tokio::test]
    async fn the_reservation_is_held_until_the_last_slice_is_dropped() {
        let pool = budget();
        let session = pool.session("a");
        let mut reservation = BodyReservation::default();
        reservation.grow(&session, 100).ok().unwrap();
        let watch = DeliveryWatch::new();
        let mut body = charged_body(
            Bytes::from(vec![7u8; 25]),
            reservation,
            10,
            Duration::from_secs(30),
            DeadlineStart::Now,
            &watch,
        );

        let mut slices = Vec::new();
        while let Some(frame) = body.frame().await {
            slices.push(frame.unwrap().into_data().unwrap());
        }
        assert_eq!(
            slices.iter().map(Bytes::len).collect::<Vec<_>>(),
            [10, 10, 5]
        );
        drop(body);
        assert_eq!(pool.available_bytes(), 900, "slices still hold the charge");
        slices.pop();
        slices.pop();
        assert_eq!(pool.available_bytes(), 900);
        drop(slices);
        assert_eq!(pool.available_bytes(), 1000);
    }

    #[tokio::test]
    async fn a_body_that_is_never_flushed_raises_the_overrun_at_its_deadline() {
        let pool = budget();
        let session = pool.session("a");
        let mut reservation = BodyReservation::default();
        reservation.grow(&session, 100).ok().unwrap();
        let watch = DeliveryWatch::new();
        let _body = charged_body(
            Bytes::from(vec![1u8; 50]),
            reservation,
            10,
            Duration::from_millis(100),
            DeadlineStart::Now,
            &watch,
        );
        tokio::time::timeout(Duration::from_secs(5), watch.overrun())
            .await
            .expect("the deadline must raise the overrun");
    }

    #[tokio::test]
    async fn a_queued_body_is_not_timed_until_it_is_handed_to_a_stream() {
        let pool = budget();
        let session = pool.session("a");
        let mut reservation = BodyReservation::default();
        reservation.grow(&session, 100).ok().unwrap();
        let watch = DeliveryWatch::new();
        let mut body = charged_body(
            Bytes::from(vec![1u8; 50]),
            reservation,
            10,
            Duration::from_millis(100),
            DeadlineStart::OnFirstSlice,
            &watch,
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(400), watch.overrun())
                .await
                .is_err(),
            "a body no stream has asked for yet must not be cut"
        );
        let _first = body.frame().await;
        tokio::time::timeout(Duration::from_secs(5), watch.overrun())
            .await
            .expect("once a stream takes the first slice the deadline runs");
    }

    #[tokio::test]
    async fn a_delivered_body_never_raises_the_overrun() {
        let pool = budget();
        let session = pool.session("a");
        let mut reservation = BodyReservation::default();
        reservation.grow(&session, 10).ok().unwrap();
        let watch = DeliveryWatch::new();
        let mut body = charged_body(
            Bytes::from_static(b"abc"),
            reservation,
            10,
            Duration::from_millis(100),
            DeadlineStart::Now,
            &watch,
        );
        while body.frame().await.is_some() {}
        drop(body);
        assert!(
            tokio::time::timeout(Duration::from_millis(400), watch.overrun())
                .await
                .is_err()
        );
        assert_eq!(pool.available_bytes(), 1000);
    }
}
