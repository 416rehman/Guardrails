// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Reading and decoding MITM bodies against the shared byte budget (`mitm_budget`): every byte
//! held is charged before it is allocated and a body that stalls is given up on. Handing a body
//! on is `mitm_delivery`.

use axum::body::Bytes;
use axum::http::{HeaderName, HeaderValue, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use tokio::time::{Instant, timeout, timeout_at};

use grdr_llm_proto::ProtoError;
use grdr_llm_proto::compression::{ContentEncodingKind, OutputGate, decompress_gated};

use crate::ProxyError;
use crate::mitm_budget::{BodyReservation, BufferError, SessionBudget};
use crate::mitm_http::{MitmBoxBody, mitm_denial_response};
use crate::streaming_policy::MAX_DECOMPRESSION_RATIO;

const BUSY_RETRY_AFTER_SECS: &str = "1";

pub(crate) struct BufferedBody {
    pub(crate) bytes: Bytes,
    pub(crate) reservation: BodyReservation,
}

/// Which way a body was travelling when it failed; it picks the status the failure gets.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Direction {
    /// From the agent, buffered for inspection.
    Request,
    /// From the upstream, buffered for inspection.
    Response,
}

/// Charges decoder output growth to a reservation. `refusal` keeps why the budget said no, to
/// tell it apart from a malformed or oversized stream.
struct ReservationGate {
    reservation: BodyReservation,
    budget: SessionBudget,
    refusal: Option<BufferError>,
}

impl OutputGate for ReservationGate {
    fn grow(&mut self, additional_bytes: usize) -> Result<(), ProtoError> {
        self.reservation
            .grow(&self.budget, additional_bytes)
            .map_err(|refusal| {
                self.refusal = Some(refusal);
                ProtoError::DecompressionRejected("proxy body budget exhausted")
            })
    }
}

/// Reads a body of at most `max_bytes`. The buffer's capacity, not just its length, is
/// reserved before it grows, and the read ends with `TimedOut` when the sender is idle for
/// too long or the whole body takes longer than the configured deadline.
pub(crate) async fn read_bounded_incoming(
    mut body: Incoming,
    max_bytes: usize,
    budget: &SessionBudget,
) -> Result<BufferedBody, BufferError> {
    let config = budget.config();
    let deadline = Instant::now()
        .checked_add(config.read_deadline)
        .ok_or(BufferError::TimedOut)?;
    let mut bytes: Vec<u8> = Vec::new();
    let mut reservation = BodyReservation::default();
    loop {
        let next = timeout_at(deadline, timeout(config.read_idle, body.frame()))
            .await
            .map_err(|_| BufferError::TimedOut)?
            .map_err(|_| BufferError::TimedOut)?;
        let Some(frame_res) = next else { break };
        let frame =
            frame_res.map_err(|e| BufferError::Rejected(ProxyError::Transport(e.to_string())))?;
        let Some(chunk) = frame.data_ref() else {
            continue;
        };
        extend_charged(&mut bytes, chunk, max_bytes, &mut reservation, budget)?;
    }
    bytes.shrink_to_fit();
    reservation.shrink_to(bytes.len());
    Ok(BufferedBody {
        bytes: Bytes::from(bytes),
        reservation,
    })
}

/// Appends `chunk` to `buf` without letting `buf` pass `limit`. The capacity the buffer grows by
/// is reserved first, so the reservation always covers what is really allocated.
pub(crate) fn extend_charged(
    buf: &mut Vec<u8>,
    chunk: &[u8],
    limit: usize,
    reservation: &mut BodyReservation,
    budget: &SessionBudget,
) -> Result<(), BufferError> {
    let needed = buf.len().saturating_add(chunk.len());
    if needed > limit {
        return Err(BufferError::Rejected(ProxyError::Sr39Rejected(
            "MITM payload exceeds bounded limit".into(),
        )));
    }
    if needed > buf.capacity() {
        let target = needed.max(buf.capacity().saturating_mul(2)).min(limit);
        reservation.grow(budget, target.saturating_sub(buf.capacity()))?;
        buf.try_reserve_exact(target.saturating_sub(buf.len()))
            .map_err(|_| BufferError::Busy)?;
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

/// Decodes `body` on the blocking pool, charging the decoded bytes to its reservation as the
/// output grows, then returns the reservation to the size of the decoded body alone.
pub(crate) async fn decode_charged(
    body: BufferedBody,
    encodings: Vec<ContentEncodingKind>,
    max_bytes: usize,
    budget: &SessionBudget,
) -> Result<BufferedBody, BufferError> {
    let BufferedBody { bytes, reservation } = body;
    let gate = ReservationGate {
        reservation,
        budget: budget.clone(),
        refusal: None,
    };
    let (outcome, gate) = budget
        .run_blocking(move || {
            let mut gate = gate;
            let outcome = decompress_gated(
                &bytes,
                &encodings,
                max_bytes,
                MAX_DECOMPRESSION_RATIO,
                &mut gate,
            );
            (outcome, gate)
        })
        .await
        .map_err(BufferError::Rejected)?;
    match (outcome, gate.refusal) {
        (Ok(decoded), _) => {
            let mut reservation = gate.reservation;
            reservation.shrink_to(decoded.len());
            Ok(BufferedBody {
                bytes: Bytes::from(decoded),
                reservation,
            })
        }
        (Err(_), Some(refusal)) => Err(refusal),
        (Err(err), None) => Err(BufferError::Rejected(ProxyError::Sr39Rejected(format!(
            "compressed body rejected (>100:1 bomb or malformed): {err}"
        )))),
    }
}

/// The reply for a body that could not be buffered: 503 with `Retry-After` when the budget is
/// full right now, a refusal that is not worth retrying when the body alone is more than a
/// session may hold, a timeout when the sender stalled, and a denial when the body itself is not
/// acceptable.
pub(crate) fn buffer_failure_response(err: BufferError, way: Direction) -> Response<MitmBoxBody> {
    let (timed_out, too_large) = match way {
        Direction::Request => (StatusCode::REQUEST_TIMEOUT, StatusCode::PAYLOAD_TOO_LARGE),
        Direction::Response => (StatusCode::GATEWAY_TIMEOUT, StatusCode::BAD_GATEWAY),
    };
    match err {
        BufferError::Busy => mitm_busy_response(),
        BufferError::TooLarge => status_response(
            too_large,
            "GRDR-PROXY-0006: body is larger than one session may buffer; retrying will not help",
        ),
        BufferError::TimedOut => mitm_timeout_response(timed_out),
        BufferError::Rejected(err) => mitm_denial_response(&err),
    }
}

fn mitm_busy_response() -> Response<MitmBoxBody> {
    let mut resp = status_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "GRDR-PROXY-0006: proxy body buffer budget exhausted; retry shortly",
    );
    resp.headers_mut().insert(
        HeaderName::from_static("retry-after"),
        HeaderValue::from_static(BUSY_RETRY_AFTER_SECS),
    );
    resp
}

fn mitm_timeout_response(status: StatusCode) -> Response<MitmBoxBody> {
    status_response(
        status,
        "GRDR-PROXY-0006: body did not arrive in time and was dropped",
    )
}

fn status_response(status: StatusCode, message: &str) -> Response<MitmBoxBody> {
    let payload = serde_json::json!({
        "error": message,
        "code": "GRDR-PROXY-0006"
    })
    .to_string();
    let body = http_body_util::Full::new(Bytes::from(payload))
        .map_err(|never| -> ProxyError { match never {} })
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("application/json"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_response_is_503_with_retry_after() {
        let resp = mitm_busy_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp.headers().get("retry-after").unwrap(), "1");
    }

    #[test]
    fn timeout_response_carries_the_status_it_was_given() {
        assert_eq!(
            mitm_timeout_response(StatusCode::REQUEST_TIMEOUT).status(),
            StatusCode::REQUEST_TIMEOUT
        );
    }
}
