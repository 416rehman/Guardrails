// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[server.live_stream]` limits: the live update channel, its replay window, ticket bounds and
//! the reconnect backoff clients are told to use (design/27 section 3.7).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const LIVE_STREAM_SECTION: &str = "server.live_stream";
pub(crate) const LIVE_STREAM_KEYS: &[&str] = &[
    "channel_capacity",
    "retention_window",
    "keepalive_secs",
    "ticket_ttl_secs",
    "max_outstanding_tickets",
    "reconnect_initial_ms",
    "reconnect_max_ms",
    "reconnect_jitter_pct",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerLiveStreamLimits {
    /// Events one subscriber may fall behind before it is told to refetch everything.
    pub channel_capacity: usize,
    /// Events kept per stream for a reconnecting client to replay.
    pub retention_window: usize,
    pub keepalive_secs: u64,
    pub ticket_ttl_secs: u64,
    pub max_outstanding_tickets: usize,
    pub reconnect_initial_ms: u32,
    pub reconnect_max_ms: u32,
    /// Random spread added to each reconnect delay, as a percentage of that delay.
    pub reconnect_jitter_pct: u32,
}

pub(crate) fn parse_live_stream(
    sections: &SectionMap<'_>,
) -> Result<ServerLiveStreamLimits, LimitsError> {
    let s = LIVE_STREAM_SECTION;
    Ok(ServerLiveStreamLimits {
        channel_capacity: req_usize(sections, s, "channel_capacity")?,
        retention_window: req_usize(sections, s, "retention_window")?,
        keepalive_secs: req_u64(sections, s, "keepalive_secs")?,
        ticket_ttl_secs: req_u64(sections, s, "ticket_ttl_secs")?,
        max_outstanding_tickets: req_usize(sections, s, "max_outstanding_tickets")?,
        reconnect_initial_ms: req_u32(sections, s, "reconnect_initial_ms")?,
        reconnect_max_ms: req_u32(sections, s, "reconnect_max_ms")?,
        reconnect_jitter_pct: req_u32(sections, s, "reconnect_jitter_pct")?,
    })
}

pub(crate) fn validate_live_stream(live: &ServerLiveStreamLimits) -> Result<(), LimitsError> {
    let as_u64 = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    for (key, value, min, max) in [
        (
            "channel_capacity",
            as_u64(live.channel_capacity),
            16,
            65_536,
        ),
        (
            "retention_window",
            as_u64(live.retention_window),
            as_u64(live.channel_capacity),
            1_000_000,
        ),
        ("keepalive_secs", live.keepalive_secs, 1, 300),
        ("ticket_ttl_secs", live.ticket_ttl_secs, 5, 300),
        (
            "max_outstanding_tickets",
            as_u64(live.max_outstanding_tickets),
            1,
            1_000_000,
        ),
        (
            "reconnect_initial_ms",
            u64::from(live.reconnect_initial_ms),
            100,
            60_000,
        ),
        (
            "reconnect_max_ms",
            u64::from(live.reconnect_max_ms),
            u64::from(live.reconnect_initial_ms),
            3_600_000,
        ),
        (
            "reconnect_jitter_pct",
            u64::from(live.reconnect_jitter_pct),
            0,
            100,
        ),
    ] {
        if !(min..=max).contains(&value) {
            return Err(LimitsError::InvalidBound {
                key: format!("{LIVE_STREAM_SECTION}.{key}"),
                reason: format!("must be in {min}..={max}"),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::load_embedded_limits;

    fn shipped() -> ServerLiveStreamLimits {
        load_embedded_limits()
            .expect("embedded limits")
            .server
            .live_stream
    }

    #[test]
    fn shipped_values_hold_the_invariants() {
        assert!(validate_live_stream(&shipped()).is_ok());
    }

    #[test]
    fn each_broken_invariant_is_named_in_the_error() {
        let cases = [
            (
                ServerLiveStreamLimits {
                    retention_window: 1,
                    ..shipped()
                },
                "retention_window",
            ),
            (
                ServerLiveStreamLimits {
                    reconnect_max_ms: 1,
                    ..shipped()
                },
                "reconnect_max_ms",
            ),
            (
                ServerLiveStreamLimits {
                    reconnect_jitter_pct: 101,
                    ..shipped()
                },
                "reconnect_jitter_pct",
            ),
            (
                ServerLiveStreamLimits {
                    ticket_ttl_secs: 0,
                    ..shipped()
                },
                "ticket_ttl_secs",
            ),
        ];
        for (limits, key) in cases {
            let err = validate_live_stream(&limits).expect_err(key).to_string();
            assert!(err.contains(key), "{err} should name {key}");
        }
    }
}
