// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Scale limits of the server: the budgets of the three tier runtimes, the `router` target and
//! the deterministic benchmark profiles (design/20 sections 1 and 11, design/21 section 3).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const TIER0_SECTION: &str = "server.tier0";
pub(crate) const TIER1_SECTION: &str = "server.tier1";
pub(crate) const TIER2_SECTION: &str = "server.tier2";
pub(crate) const TIER_KEYS: &[&str] = &[
    "worker_threads",
    "max_blocking_threads",
    "max_in_flight",
    "memory_budget_bytes",
    "admission_wait_ms",
    "p99_ms",
];

pub(crate) const ROUTER_SECTION: &str = "server.router";
pub(crate) const ROUTER_KEYS: &[&str] = &[
    "route_ttl_secs",
    "route_stale_if_error_secs",
    "fanout_timeout_ms",
    "fanout_parallel_max",
    "directory_file_max_bytes",
    "directory_organisations_max",
    "lookup_rate_per_window",
    "lookup_rate_window_secs",
    "route_cache_entries",
    "request_max_bytes",
    "response_max_bytes",
    "provider_routes_max",
    "negative_cache_ttl_secs",
    "max_clock_skew_secs",
];

pub(crate) const SCALE_SMOKE_SECTION: &str = "server.scale.smoke";
pub(crate) const SCALE_FULL_SECTION: &str = "server.scale.full";
pub(crate) const SCALE_KEYS: &[&str] = &[
    "seed",
    "organisations",
    "devices_per_organisation",
    "events_per_device",
    "days",
    "sessions_per_device",
    "event_bytes",
    "batch_events",
    "run_ms",
    "saturating_queries",
    "slow_query_ms",
    "failover_percent",
    "burst_multiplier",
    "sample_requests",
    "poll_ms",
    "wait_ms",
];

/// One tier's runtime and admission budget. A tier runs its handlers on its own Tokio runtime
/// of `worker_threads`, admits at most `max_in_flight` requests and `memory_budget_bytes` of
/// request body at once, and refuses a request that waits longer than `admission_wait_ms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierLimits {
    pub worker_threads: usize,
    pub max_blocking_threads: usize,
    pub max_in_flight: usize,
    pub memory_budget_bytes: u64,
    pub admission_wait_ms: u64,
    /// The p99 latency the tier's handlers must hold while another tier is saturated.
    pub p99_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerTierLimits {
    pub tier0: TierLimits,
    pub tier1: TierLimits,
    pub tier2: TierLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerRouterLimits {
    /// `ttl_s` of a signed route, which is also its `Cache-Control` `max-age`.
    pub route_ttl_secs: u32,
    pub route_stale_if_error_secs: u32,
    /// How long the provider read waits for one directory shard before it names it unavailable.
    pub fanout_timeout_ms: u64,
    pub fanout_parallel_max: usize,
    pub directory_file_max_bytes: u64,
    pub directory_organisations_max: usize,
    pub lookup_rate_per_window: u32,
    pub lookup_rate_window_secs: u64,
    /// Routes a cell keeps from the router, so a router outage serves them stale.
    pub route_cache_entries: usize,
    /// Maximum request body size accepted by the router endpoints.
    pub request_max_bytes: usize,
    /// Maximum response body size a cell reads from the router before decoding JSON.
    pub response_max_bytes: usize,
    /// Maximum number of routes returned by a single provider lookup.
    pub provider_routes_max: usize,
    /// Short TTL for caching unknown-organisation lookups in `RouterClient`.
    pub negative_cache_ttl_secs: u32,
    /// Maximum future clock skew allowed on a signed route's `issued_at_s`.
    pub max_clock_skew_secs: u32,
}

/// A deterministic benchmark workload: the same `seed` and sizes give the same events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaleProfile {
    pub seed: u64,
    pub organisations: u32,
    pub devices_per_organisation: u32,
    pub events_per_device: u32,
    /// Days the events of a device are spread over; the S-02 aggregation reads all of them.
    pub days: u32,
    /// Sessions the events of one device belong to.
    pub sessions_per_device: u32,
    /// Bytes one event takes on the bus before the lake rewrites it.
    pub event_bytes: u32,
    pub batch_events: u32,
    pub run_ms: u64,
    /// Slow queries held open on the Tier 2 runtime while Tier 0 is measured.
    pub saturating_queries: u32,
    pub slow_query_ms: u64,
    /// Share of the run after which the simulated bus failover happens.
    pub failover_percent: u32,
    /// Multiple of the sustained event rate the burst phase offers.
    pub burst_multiplier: u32,
    /// Requests of the idle latency sample that S-24 takes before it offers load.
    pub sample_requests: u32,
    /// How often a consumer polls an empty partition.
    pub poll_ms: u64,
    /// The longest a benchmark waits for the server to start or a consumer to catch up.
    pub wait_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerScaleLimits {
    pub smoke: ScaleProfile,
    pub full: ScaleProfile,
}

pub(crate) fn parse_tiers(sections: &SectionMap<'_>) -> Result<ServerTierLimits, LimitsError> {
    Ok(ServerTierLimits {
        tier0: parse_tier(sections, TIER0_SECTION)?,
        tier1: parse_tier(sections, TIER1_SECTION)?,
        tier2: parse_tier(sections, TIER2_SECTION)?,
    })
}

fn parse_tier(sections: &SectionMap<'_>, s: &str) -> Result<TierLimits, LimitsError> {
    Ok(TierLimits {
        worker_threads: req_usize(sections, s, "worker_threads")?,
        max_blocking_threads: req_usize(sections, s, "max_blocking_threads")?,
        max_in_flight: req_usize(sections, s, "max_in_flight")?,
        memory_budget_bytes: req_u64(sections, s, "memory_budget_bytes")?,
        admission_wait_ms: req_u64(sections, s, "admission_wait_ms")?,
        p99_ms: req_u32(sections, s, "p99_ms")?,
    })
}

pub(crate) fn parse_router(sections: &SectionMap<'_>) -> Result<ServerRouterLimits, LimitsError> {
    let s = ROUTER_SECTION;
    Ok(ServerRouterLimits {
        route_ttl_secs: req_u32(sections, s, "route_ttl_secs")?,
        route_stale_if_error_secs: req_u32(sections, s, "route_stale_if_error_secs")?,
        fanout_timeout_ms: req_u64(sections, s, "fanout_timeout_ms")?,
        fanout_parallel_max: req_usize(sections, s, "fanout_parallel_max")?,
        directory_file_max_bytes: req_u64(sections, s, "directory_file_max_bytes")?,
        directory_organisations_max: req_usize(sections, s, "directory_organisations_max")?,
        lookup_rate_per_window: req_u32(sections, s, "lookup_rate_per_window")?,
        lookup_rate_window_secs: req_u64(sections, s, "lookup_rate_window_secs")?,
        route_cache_entries: req_usize(sections, s, "route_cache_entries")?,
        request_max_bytes: req_usize(sections, s, "request_max_bytes")?,
        response_max_bytes: req_usize(sections, s, "response_max_bytes")?,
        provider_routes_max: req_usize(sections, s, "provider_routes_max")?,
        negative_cache_ttl_secs: req_u32(sections, s, "negative_cache_ttl_secs")?,
        max_clock_skew_secs: req_u32(sections, s, "max_clock_skew_secs")?,
    })
}

pub(crate) fn parse_scale(sections: &SectionMap<'_>) -> Result<ServerScaleLimits, LimitsError> {
    Ok(ServerScaleLimits {
        smoke: parse_profile(sections, SCALE_SMOKE_SECTION)?,
        full: parse_profile(sections, SCALE_FULL_SECTION)?,
    })
}

fn parse_profile(sections: &SectionMap<'_>, s: &str) -> Result<ScaleProfile, LimitsError> {
    Ok(ScaleProfile {
        seed: req_u64(sections, s, "seed")?,
        organisations: req_u32(sections, s, "organisations")?,
        devices_per_organisation: req_u32(sections, s, "devices_per_organisation")?,
        events_per_device: req_u32(sections, s, "events_per_device")?,
        days: req_u32(sections, s, "days")?,
        sessions_per_device: req_u32(sections, s, "sessions_per_device")?,
        event_bytes: req_u32(sections, s, "event_bytes")?,
        batch_events: req_u32(sections, s, "batch_events")?,
        run_ms: req_u64(sections, s, "run_ms")?,
        saturating_queries: req_u32(sections, s, "saturating_queries")?,
        slow_query_ms: req_u64(sections, s, "slow_query_ms")?,
        failover_percent: req_u32(sections, s, "failover_percent")?,
        burst_multiplier: req_u32(sections, s, "burst_multiplier")?,
        sample_requests: req_u32(sections, s, "sample_requests")?,
        poll_ms: req_u64(sections, s, "poll_ms")?,
        wait_ms: req_u64(sections, s, "wait_ms")?,
    })
}

pub(crate) fn validate_scale(
    tiers: &ServerTierLimits,
    router: &ServerRouterLimits,
    scale: &ServerScaleLimits,
) -> Result<(), LimitsError> {
    for (section, tier) in [
        (TIER0_SECTION, &tiers.tier0),
        (TIER1_SECTION, &tiers.tier1),
        (TIER2_SECTION, &tiers.tier2),
    ] {
        validate_tier(section, tier)?;
    }
    if tiers.tier0.p99_ms > tiers.tier1.p99_ms || tiers.tier1.p99_ms > tiers.tier2.p99_ms {
        return Err(bound(
            TIER0_SECTION,
            "p99_ms",
            "must not exceed the next tier's budget",
        ));
    }
    validate_router(router)?;
    validate_profile(SCALE_SMOKE_SECTION, &scale.smoke)?;
    validate_profile(SCALE_FULL_SECTION, &scale.full)?;
    if scale.smoke.organisations > scale.full.organisations {
        return Err(bound(
            SCALE_SMOKE_SECTION,
            "organisations",
            "must not exceed the full profile",
        ));
    }
    Ok(())
}

fn validate_tier(section: &str, tier: &TierLimits) -> Result<(), LimitsError> {
    let as_u64 = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    check(
        section,
        "worker_threads",
        as_u64(tier.worker_threads),
        1,
        512,
    )?;
    check(
        section,
        "max_blocking_threads",
        as_u64(tier.max_blocking_threads),
        1,
        4_096,
    )?;
    check(
        section,
        "max_in_flight",
        as_u64(tier.max_in_flight),
        1,
        100_000,
    )?;
    check(
        section,
        "memory_budget_bytes",
        tier.memory_budget_bytes,
        1_048_576,
        1 << 36,
    )?;
    check(
        section,
        "admission_wait_ms",
        tier.admission_wait_ms,
        0,
        60_000,
    )?;
    check(section, "p99_ms", u64::from(tier.p99_ms), 1, 600_000)
}

fn validate_router(router: &ServerRouterLimits) -> Result<(), LimitsError> {
    let s = ROUTER_SECTION;
    let as_u64 = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    check(
        s,
        "route_ttl_secs",
        u64::from(router.route_ttl_secs),
        1,
        3_600,
    )?;
    check(
        s,
        "route_stale_if_error_secs",
        u64::from(router.route_stale_if_error_secs),
        0,
        604_800,
    )?;
    check(s, "fanout_timeout_ms", router.fanout_timeout_ms, 1, 60_000)?;
    check(
        s,
        "fanout_parallel_max",
        as_u64(router.fanout_parallel_max),
        1,
        256,
    )?;
    check(
        s,
        "directory_file_max_bytes",
        router.directory_file_max_bytes,
        1_024,
        67_108_864,
    )?;
    check(
        s,
        "directory_organisations_max",
        as_u64(router.directory_organisations_max),
        1,
        10_000_000,
    )?;
    check(
        s,
        "lookup_rate_per_window",
        u64::from(router.lookup_rate_per_window),
        1,
        1_000_000,
    )?;
    check(
        s,
        "lookup_rate_window_secs",
        router.lookup_rate_window_secs,
        1,
        86_400,
    )?;
    check(
        s,
        "route_cache_entries",
        as_u64(router.route_cache_entries),
        1,
        1_000_000,
    )?;
    check(
        s,
        "request_max_bytes",
        as_u64(router.request_max_bytes),
        256,
        1_048_576,
    )?;
    check(
        s,
        "response_max_bytes",
        as_u64(router.response_max_bytes),
        1_024,
        16_777_216,
    )?;
    check(
        s,
        "provider_routes_max",
        as_u64(router.provider_routes_max),
        1,
        10_000,
    )?;
    check(
        s,
        "negative_cache_ttl_secs",
        u64::from(router.negative_cache_ttl_secs),
        1,
        300,
    )?;
    check(
        s,
        "max_clock_skew_secs",
        u64::from(router.max_clock_skew_secs),
        0,
        300,
    )
}

fn validate_profile(section: &str, p: &ScaleProfile) -> Result<(), LimitsError> {
    check(
        section,
        "organisations",
        u64::from(p.organisations),
        1,
        1_000_000,
    )?;
    check(
        section,
        "devices_per_organisation",
        u64::from(p.devices_per_organisation),
        1,
        10_000_000,
    )?;
    check(
        section,
        "events_per_device",
        u64::from(p.events_per_device),
        1,
        10_000_000,
    )?;
    check(section, "days", u64::from(p.days), 1, 3_650)?;
    check(
        section,
        "sessions_per_device",
        u64::from(p.sessions_per_device),
        1,
        1_000_000,
    )?;
    check(
        section,
        "event_bytes",
        u64::from(p.event_bytes),
        1,
        1_048_576,
    )?;
    check(
        section,
        "sample_requests",
        u64::from(p.sample_requests),
        1,
        1_000_000,
    )?;
    check(section, "poll_ms", p.poll_ms, 1, 60_000)?;
    check(section, "wait_ms", p.wait_ms, 1, 3_600_000)?;
    check(
        section,
        "batch_events",
        u64::from(p.batch_events),
        1,
        100_000,
    )?;
    check(section, "run_ms", p.run_ms, 1, 86_400_000)?;
    check(
        section,
        "saturating_queries",
        u64::from(p.saturating_queries),
        1,
        100_000,
    )?;
    check(section, "slow_query_ms", p.slow_query_ms, 1, 3_600_000)?;
    check(
        section,
        "failover_percent",
        u64::from(p.failover_percent),
        1,
        99,
    )?;
    check(
        section,
        "burst_multiplier",
        u64::from(p.burst_multiplier),
        1,
        1_000,
    )
}

fn check(section: &str, key: &str, value: u64, min: u64, max: u64) -> Result<(), LimitsError> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(bound(section, key, &format!("must be in {min}..={max}")))
    }
}

fn bound(section: &str, key: &str, reason: &str) -> LimitsError {
    LimitsError::InvalidBound {
        key: format!("{section}.{key}"),
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::load_embedded_limits;

    fn shipped() -> (ServerTierLimits, ServerRouterLimits, ServerScaleLimits) {
        let server = load_embedded_limits().expect("embedded limits").server;
        (server.tiers, server.router, server.scale)
    }

    #[test]
    fn shipped_values_hold_the_invariants() {
        let (tiers, router, scale) = shipped();
        assert_eq!(validate_scale(&tiers, &router, &scale), Ok(()));
        assert_eq!(tiers.tier0.p99_ms, 150);
    }

    #[test]
    fn each_broken_invariant_is_named_in_the_error() {
        let (tiers, router, scale) = shipped();
        let zero_workers = ServerTierLimits {
            tier1: TierLimits {
                worker_threads: 0,
                ..tiers.tier1.clone()
            },
            ..tiers.clone()
        };
        let inverted = ServerTierLimits {
            tier0: TierLimits {
                p99_ms: tiers.tier2.p99_ms.saturating_add(1),
                ..tiers.tier0.clone()
            },
            ..tiers.clone()
        };
        let oversized_smoke = ServerScaleLimits {
            smoke: ScaleProfile {
                organisations: scale.full.organisations.saturating_add(1),
                ..scale.smoke.clone()
            },
            ..scale.clone()
        };
        for (broken, key) in [
            (
                validate_scale(&zero_workers, &router, &scale),
                "server.tier1.worker_threads",
            ),
            (
                validate_scale(&inverted, &router, &scale),
                "server.tier0.p99_ms",
            ),
            (
                validate_scale(
                    &tiers,
                    &ServerRouterLimits {
                        fanout_parallel_max: 0,
                        ..router.clone()
                    },
                    &scale,
                ),
                "server.router.fanout_parallel_max",
            ),
            (
                validate_scale(&tiers, &router, &oversized_smoke),
                "server.scale.smoke.organisations",
            ),
        ] {
            let message = format!("{broken:?}");
            assert!(message.contains(key), "{key} missing from {message}");
        }
    }
}
