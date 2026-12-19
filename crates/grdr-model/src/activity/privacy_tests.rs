// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Privacy, retention and Coverage invariants of the engine: pseudonymous organisations, small
//! groups, the store's own horizon and hostile filters.

#![allow(clippy::arithmetic_side_effects, clippy::get_unwrap)]

use grdr_proto::api::activity::{
    AggregateEventsRequest, CompareEventsRequest, GetEventRequest, GetFacetCountsRequest,
    GetSessionSummaryRequest, Lens, ListEventPatternsRequest, ListSessionEventsRequest,
    SearchEventsRequest, TailEventsRequest, TimeRange, ValueShare, lens,
};
use grdr_proto::common::{CouldNotLookReason, coverage};
use jiff::Timestamp;

use super::tests::{MemSource, NOW_MS, hour_lens, limits, org_ctx, receipt, seeded};
use super::*;
use crate::{IdentityMode, Verdict};

fn pseudonymous<'a>(
    src: &'a MemSource,
    lim: &'a grdr_schema::limits::ActivityLimits,
) -> ActivityContext<'a> {
    ActivityContext {
        privacy: ReadPrivacy {
            identity_mode: IdentityMode::Pseudonymous,
            audience: ReadAudience::Organisation,
        },
        ..org_ctx(src, lim)
    }
}

#[test]
fn pseudonymous_organisations_never_see_or_filter_a_person_identifier() {
    let src = MemSource::new(seeded(6, 2, 1, 1));
    let lim = limits();
    let ctx = pseudonymous(&src, &lim);

    let schema = activity_schema(lim.retention_secs, IdentityMode::Pseudonymous).unwrap();
    assert!(
        schema
            .fields
            .iter()
            .all(|f| f.name != "user_id" && f.name != "user_display"),
        "person fields leave the published schema"
    );
    let named = activity_schema(lim.retention_secs, IdentityMode::Named).unwrap();
    assert!(named.fields.iter().any(|f| f.name == "user_id"));

    let filtered = SearchEventsRequest {
        lens: Lens {
            filter: "user_id = \"usr_x\"".into(),
            ..hour_lens()
        }
        .into(),
        ..Default::default()
    };
    let err = search_events(&ctx, &filtered).unwrap_err();
    assert_eq!(err.coded.code, CODE_ACTIVITY_PERSON_REFUSED);
    let nested = SearchEventsRequest {
        lens: Lens {
            filter: "verdict = deny OR NOT (user_id = \"usr_x\")".into(),
            ..hour_lens()
        }
        .into(),
        ..Default::default()
    };
    assert_eq!(
        search_events(&ctx, &nested).unwrap_err().coded.code,
        CODE_ACTIVITY_PERSON_REFUSED
    );
    let in_session = ListSessionEventsRequest {
        id: "ses_1".into(),
        lens: Lens {
            filter: "user_id = \"usr_x\"".into(),
            ..Lens::default()
        }
        .into(),
        ..Default::default()
    };
    assert_eq!(
        list_session_events(&ctx, &in_session)
            .unwrap_err()
            .coded
            .code,
        CODE_ACTIVITY_PERSON_REFUSED
    );
    assert_eq!(src.scans.get(), 0, "refused before any data is read");

    let page = search_events(
        &ctx,
        &SearchEventsRequest {
            lens: hour_lens().into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!page.events.is_empty());
    assert!(page.events.iter().all(|e| e.user_id.is_empty()));
    let id = page.events[0].event_id.clone();
    let event = get_event(
        &ctx,
        &GetEventRequest {
            id,
            ..Default::default()
        },
        false,
    )
    .unwrap();
    assert!(event.event.into_option().unwrap().user_id.is_empty());
    let session = list_session_events(
        &ctx,
        &ListSessionEventsRequest {
            id: "ses_1".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(session.events.iter().all(|e| e.user_id.is_empty()));
    let summary = get_session_summary(
        &ctx,
        &GetSessionSummaryRequest {
            id: "ses_1".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(summary.session.into_option().unwrap().user_id, None);

    let named_ctx = org_ctx(&src, &lim);
    let named_page = search_events(
        &named_ctx,
        &SearchEventsRequest {
            lens: hour_lens().into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(named_page.events.iter().all(|e| !e.user_id.is_empty()));
}

/// A row on `device` that survives sampling at `rate`, so it carries a weight of `rate`.
fn sampled_row(device: &str, rate: u32) -> ActivityRow {
    (900_000..)
        .map(|i| row_from_receipt(&receipt(i, Verdict::Allow, None, device), None, false))
        .find(|r| keep_in_sample(r, rate))
        .map(|mut r| {
            r.observed_ms = NOW_MS - 1_000;
            r
        })
        .unwrap()
}

#[test]
fn suppression_tests_the_events_read_not_their_sampled_weight() {
    let mut rows = seeded(20_000, 0, 0, 0);
    let rate = 11;
    rows.push(sampled_row("dev_rare", rate));
    let src = MemSource::new(rows);
    let mut lim = limits();
    lim.interactive_scan_rows = 2_000;
    let ctx = org_ctx(&src, &lim);
    let resp = get_facet_counts(
        &ctx,
        &GetFacetCountsRequest {
            lens: hour_lens().into(),
            facets: vec!["device_id".into()],
            top_k: 10,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(matches!(
        resp.coverage.into_option().unwrap().state,
        Some(coverage::State::Sampled(s)) if s.rate == rate
    ));
    let rare = resp.facets[0]
        .values
        .iter()
        .find(|v| v.value == "dev_rare")
        .unwrap();
    assert!(
        rare.suppressed,
        "one event weighted to {rate} is still one event"
    );
    assert_eq!(rare.count, 0);
}

#[test]
fn a_suppressed_facet_value_cannot_be_recovered_by_differencing() {
    let mut rows = seeded(40, 0, 0, 0);
    for r in rows.iter_mut().take(2) {
        r.event.device_id = "dev_rare".into();
    }
    let src = MemSource::new(rows);
    let lim = limits();
    let ctx = org_ctx(&src, &lim);
    let resp = get_facet_counts(
        &ctx,
        &GetFacetCountsRequest {
            lens: hour_lens().into(),
            facets: vec!["device_id".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let facet = &resp.facets[0];
    let shown: u64 = facet.values.iter().map(|v| v.count).sum();
    assert_eq!(
        shown + facet.other_count,
        40,
        "other_count holds the suppressed values"
    );
    assert!(facet.other_count >= u64::from(lim.small_group_min));
    let total = aggregate_events(
        &ctx,
        &AggregateEventsRequest {
            lens: hour_lens().into(),
            ..Default::default()
        },
    )
    .unwrap();
    let all = total.totals[0].values[0].value;
    assert!(all - shown >= u64::from(lim.small_group_min));
}

/// 30 events on `dev_a`, 10 on `dev_b` and one on `dev_c`.
fn skewed_devices() -> MemSource {
    let mut rows = seeded(41, 0, 0, 0);
    for (i, r) in rows.iter_mut().enumerate() {
        r.event.device_id = match i {
            0..30 => "dev_a",
            30..40 => "dev_b",
            _ => "dev_c",
        }
        .into();
    }
    MemSource::new(rows)
}

#[test]
fn values_beyond_the_top_k_cannot_be_recovered_from_the_remainder() {
    let src = skewed_devices();
    let lim = limits();
    let min = u64::from(lim.small_group_min);
    let ctx = org_ctx(&src, &lim);
    let facets = get_facet_counts(
        &ctx,
        &GetFacetCountsRequest {
            lens: hour_lens().into(),
            facets: vec!["device_id".into()],
            top_k: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let other = facets.facets[0].other_count;
    assert!(other == 0 || other >= min, "other_count {other} is dev_c");

    let grouped = aggregate_events(
        &ctx,
        &AggregateEventsRequest {
            lens: hour_lens().into(),
            group_by: vec!["device_id".into()],
            top_k: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let shown: u64 = grouped
        .totals
        .iter()
        .filter(|r| !r.suppressed)
        .map(|r| r.values[0].value)
        .sum();
    let rest = 41 - shown;
    assert!(
        rest == 0 || rest >= min,
        "a grand total less {shown} is dev_c"
    );
}

#[test]
fn compare_divergence_treats_hidden_values_as_one() {
    // dev_c is over-represented in the selection and dev_d under-represented, so their
    // separate share differences add up to far more than the difference of their sum.
    let mut rows = seeded(50, 20, 0, 0);
    for (i, r) in rows.iter_mut().enumerate() {
        r.event.device_id = match i {
            0..30 | 50..65 => "dev_a",
            30..40 => "dev_b",
            65..68 => "dev_c",
            _ => "dev_d",
        }
        .into();
    }
    let src = MemSource::new(rows);
    let lim = limits();
    let resp = compare_events(
        &org_ctx(&src, &lim),
        &CompareEventsRequest {
            selection: Lens {
                filter: "verdict = deny".into(),
                ..hour_lens()
            }
            .into(),
            baseline: hour_lens().into(),
            dimensions: vec!["device_id".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let dim = &resp.dimensions[0];
    let shown: Vec<_> = dim.values.iter().filter(|v| !v.suppressed).collect();
    assert!(
        dim.values
            .iter()
            .any(|v| v.value == "dev_c" && v.suppressed)
    );
    let rest = |side: &dyn Fn(&ValueShare) -> u32| {
        1_000_000 - shown.iter().map(|v| i64::from(side(v))).sum::<i64>()
    };
    let shown_diff: i64 = shown
        .iter()
        .map(|v| (i64::from(v.selection_ppm) - i64::from(v.baseline_ppm)).abs())
        .sum();
    let expected =
        (shown_diff + (rest(&|v| v.selection_ppm) - rest(&|v| v.baseline_ppm)).abs()) / 2;
    assert!(
        (i64::from(dim.divergence_ppm) - expected).abs() <= 4,
        "divergence {} reveals how dev_c and dev_d split, expected about {expected}",
        dim.divergence_ppm
    );
}

#[test]
fn patterns_under_a_pinned_lens_hide_small_groups_except_from_their_owner() {
    let mut rows = seeded(40, 2, 0, 0);
    for (i, r) in rows.iter_mut().enumerate() {
        r.event.device_id = "dev_p".into();
        r.event.target_template = match i {
            0..28 | 40.. => "t_big",
            28..38 => "t_mid",
            _ => "t_small",
        }
        .into();
    }
    let src = MemSource::new(rows);
    let lim = limits();
    let req = ListEventPatternsRequest {
        lens: Lens {
            filter: "device_id = dev_p".into(),
            ..hour_lens()
        }
        .into(),
        ..Default::default()
    };
    let org = list_event_patterns(&org_ctx(&src, &lim), &req).unwrap();
    let pattern = |resp: &grdr_proto::api::activity::ListEventPatternsResponse, t: &str| {
        resp.patterns
            .iter()
            .find(|p| p.template == t)
            .cloned()
            .unwrap()
    };
    let small = pattern(&org, "t_small");
    assert!(small.suppressed && small.count == 0 && small.sparkline.is_empty());
    assert!(
        pattern(&org, "t_mid").suppressed,
        "the hidden patterns add up to at least the threshold"
    );
    let big = pattern(&org, "t_big");
    assert_eq!(big.count, 30);
    assert!(
        big.verdict_mix
            .iter()
            .all(|v| v.count >= u64::from(lim.small_group_min)),
        "{:?}",
        big.verdict_mix
    );
    assert!(
        big.sparkline
            .iter()
            .all(|n| *n == 0 || *n >= u64::from(lim.small_group_min))
    );

    let owner = ActivityContext {
        privacy: ReadPrivacy {
            identity_mode: IdentityMode::Named,
            audience: ReadAudience::Owner,
        },
        ..org_ctx(&src, &lim)
    };
    let own = list_event_patterns(&owner, &req).unwrap();
    assert_eq!(pattern(&own, "t_small").count, 2);
    assert_eq!(pattern(&own, "t_big").verdict_mix.len(), 2);
}

#[test]
fn a_lens_pinned_to_a_session_suppresses_small_counts_except_for_their_owner() {
    let src = MemSource::new(seeded(30, 2, 1, 0));
    let lim = limits();
    let req = GetFacetCountsRequest {
        lens: Lens {
            filter: "session_id = ses_2".into(),
            ..hour_lens()
        }
        .into(),
        facets: vec!["verdict".into()],
        ..Default::default()
    };
    let org = get_facet_counts(&org_ctx(&src, &lim), &req).unwrap();
    assert!(org.facets[0].values.iter().any(|v| v.suppressed));
    let owner = ActivityContext {
        privacy: ReadPrivacy {
            identity_mode: IdentityMode::Named,
            audience: ReadAudience::Owner,
        },
        ..org_ctx(&src, &lim)
    };
    let own = get_facet_counts(&owner, &req).unwrap();
    assert!(own.facets[0].values.iter().all(|v| !v.suppressed));
}

#[test]
fn events_older_than_retention_are_not_returned_by_identifier() {
    let mut row = seeded(1, 0, 0, 0).remove(0);
    let lim = limits();
    row.observed_ms = NOW_MS - i64::try_from(lim.retention_secs).unwrap() * 1_000 - 1;
    let id = row.event.event_id.clone();
    let src = MemSource::new(vec![row]);
    let err = get_event(
        &org_ctx(&src, &lim),
        &GetEventRequest {
            id,
            ..Default::default()
        },
        false,
    )
    .unwrap_err();
    assert_eq!(err.kind, ActivityErrorKind::NotFound);
}

#[test]
fn exact_reads_are_refused_above_the_interactive_scan_budget() {
    let src = MemSource::new(seeded(1_500, 0, 0, 0));
    let mut lim = limits();
    lim.interactive_scan_rows = 1_000;
    lim.background_threshold_rows = 2_000;
    let ctx = org_ctx(&src, &lim);
    let search = search_events(
        &ctx,
        &SearchEventsRequest {
            lens: hour_lens().into(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(search.coded.code, CODE_ACTIVITY_TOO_LARGE);
    let tail = tail_events(
        &ctx,
        &TailEventsRequest {
            lens: hour_lens().into(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(tail.coded.code, CODE_ACTIVITY_TOO_LARGE);
    let sessions = session_match_counts(&ctx, &hour_lens()).unwrap_err();
    assert_eq!(sessions.coded.code, CODE_ACTIVITY_TOO_LARGE);
    assert_eq!(src.scans.get(), 0);

    // Session reads estimate rows within that one session, so they still work when the fleet
    // exceeds the interactive budget, while an oversized session itself is refused before scan.
    assert!(
        get_session_summary(
            &ctx,
            &GetSessionSummaryRequest {
                id: "ses_0".into(),
                ..Default::default()
            }
        )
        .is_ok()
    );
    assert!(
        list_session_events(
            &ctx,
            &ListSessionEventsRequest {
                id: "ses_0".into(),
                ..Default::default()
            }
        )
        .is_ok()
    );
    assert!(
        get_event(
            &ctx,
            &GetEventRequest {
                id: "att_000000".into(),
                ..Default::default()
            },
            false,
        )
        .is_ok()
    );

    let mut oversized = seeded(1_100, 0, 0, 0);
    for (idx, r) in oversized.iter_mut().enumerate() {
        r.event.session_id = if idx < 1_050 { "ses_0" } else { "ses_1" }.into();
    }
    let big_src = MemSource::new(oversized);
    let big_ctx = org_ctx(&big_src, &lim);
    let err = get_session_summary(
        &big_ctx,
        &GetSessionSummaryRequest {
            id: "ses_0".into(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.coded.code, CODE_ACTIVITY_TOO_LARGE);
    let err = list_session_events(
        &big_ctx,
        &ListSessionEventsRequest {
            id: "ses_0".into(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.coded.code, CODE_ACTIVITY_TOO_LARGE);
    let err = get_event(
        &big_ctx,
        &GetEventRequest {
            id: "att_000000".into(),
            ..Default::default()
        },
        false,
    )
    .unwrap_err();
    assert_eq!(err.coded.code, CODE_ACTIVITY_TOO_LARGE);
    assert_eq!(big_src.scans.get(), 0);
}

#[test]
fn hostile_lens_filters_are_refused_before_any_read() {
    let src = MemSource::new(seeded(5, 0, 0, 0));
    let lim = limits();
    let ctx = org_ctx(&src, &lim);
    for filter in [
        format!("{}verdict = deny{}", "(".repeat(20_000), ")".repeat(20_000)),
        format!("{}verdict = deny{}", "(".repeat(40), ")".repeat(40)),
        format!("{}verdict = deny", "NOT ".repeat(40)),
    ] {
        let err = search_events(
            &ctx,
            &SearchEventsRequest {
                lens: Lens {
                    filter,
                    ..hour_lens()
                }
                .into(),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.coded.code, CODE_ACTIVITY_INVALID_FILTER);
    }
    assert_eq!(src.scans.get(), 0);
}

fn snapshot(
    receipts: &[crate::DecisionReceipt],
    dropped_through: Option<Timestamp>,
) -> SnapshotSource {
    SnapshotSource::new(&SnapshotRecords {
        receipts,
        attempts: &[],
        findings: &[],
        sessions: &[],
        revision: 1,
        dropped_through,
    })
}

#[test]
fn a_store_that_dropped_events_never_reports_the_window_complete() {
    let receipts: Vec<_> = (0..20)
        .map(|i| receipt(i, Verdict::Allow, None, "dev_0"))
        .collect();
    let lim = limits();
    let read = |source: &SnapshotSource, l: Lens| {
        search_events(
            &org_ctx(source, &lim),
            &SearchEventsRequest {
                lens: l.into(),
                ..Default::default()
            },
        )
        .unwrap()
        .coverage
        .into_option()
        .unwrap()
    };
    let whole = snapshot(&receipts, None);
    assert!(matches!(
        read(&whole, hour_lens()).state,
        Some(coverage::State::Complete(_))
    ));

    let through = receipts[4].decided_at;
    let trimmed = snapshot(&receipts[5..], Some(through));
    let cov = read(&trimmed, hour_lens());
    assert!(matches!(cov.state, Some(coverage::State::Partial(_))));
    let gap = cov.gaps.first().unwrap();
    assert_eq!(gap.reason, CouldNotLookReason::Retention);
    assert!(gap.end_time.parse::<Timestamp>().unwrap() > through);

    let ts = |t: Timestamp| t.to_string();
    let before = Lens {
        window: Some(lens::Window::from(TimeRange {
            start_time: ts(receipts[0].decided_at),
            end_time: ts(through),
            ..Default::default()
        })),
        ..Lens::default()
    };
    assert!(matches!(
        read(&trimmed, before).state,
        Some(coverage::State::CouldNotLook(_))
    ));
}

#[test]
fn window_straddling_retention_floor_reports_partial_coverage() {
    let mut lim = limits();
    lim.retention_secs = 3_600;
    let src = MemSource::new(seeded(4, 0, 0, 0));
    let ctx = org_ctx(&src, &lim);
    let floor = ctx.retention_floor_ms();
    let start = Timestamp::from_millisecond(floor - 60_000)
        .unwrap()
        .to_string();
    let end = Timestamp::from_millisecond(floor + 600_000)
        .unwrap()
        .to_string();
    let resp = search_events(
        &ctx,
        &SearchEventsRequest {
            lens: Lens {
                window: Some(lens::Window::from(TimeRange {
                    start_time: start,
                    end_time: end,
                    ..Default::default()
                })),
                ..Lens::default()
            }
            .into(),
            ..Default::default()
        },
    )
    .unwrap();
    let cov = resp.coverage.into_option().unwrap();
    assert!(
        matches!(cov.state, Some(coverage::State::Partial(_))),
        "{cov:?}"
    );
    assert_eq!(cov.gaps.len(), 1, "{cov:?}");
    assert_eq!(cov.gaps[0].reason, CouldNotLookReason::Retention);
}

#[test]
fn compare_suppresses_small_person_linked_totals() {
    let src = MemSource::new(seeded(10, 0, 0, 0));
    let lim = limits();
    let req = CompareEventsRequest {
        selection: Lens {
            filter: "device_id = dev_0".into(),
            ..hour_lens()
        }
        .into(),
        baseline: hour_lens().into(),
        dimensions: vec!["action_class".into()],
        ..Default::default()
    };
    let org = compare_events(&org_ctx(&src, &lim), &req).unwrap();
    assert_eq!(org.selection_total, 0);
    assert_eq!(org.baseline_total, 10);
    assert!(
        org.dimensions[0]
            .values
            .iter()
            .all(|v| v.suppressed && v.selection_count == 0 && v.baseline_count == 0)
    );

    let owner_ctx = ActivityContext {
        privacy: ReadPrivacy {
            audience: ReadAudience::Owner,
            identity_mode: IdentityMode::Named,
        },
        ..org_ctx(&src, &lim)
    };
    let owner = compare_events(&owner_ctx, &req).unwrap();
    assert_eq!(owner.selection_total, 3);
    assert_eq!(owner.baseline_total, 10);
}

#[test]
fn get_session_summary_before_retention_floor_reports_retention_coverage() {
    let mut lim = limits();
    lim.retention_secs = 60;
    let src = MemSource::new(seeded(1, 0, 0, 0));
    let ctx = org_ctx(&src, &lim);
    let old_rows = seeded(1, 0, 0, 0);
    let lens = super::read_sessions::session_lens(&ctx, &old_rows);
    assert_eq!(lens.retention_floor_ms, ctx.retention_floor_ms());
    let cov =
        super::plan::coverage(&ctx, &lens, 1, grdr_proto::common::CoverageSource::Raw).unwrap();
    assert!(
        matches!(cov.state, Some(coverage::State::CouldNotLook(_))),
        "{cov:?}"
    );
    assert_eq!(cov.gaps[0].reason, CouldNotLookReason::Retention);
}
