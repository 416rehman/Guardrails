// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![allow(clippy::arithmetic_side_effects, clippy::get_unwrap)]

use std::cell::Cell;
use std::collections::BTreeMap;

use grdr_proto::api::activity::{
    AggregateEventsRequest, CompareEventsRequest, EventCursor, GetFacetCountsRequest, Lens,
    ListEventPatternsRequest, ListSessionEventsRequest, PageDirection, RelativeWindow,
    SearchEventsRequest, SuggestValuesRequest, TimeRange, aggregate_events_request::Bucketing,
    lens, list_session_events_request::Anchor,
};
use grdr_proto::common::{CoverageGap, CoverageSource, RollupGrain, SessionSummary, coverage};
use grdr_schema::limits::{ActivityLimits, FilterLimits, load_embedded_limits};
use jiff::Timestamp;

use super::*;
use crate::{ActionClass, ControlPoint, DecisionReceipt, Mode, Verdict};

pub(super) const NOW_MS: i64 = 1_796_000_400_000;
pub(super) const CANARY: &str = "CANARY-5e1f";
const FILTER_LIMITS: FilterLimits = FilterLimits {
    max_chars: 2_048,
    max_depth: 16,
    max_terms: 16,
};

pub(super) struct MemSource {
    pub rows: Vec<ActivityRow>,
    pub grains: Vec<RollupGrain>,
    pub scans: Cell<usize>,
}

impl MemSource {
    pub(super) fn new(rows: Vec<ActivityRow>) -> Self {
        Self {
            rows,
            grains: Vec::new(),
            scans: Cell::new(0),
        }
    }
}

/// A read by the organisation's analysts, under named identity.
pub(super) fn org_ctx<'a>(
    src: &'a dyn ActivitySource,
    lim: &'a ActivityLimits,
) -> ActivityContext<'a> {
    ActivityContext {
        source: src,
        limits: lim,
        filter_limits: &FILTER_LIMITS,
        privacy: ReadPrivacy {
            identity_mode: crate::IdentityMode::Named,
            audience: ReadAudience::Organisation,
        },
        now_ms: NOW_MS,
    }
}

impl ActivitySource for MemSource {
    fn scan(&self, req: &ScanRequest) -> Result<Vec<ActivityRow>, ActivityError> {
        self.scans.set(self.scans.get() + 1);
        Ok(self
            .rows
            .iter()
            .filter(|r| req.window.contains(r.observed_ms))
            .filter(|r| {
                req.device_id
                    .as_deref()
                    .is_none_or(|d| r.event.device_id == d)
            })
            .filter(|r| {
                req.session_id
                    .as_deref()
                    .is_none_or(|s| r.event.session_id == s)
            })
            .filter(|r| keep_in_sample(r, req.sample_rate))
            .cloned()
            .collect())
    }
    fn estimate(&self, req: &ScanRequest) -> Result<u64, ActivityError> {
        Ok(self
            .rows
            .iter()
            .filter(|r| {
                req.window.contains(r.observed_ms)
                    && req
                        .device_id
                        .as_deref()
                        .is_none_or(|d| r.event.device_id == d)
                    && req
                        .session_id
                        .as_deref()
                        .is_none_or(|s| r.event.session_id == s)
            })
            .count() as u64)
    }
    fn event(&self, id: &str) -> Result<Option<EventDetail>, ActivityError> {
        Ok(self
            .rows
            .iter()
            .find(|r| r.event.event_id == id)
            .map(|r| EventDetail {
                row: r.clone(),
                receipt: None,
            }))
    }
    fn rollup_grains(&self) -> &[RollupGrain] {
        &self.grains
    }
    fn rollup(&self, _: RollupGrain, req: &ScanRequest) -> Result<Vec<RollupRow>, ActivityError> {
        let reg = registry()?;
        let mut out: BTreeMap<(i64, BTreeMap<String, String>), u64> = BTreeMap::new();
        for r in self
            .rows
            .iter()
            .filter(|r| req.window.contains(r.observed_ms))
        {
            let keys = reg
                .fields
                .iter()
                .filter(|f| f.rollup != RollupGrain::Unspecified)
                .filter_map(|f| {
                    r.value(&f.name)
                        .map(|v| (f.name.clone(), super::row::wire_value(f, &v)))
                })
                .collect();
            let hour = r.observed_ms - r.observed_ms.rem_euclid(3_600_000);
            *out.entry((hour, keys)).or_default() += 1;
        }
        Ok(out
            .into_iter()
            .map(|((bucket_start_ms, keys), events)| RollupRow {
                bucket_start_ms,
                keys,
                events,
            })
            .collect())
    }
    fn gaps(&self, _: &TimeWindow) -> Result<Vec<CoverageGap>, ActivityError> {
        Ok(Vec::new())
    }
    fn lagging_after_ms(&self) -> Option<i64> {
        None
    }
    fn revision(&self) -> u64 {
        self.rows.len() as u64
    }
    fn decorate_session(&self, _: &mut SessionSummary) {}
    fn supports(&self, _: Capability) -> bool {
        true
    }
}

pub(super) fn receipt(
    i: usize,
    verdict: Verdict,
    would_be: Option<Verdict>,
    device: &str,
) -> DecisionReceipt {
    DecisionReceipt {
        receipt_id: format!("rcp_{i:06}"),
        attempt_id: format!("att_{i:06}"),
        session_id: format!("ses_{}", i % 7),
        device_id: device.to_owned(),
        agent_name: if i.is_multiple_of(2) {
            "claude-code"
        } else {
            "codex"
        }
        .to_owned(),
        action_class: if i.is_multiple_of(3) {
            ActionClass::FileRead
        } else {
            ActionClass::Exec
        },
        control_point: ControlPoint::Hook,
        target: format!("/home/{CANARY}/.aws/credentials"),
        verdict,
        would_be,
        rule_id: (verdict != Verdict::Allow || would_be.is_some()).then(|| "cred-read".to_owned()),
        pack_id: Some("essentials".to_owned()),
        mode_applied: Some(if would_be.is_some() {
            Mode::Watch
        } else {
            Mode::Block
        }),
        grant_id: None,
        reason: format!("matched {CANARY}"),
        next_step: String::new(),
        receipt_digest: String::new(),
        decided_at: Timestamp::from_millisecond(NOW_MS - 3_000_000 + i as i64 * 100).unwrap(),
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    }
}

pub(super) fn seeded(allow: usize, block: usize, ask: usize, watch: usize) -> Vec<ActivityRow> {
    let mut rows = Vec::new();
    let mut i = 0;
    for (n, v, w) in [
        (allow, Verdict::Allow, None),
        (block, Verdict::Deny, None),
        (ask, Verdict::StepUp, None),
        (watch, Verdict::Allow, Some(Verdict::Deny)),
    ] {
        for _ in 0..n {
            let mut row =
                row_from_receipt(&receipt(i, v, w, &format!("dev_{}", i % 4)), None, false);
            row.event.user_id = format!("usr_{CANARY}");
            rows.push(row);
            i += 1;
        }
    }
    rows
}

pub(super) fn limits() -> ActivityLimits {
    load_embedded_limits().unwrap().activity
}

pub(super) fn hour_lens() -> Lens {
    Lens {
        window: Some(lens::Window::from(RelativeWindow {
            seconds: 3_600,
            ..Default::default()
        })),
        ..Lens::default()
    }
}

fn verdict_totals(
    resp: &grdr_proto::api::activity::AggregateEventsResponse,
) -> BTreeMap<String, u64> {
    resp.totals
        .iter()
        .map(|r| (r.key.join("|"), r.values.first().map_or(0, |v| v.value)))
        .collect()
}

#[test]
fn group_by_person_or_content_is_refused_before_any_read() {
    let src = MemSource::new(seeded(10, 1, 1, 1));
    let lim = limits();
    let ctx = org_ctx(&src, &lim);
    for (field, code) in [
        ("user_id", CODE_ACTIVITY_PERSON_REFUSED),
        ("target", CODE_ACTIVITY_CONTENT_REFUSED),
    ] {
        let err = aggregate_events(
            &ctx,
            &AggregateEventsRequest {
                lens: hour_lens().into(),
                group_by: vec![field.into()],
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.coded.code, code, "{field}");
        assert_eq!(err.kind, ActivityErrorKind::InvalidArgument);
    }
    let err = compare_events(
        &ctx,
        &CompareEventsRequest {
            dimensions: vec!["user_display".into()],
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.coded.code, CODE_ACTIVITY_PERSON_REFUSED);
    let err = search_events(
        &ctx,
        &SearchEventsRequest {
            order_by: "user_id desc".into(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.coded.code, CODE_ACTIVITY_PERSON_REFUSED);
    let err = suggest_values(
        &ctx,
        &SuggestValuesRequest {
            field: "user_id".into(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.coded.code, CODE_ACTIVITY_PERSON_REFUSED);
    let err = search_events(
        &ctx,
        &SearchEventsRequest {
            lens: Lens {
                filter: format!("target = \"{CANARY}\""),
                ..hour_lens()
            }
            .into(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.coded.code, CODE_ACTIVITY_CONTENT_REFUSED);
    assert_eq!(
        src.scans.get(),
        0,
        "refusals happen before planning reads data"
    );
}

#[test]
fn sampled_histogram_counts_block_ask_and_watch_hits_exactly() {
    let src = MemSource::new(seeded(20_000, 37, 23, 11));
    let mut lim = limits();
    lim.interactive_scan_rows = 2_000;
    let ctx = org_ctx(&src, &lim);
    let resp = aggregate_events(
        &ctx,
        &AggregateEventsRequest {
            lens: hour_lens().into(),
            bucketing: Some(Bucketing::AutoBuckets(12)),
            group_by: vec!["verdict".into(), "watch_hit".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let cov = resp.coverage.clone().into_option().unwrap();
    assert!(matches!(cov.state, Some(coverage::State::Sampled(s)) if s.rate == 11));
    assert_eq!(cov.source, CoverageSource::Raw);
    let totals = verdict_totals(&resp);
    assert_eq!(totals.get("deny|false"), Some(&37));
    assert_eq!(totals.get("step_up|false"), Some(&23));
    assert_eq!(totals.get("allow|true"), Some(&11));
    let allow = *totals.get("allow|false").unwrap();
    assert!(
        allow > 15_000 && allow < 25_000,
        "weighted allow estimate {allow}"
    );
    let bucketed: u64 = resp
        .rows
        .iter()
        .filter(|r| r.key == ["deny", "false"])
        .map(|r| r.values[0].value)
        .sum();
    assert_eq!(bucketed, 37);
}

#[test]
fn reads_above_the_background_threshold_are_refused_with_their_size() {
    let src = MemSource::new(seeded(3_000, 0, 0, 0));
    let mut lim = limits();
    lim.interactive_scan_rows = 1_000;
    lim.background_threshold_rows = 2_000;
    let ctx = org_ctx(&src, &lim);
    let err = get_facet_counts(
        &ctx,
        &GetFacetCountsRequest {
            lens: hour_lens().into(),
            facets: vec!["verdict".into()],
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.kind, ActivityErrorKind::ResourceExhausted);
    assert_eq!(err.coded.code, CODE_ACTIVITY_TOO_LARGE);
}

#[test]
fn canary_content_never_reaches_aggregates_facets_comparisons_or_patterns() {
    let src = MemSource::new(seeded(40, 5, 3, 2));
    let lim = limits();
    let ctx = org_ctx(&src, &lim);
    let reg = registry().unwrap();
    let mut out = Vec::new();
    for f in reg
        .fields
        .iter()
        .filter(|f| f.grouping != grdr_proto::common::Grouping::Unspecified)
    {
        let r = aggregate_events(
            &ctx,
            &AggregateEventsRequest {
                lens: hour_lens().into(),
                bucketing: Some(Bucketing::IntervalSeconds(600)),
                group_by: vec![f.name.clone()],
                ..Default::default()
            },
        )
        .unwrap();
        out.push(serde_json::to_string(&r).unwrap());
    }
    let facets: Vec<String> = reg
        .fields
        .iter()
        .filter(|f| f.facet != grdr_proto::common::FacetVisibility::Unspecified)
        .map(|f| f.name.clone())
        .collect();
    out.push(
        serde_json::to_string(
            &get_facet_counts(
                &ctx,
                &GetFacetCountsRequest {
                    lens: hour_lens().into(),
                    facets,
                    ..Default::default()
                },
            )
            .unwrap(),
        )
        .unwrap(),
    );
    out.push(
        serde_json::to_string(
            &compare_events(
                &ctx,
                &CompareEventsRequest {
                    selection: Lens {
                        filter: "verdict = deny".into(),
                        ..hour_lens()
                    }
                    .into(),
                    baseline: hour_lens().into(),
                    ..Default::default()
                },
            )
            .unwrap(),
        )
        .unwrap(),
    );
    out.push(
        serde_json::to_string(
            &list_event_patterns(
                &ctx,
                &ListEventPatternsRequest {
                    lens: hour_lens().into(),
                    ..Default::default()
                },
            )
            .unwrap(),
        )
        .unwrap(),
    );
    out.push(
        serde_json::to_string(
            &search_events(
                &ctx,
                &SearchEventsRequest {
                    lens: hour_lens().into(),
                    ..Default::default()
                },
            )
            .unwrap(),
        )
        .unwrap()
        .replace(&format!("usr_{CANARY}"), "usr"),
    );
    for body in out {
        assert!(!body.contains(CANARY), "canary leaked: {body}");
    }
}

#[test]
fn small_person_linked_groups_are_suppressed_with_their_complement() {
    let mut rows = seeded(40, 0, 0, 0);
    for r in rows.iter_mut().take(3) {
        r.event.device_id = "dev_rare".into();
    }
    let src = MemSource::new(rows);
    let lim = limits();
    let ctx = org_ctx(&src, &lim);
    let resp = aggregate_events(
        &ctx,
        &AggregateEventsRequest {
            lens: hour_lens().into(),
            group_by: vec!["device_id".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let rare = resp.totals.iter().find(|r| r.key == ["dev_rare"]).unwrap();
    assert!(rare.suppressed);
    assert_eq!(rare.values[0].value, 0);
    let shown: u64 = resp
        .totals
        .iter()
        .filter(|r| !r.suppressed)
        .map(|r| r.values[0].value)
        .sum();
    assert!(
        40 - shown >= u64::from(lim.small_group_min),
        "the hidden groups together reach the threshold, so 40 - shown recovers no group"
    );
    assert_eq!(resp.totals.iter().filter(|r| r.suppressed).count(), 2);
}

#[test]
fn aligned_rollup_keys_route_to_hourly_rollups() {
    let mut src = MemSource::new(seeded(30, 4, 2, 1));
    src.grains = vec![RollupGrain::Hour, RollupGrain::Day];
    let lim = limits();
    let end = NOW_MS - NOW_MS.rem_euclid(3_600_000) + 3_600_000;
    let ts = |ms: i64| Timestamp::from_millisecond(ms).unwrap().to_string();
    let lens = Lens {
        window: Some(lens::Window::from(TimeRange {
            start_time: ts(end - 2 * 3_600_000),
            end_time: ts(end),
            ..Default::default()
        })),
        filter: "action_class = exec".into(),
        ..Lens::default()
    };
    let ctx = org_ctx(&src, &lim);
    let rolled = aggregate_events(
        &ctx,
        &AggregateEventsRequest {
            lens: lens.clone().into(),
            bucketing: Some(Bucketing::IntervalSeconds(3_600)),
            group_by: vec!["verdict".into()],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        rolled.coverage.as_option().unwrap().source,
        CoverageSource::RollupHour
    );
    let raw = aggregate_events(
        &ctx,
        &AggregateEventsRequest {
            lens: lens.into(),
            bucketing: Some(Bucketing::IntervalSeconds(3_600)),
            group_by: vec!["device_id".into()],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        raw.coverage.into_option().unwrap().source,
        CoverageSource::Raw
    );
    assert_eq!(
        verdict_totals(&rolled).values().sum::<u64>(),
        raw.totals.iter().map(|r| r.values[0].value).sum::<u64>()
    );
}

#[test]
fn keyset_paging_visits_every_event_once() {
    let src = MemSource::new(seeded(9, 2, 1, 1));
    let lim = limits();
    let ctx = org_ctx(&src, &lim);
    let mut after: Option<EventCursor> = None;
    let mut seen = Vec::new();
    loop {
        let page = search_events(
            &ctx,
            &SearchEventsRequest {
                lens: hour_lens().into(),
                page_size: 4,
                after: after.clone().into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(page.total_size_estimate, 13);
        seen.extend(page.events.iter().map(|e| e.event_id.clone()));
        assert!(
            page.events
                .iter()
                .all(|e| e.target.is_empty() && e.reason.is_empty())
        );
        match page.next.into_option() {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(seen.len(), 13);
    assert_eq!(unique.len(), 13);
    assert!(seen.windows(2).all(|w| w[0] > w[1]), "newest first");
}

#[test]
fn facets_can_exclude_their_own_terms() {
    let src = MemSource::new(seeded(10, 3, 0, 0));
    let lim = limits();
    let ctx = org_ctx(&src, &lim);
    let req = |exclude_own| GetFacetCountsRequest {
        lens: Lens {
            filter: "verdict = deny AND agent_name = codex".into(),
            ..hour_lens()
        }
        .into(),
        facets: vec!["verdict".into()],
        exclude_own,
        ..Default::default()
    };
    let own = get_facet_counts(&ctx, &req(false)).unwrap();
    assert_eq!(own.facets[0].values.len(), 1);
    let others = get_facet_counts(&ctx, &req(true)).unwrap();
    assert_eq!(others.facets[0].values.len(), 2);
}

#[test]
fn every_registry_field_but_content_has_a_row_value() {
    let row = seeded(1, 0, 0, 0).remove(0);
    for f in &registry().unwrap().fields {
        assert_eq!(row.value(&f.name).is_some(), !f.is_content(), "{}", f.name);
        if f.is_person() {
            assert!(
                f.grouping == grdr_proto::common::Grouping::Unspecified
                    && !f.supports(FieldCapability::Bubbleup)
                    && !f.supports(FieldCapability::Sortable)
            );
        }
    }
}

#[test]
fn lens_rejects_ranges_beyond_retention_and_reports_old_data_as_could_not_look() {
    let src = MemSource::new(Vec::new());
    let lim = limits();
    let ctx = org_ctx(&src, &lim);
    let too_long = SearchEventsRequest {
        lens: Lens {
            window: Some(lens::Window::from(RelativeWindow {
                seconds: lim.retention_secs + 1,
                ..Default::default()
            })),
            ..Lens::default()
        }
        .into(),
        ..Default::default()
    };
    assert_eq!(
        search_events(&ctx, &too_long).unwrap_err().coded.code,
        CODE_ACTIVITY_INVALID_LENS
    );
    let ts = |ms: i64| Timestamp::from_millisecond(ms).unwrap().to_string();
    let floor = NOW_MS - lim.retention_secs as i64 * 1_000;
    let old = SearchEventsRequest {
        lens: Lens {
            window: Some(lens::Window::from(TimeRange {
                start_time: ts(floor - 7_200_000),
                end_time: ts(floor - 3_600_000),
                ..Default::default()
            })),
            ..Lens::default()
        }
        .into(),
        ..Default::default()
    };
    let cov = search_events(&ctx, &old)
        .unwrap()
        .coverage
        .into_option()
        .unwrap();
    assert!(matches!(cov.state, Some(coverage::State::CouldNotLook(_))));
}

#[test]
fn activity_enum_filters_use_enum_tables_and_reject_unknown_literals() {
    let mut rows = seeded(1, 1, 1, 1);
    for row in &mut rows {
        if row.event.verdict == grdr_proto::common::Verdict::Allow && !row.event.watch_hit {
            row.event.mode_applied = grdr_proto::common::Mode::Watch.into();
            row.event.action_class = grdr_proto::common::ActionClass::Exec.into();
            row.event.control_point = grdr_proto::common::ControlPoint::McpBroker.into();
        }
    }
    let src = MemSource::new(rows);
    let lim = limits();
    let ctx = org_ctx(&src, &lim);

    let proto_deny = search_events(
        &ctx,
        &SearchEventsRequest {
            lens: Lens {
                filter: "verdict = VERDICT_DENY".into(),
                ..hour_lens()
            }
            .into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(proto_deny.events.len(), 1);

    let wire_deny = search_events(
        &ctx,
        &SearchEventsRequest {
            lens: Lens {
                filter: "verdict = deny".into(),
                ..hour_lens()
            }
            .into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(wire_deny.events, proto_deny.events);

    let matched = search_events(
        &ctx,
        &SearchEventsRequest {
            lens: Lens {
                filter: "action_class = ACTION_CLASS_EXEC AND control_point = CONTROL_POINT_MCP_BROKER AND mode_applied = MODE_WATCH".into(),
                ..hour_lens()
            }
            .into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(matched.events.len(), 1);

    let invalid = search_events(
        &ctx,
        &SearchEventsRequest {
            lens: Lens {
                filter: "verdict = bogus".into(),
                ..hour_lens()
            }
            .into(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(invalid.coded.code, CODE_ACTIVITY_INVALID_FILTER);
}

#[test]
fn list_session_events_pages_symmetrically_forward_and_backward() {
    let mut rows = seeded(5, 0, 0, 0);
    for (idx, row) in rows.iter_mut().enumerate() {
        row.event.session_id = "ses_page".into();
        row.event.turn_index = idx as u32;
    }
    let expected_ids: Vec<String> = rows.iter().map(|r| r.event.event_id.clone()).collect();
    let src = MemSource::new(rows);
    let lim = limits();
    let ctx = org_ctx(&src, &lim);

    let mut forward_ids = Vec::new();
    let mut after: Option<String> = None;
    for _ in 0..10 {
        let resp = list_session_events(
            &ctx,
            &ListSessionEventsRequest {
                id: "ses_page".into(),
                anchor: after.take().map(Anchor::EventId),
                direction: PageDirection::Forward.into(),
                page_size: 2,
                ..Default::default()
            },
        )
        .unwrap();
        forward_ids.extend(resp.events.into_iter().map(|e| e.event_id));
        after = resp.after.into_option().map(|c| c.event_id);
        if after.is_none() {
            break;
        }
    }
    assert_eq!(forward_ids, expected_ids);

    // Step size 1 verifies the anchor itself is excluded in both Forward and Backward directions.
    let single = list_session_events(
        &ctx,
        &ListSessionEventsRequest {
            id: "ses_page".into(),
            anchor: Some(Anchor::EventId(expected_ids[2].clone())),
            direction: PageDirection::Forward.into(),
            page_size: 1,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(single.events.len(), 1);
    assert_eq!(single.events[0].event_id, expected_ids[3]);
    assert_eq!(
        single.before.into_option().unwrap().event_id,
        expected_ids[3]
    );
    assert_eq!(
        single.after.into_option().unwrap().event_id,
        expected_ids[3]
    );

    let back_from_three = list_session_events(
        &ctx,
        &ListSessionEventsRequest {
            id: "ses_page".into(),
            anchor: Some(Anchor::EventId(expected_ids[3].clone())),
            direction: PageDirection::Backward.into(),
            page_size: 1,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(back_from_three.events.len(), 1);
    assert_eq!(back_from_three.events[0].event_id, expected_ids[2]);

    let mut reverse_pages = Vec::new();
    let mut before: Option<String> = None;
    for _ in 0..10 {
        let resp = list_session_events(
            &ctx,
            &ListSessionEventsRequest {
                id: "ses_page".into(),
                anchor: before.take().map(Anchor::EventId),
                direction: PageDirection::Backward.into(),
                page_size: 2,
                ..Default::default()
            },
        )
        .unwrap();
        let page_ids: Vec<String> = resp.events.into_iter().map(|e| e.event_id).collect();
        reverse_pages.push(page_ids);
        before = resp.before.into_option().map(|c| c.event_id);
        if before.is_none() {
            break;
        }
    }
    reverse_pages.reverse();
    let backward_ids: Vec<String> = reverse_pages.into_iter().flatten().collect();
    assert_eq!(backward_ids, expected_ids);

    // TurnIndex partitions cleanly at < turn (Backward) vs >= turn (Forward).
    let back_turns = list_session_events(
        &ctx,
        &ListSessionEventsRequest {
            id: "ses_page".into(),
            anchor: Some(Anchor::TurnIndex(3)),
            direction: PageDirection::Backward.into(),
            page_size: 10,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        back_turns
            .events
            .into_iter()
            .map(|e| e.event_id)
            .collect::<Vec<_>>(),
        expected_ids[..3]
    );
    let fwd_turns = list_session_events(
        &ctx,
        &ListSessionEventsRequest {
            id: "ses_page".into(),
            anchor: Some(Anchor::TurnIndex(3)),
            direction: PageDirection::Forward.into(),
            page_size: 10,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        fwd_turns
            .events
            .into_iter()
            .map(|e| e.event_id)
            .collect::<Vec<_>>(),
        expected_ids[3..]
    );

    let boundary_ts = Timestamp::from_millisecond(NOW_MS + 3_000)
        .unwrap()
        .to_string();
    let back_time = list_session_events(
        &ctx,
        &ListSessionEventsRequest {
            id: "ses_page".into(),
            anchor: Some(Anchor::Time(boundary_ts.clone())),
            direction: PageDirection::Backward.into(),
            page_size: 10,
            ..Default::default()
        },
    )
    .unwrap();
    let fwd_time = list_session_events(
        &ctx,
        &ListSessionEventsRequest {
            id: "ses_page".into(),
            anchor: Some(Anchor::Time(boundary_ts)),
            direction: PageDirection::Forward.into(),
            page_size: 10,
            ..Default::default()
        },
    )
    .unwrap();
    let mut combined_time: Vec<String> = back_time.events.into_iter().map(|e| e.event_id).collect();
    combined_time.extend(fwd_time.events.into_iter().map(|e| e.event_id));
    assert_eq!(combined_time, expected_ids);
}
