// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{GapReason, TelemetryGapState, TelemetryLane};
use jiff::Timestamp;

use super::lane_stream::{Disposition, ExplicitGap, GapQuotaExceeded, LaneStream, SeqRange};

const MAX_GAPS: usize = 8;

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_second(seconds).unwrap()
}

fn range(start: u64, end: u64) -> SeqRange {
    SeqRange::new(start, end).unwrap()
}

fn open_gaps(s: &LaneStream) -> Vec<(SeqRange, Timestamp)> {
    s.summaries()
        .filter(|gap| gap.is_open())
        .map(|gap| (range(gap.start_seq, gap.end_seq), gap.detected_at))
        .collect()
}

fn stream() -> LaneStream {
    LaneStream::new(1, TelemetryLane::Decision, at(0))
}

fn explained(start: u64, end: u64, reason: GapReason) -> ExplicitGap {
    ExplicitGap {
        org_id: String::new(),
        range: range(start, end),
        reason,
        detected_at: at(5),
    }
}

#[test]
fn sequence_numbers_start_at_one() {
    assert!(SeqRange::new(0, 3).is_none());
    assert!(SeqRange::new(4, 3).is_none());
    assert!(SeqRange::new(1, 1).is_some());
}

#[test]
fn contiguous_windows_advance_the_watermark_without_a_gap() {
    let mut s = stream();
    let first = s.apply(range(1, 3), &[], at(1), MAX_GAPS).unwrap().outcome;
    assert_eq!(first.disposition, Disposition::Accepted);
    assert_eq!((first.acked_through, first.expected_seq), (3, 4));
    let second = s.apply(range(4, 4), &[], at(2), MAX_GAPS).unwrap().outcome;
    assert_eq!(second.disposition, Disposition::Accepted);
    assert_eq!(second.acked_through, 4);
    assert!(!s.has_open_gap());
}

#[test]
fn a_window_past_the_expected_number_opens_a_gap_that_a_later_window_closes() {
    let mut s = stream();
    s.apply(range(1, 1), &[], at(1), MAX_GAPS).unwrap();
    s.apply(range(2, 2), &[], at(2), MAX_GAPS).unwrap();
    let gapped = s.apply(range(4, 4), &[], at(3), MAX_GAPS).unwrap().outcome;
    assert_eq!(gapped.disposition, Disposition::GapDetected);
    assert_eq!((gapped.acked_through, gapped.expected_seq), (2, 3));
    let open = open_gaps(&s);
    assert_eq!(open, vec![(range(3, 3), at(3))]);

    let repeat = s.apply(range(2, 2), &[], at(4), MAX_GAPS).unwrap().outcome;
    assert_eq!(repeat.disposition, Disposition::Duplicate);
    assert_eq!(repeat.acked_through, 2);

    let filled = s.apply(range(3, 3), &[], at(5), MAX_GAPS).unwrap().outcome;
    assert_eq!(filled.disposition, Disposition::Accepted);
    assert_eq!(filled.acked_through, 4);
    assert!(!s.has_open_gap());
}

#[test]
fn a_repeated_window_changes_nothing() {
    let mut s = stream();
    s.apply(range(1, 5), &[], at(1), MAX_GAPS).unwrap();
    let before = s.clone();
    let repeat = s.apply(range(2, 4), &[], at(9), MAX_GAPS).unwrap().outcome;
    assert_eq!(repeat.disposition, Disposition::Duplicate);
    assert_eq!(s, before);
}

#[test]
fn a_window_that_extends_past_what_was_received_is_not_a_duplicate() {
    let mut s = stream();
    s.apply(range(1, 3), &[], at(1), MAX_GAPS).unwrap();
    let grown = s.apply(range(2, 5), &[], at(2), MAX_GAPS).unwrap().outcome;
    assert_eq!(grown.disposition, Disposition::Accepted);
    assert_eq!(grown.acked_through, 5);
}

#[test]
fn a_late_window_splits_a_gap_it_only_partly_fills() {
    let mut s = stream();
    s.apply(range(1, 1), &[], at(1), MAX_GAPS).unwrap();
    s.apply(range(8, 8), &[], at(2), MAX_GAPS).unwrap();
    s.apply(range(4, 5), &[], at(3), MAX_GAPS).unwrap();
    let open: Vec<_> = open_gaps(&s).into_iter().map(|(r, _)| r).collect();
    assert_eq!(open, vec![range(2, 3), range(6, 7)]);
    assert_eq!(s.acked_through(), 1);
}

#[test]
fn a_gap_record_explains_the_range_and_the_records_after_it_open_no_gap() {
    let mut s = stream();
    s.apply(range(1, 2), &[], at(1), MAX_GAPS).unwrap();
    let outcome = s
        .apply(
            range(6, 6),
            &[explained(3, 5, GapReason::SpoolFull)],
            at(10),
            MAX_GAPS,
        )
        .unwrap()
        .outcome;
    assert_eq!(outcome.disposition, Disposition::Accepted);
    assert_eq!(outcome.acked_through, 6);
    assert!(!s.has_open_gap());
    let summaries: Vec<_> = s.summaries().collect();
    assert_eq!(summaries.len(), 1);
    assert_eq!(
        summaries[0].state,
        TelemetryGapState::Explained(GapReason::SpoolFull)
    );
    assert_eq!((summaries[0].start_seq, summaries[0].end_seq), (3, 5));
}

#[test]
fn a_gap_record_turns_an_open_gap_into_an_explained_one() {
    let mut s = stream();
    s.apply(range(1, 1), &[], at(1), MAX_GAPS).unwrap();
    s.apply(range(5, 5), &[], at(2), MAX_GAPS).unwrap();
    assert!(s.has_open_gap());
    s.apply(
        range(6, 6),
        &[explained(2, 4, GapReason::Reinstall)],
        at(3),
        MAX_GAPS,
    )
    .unwrap();
    assert!(!s.has_open_gap());
    assert_eq!(s.acked_through(), 6);
}

#[test]
fn an_explained_range_the_records_later_arrive_for_is_dropped() {
    let mut s = stream();
    s.apply(
        range(4, 4),
        &[explained(1, 3, GapReason::SpoolFull)],
        at(1),
        MAX_GAPS,
    )
    .unwrap();
    assert_eq!(s.summaries().count(), 1);
    s.apply(range(1, 3), &[], at(2), MAX_GAPS).unwrap();
    assert_eq!(s.summaries().count(), 0);
}

#[test]
fn a_gap_record_that_runs_ahead_of_the_stream_still_opens_the_hole_before_it() {
    let mut s = stream();
    s.apply(range(1, 1), &[], at(1), MAX_GAPS).unwrap();
    let outcome = s
        .apply(
            range(9, 9),
            &[explained(6, 8, GapReason::ClockJump)],
            at(2),
            MAX_GAPS,
        )
        .unwrap()
        .outcome;
    assert_eq!(outcome.disposition, Disposition::GapDetected);
    assert_eq!(outcome.acked_through, 1);
    let open: Vec<_> = open_gaps(&s).into_iter().map(|(r, _)| r).collect();
    assert_eq!(open, vec![range(2, 5)]);
}

#[test]
fn too_many_gaps_are_refused_and_leave_the_stream_as_it_was() {
    let mut s = stream();
    s.apply(range(1, 1), &[], at(1), 2).unwrap();
    s.apply(range(3, 3), &[], at(2), 2).unwrap();
    s.apply(range(5, 5), &[], at(3), 2).unwrap();
    let before = s.clone();
    let refused = s.apply(range(7, 7), &[], at(4), 2);
    assert_eq!(refused, Err(GapQuotaExceeded));
    assert_eq!(s, before);
}

#[test]
fn the_stream_survives_a_round_trip_through_storage() {
    let mut s = stream();
    s.apply(range(1, 2), &[], at(1), MAX_GAPS).unwrap();
    s.apply(
        range(7, 7),
        &[explained(4, 5, GapReason::Other("flaky disk".into()))],
        at(2),
        MAX_GAPS,
    )
    .unwrap();
    let stored = serde_json::to_string(&s).unwrap();
    let restored: LaneStream = serde_json::from_str(&stored).unwrap();
    assert_eq!(restored, s);
}

#[test]
fn seq_range_rejects_u64_max_and_overlapping_gap_keeps_received_records() {
    assert!(SeqRange::new(1, u64::MAX).is_none());
    let mut s = stream();
    s.apply(range(1, 3), &[], at(1), MAX_GAPS).unwrap();
    s.apply(
        range(6, 6),
        &[explained(2, 5, GapReason::SpoolFull)],
        at(2),
        MAX_GAPS,
    )
    .unwrap();
    let summaries: Vec<_> = s.summaries().collect();
    assert_eq!(summaries.len(), 1);
    assert_eq!((summaries[0].start_seq, summaries[0].end_seq), (4, 5));
    // Receiving sequence 4 trims only 4 and keeps 5 explained.
    s.apply(range(4, 4), &[], at(3), MAX_GAPS).unwrap();
    let after: Vec<_> = s.summaries().collect();
    assert_eq!(after.len(), 1);
    assert_eq!((after[0].start_seq, after[0].end_seq), (5, 5));
}

#[test]
fn adjacent_explained_gaps_merge_and_nested_overflow_fails_immediately() {
    let mut s = stream();
    s.apply(
        range(5, 5),
        &[
            explained(1, 2, GapReason::SpoolFull),
            explained(3, 4, GapReason::SpoolFull),
        ],
        at(1),
        1,
    )
    .unwrap();
    let merged: Vec<_> = s.summaries().collect();
    assert_eq!(merged.len(), 1);
    assert_eq!((merged[0].start_seq, merged[0].end_seq), (1, 4));

    let mut bounded = stream();
    bounded.apply(range(1, 1), &[], at(1), 2).unwrap();
    bounded.apply(range(10, 10), &[], at(2), 2).unwrap();
    let before = bounded.clone();
    let err = bounded.apply(
        range(11, 11),
        &[
            explained(2, 9, GapReason::SpoolFull),
            explained(3, 3, GapReason::ClockJump),
            explained(5, 5, GapReason::Reinstall),
        ],
        at(3),
        2,
    );
    assert_eq!(err, Err(GapQuotaExceeded));
    assert_eq!(bounded, before);
}

#[test]
fn unsorted_gaps_covering_missing_range_before_window_return_accepted() {
    let mut s = stream();
    s.apply(range(1, 1), &[], at(1), MAX_GAPS).unwrap();
    let applied = s
        .apply(
            range(10, 10),
            &[
                explained(5, 9, GapReason::SpoolFull),
                explained(2, 4, GapReason::SpoolFull),
            ],
            at(2),
            MAX_GAPS,
        )
        .unwrap();
    assert_eq!(applied.outcome.disposition, Disposition::Accepted);
    assert_eq!(applied.outcome.acked_through, 10);
    assert!(!s.has_open_gap());
    assert_eq!(applied.applied_gaps.len(), 1);
    assert_eq!(applied.applied_gaps[0].range, range(2, 9));

    let mut covered_by_window = stream();
    covered_by_window
        .apply(range(1, 1), &[], at(1), MAX_GAPS)
        .unwrap();
    let win_applied = covered_by_window
        .apply(
            range(2, 6),
            &[explained(3, 5, GapReason::SpoolFull)],
            at(2),
            MAX_GAPS,
        )
        .unwrap();
    assert_eq!(win_applied.outcome.disposition, Disposition::Accepted);
    assert!(!covered_by_window.has_open_gap());
    assert!(win_applied.applied_gaps.is_empty());
}

#[test]
fn applied_gaps_exclude_received_window_covered_and_duplicate_ranges() {
    let mut s = stream();
    s.apply(range(1, 3), &[], at(1), MAX_GAPS).unwrap();
    let first = s
        .apply(
            range(5, 6),
            &[explained(2, 5, GapReason::SpoolFull)],
            at(2),
            MAX_GAPS,
        )
        .unwrap();
    assert_eq!(first.applied_gaps.len(), 1);
    assert_eq!(first.applied_gaps[0].range, range(4, 4));
    assert_eq!(first.applied_gaps[0].reason, GapReason::SpoolFull);

    let duplicate_gap = s
        .apply(
            range(7, 7),
            &[explained(4, 4, GapReason::SpoolFull)],
            at(3),
            MAX_GAPS,
        )
        .unwrap();
    assert!(duplicate_gap.applied_gaps.is_empty());

    let updated_reason = s
        .apply(
            range(8, 8),
            &[explained(4, 4, GapReason::ClockJump)],
            at(4),
            MAX_GAPS,
        )
        .unwrap();
    assert_eq!(updated_reason.applied_gaps.len(), 1);
    assert_eq!(updated_reason.applied_gaps[0].range, range(4, 4));
    assert_eq!(updated_reason.applied_gaps[0].reason, GapReason::ClockJump);

    let overlapping = s
        .apply(
            range(12, 12),
            &[
                explained(9, 10, GapReason::SpoolFull),
                explained(10, 11, GapReason::Reinstall),
            ],
            at(5),
            MAX_GAPS,
        )
        .unwrap();
    let pairs: Vec<_> = overlapping
        .applied_gaps
        .iter()
        .map(|g| (g.range, g.reason.clone()))
        .collect();
    assert_eq!(
        pairs,
        vec![
            (range(9, 9), GapReason::SpoolFull),
            (range(10, 11), GapReason::Reinstall),
        ]
    );
}
