// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::OrgId;
use jiff::{SignedDuration, Timestamp};

use super::record::FeedEvent;
use super::render::{Rendered, render_for_destination};
use crate::store::outbox::OutboxWorker;
use crate::store::outbox::dispatch::OutboxDestinationSpec;
use crate::store::outbox::feed_log::FeedLogRow;
use crate::store::outbox::feed_read::FeedRetention;
use crate::store::outbox::tuning::tuning;

/// Why records will never reach a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GapReason {
    /// The destination's backlog outgrew the bound and its oldest records were dropped.
    FellBehind,
    /// A record could not be read or written for this destination, so it was set aside.
    Unreadable,
}

/// A range of feed records a destination will not receive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DroppedRange {
    pub(crate) destination_id: String,
    pub(crate) reason: GapReason,
    pub(crate) dropped: usize,
    pub(crate) from_seq: i64,
    pub(crate) through_seq: i64,
    pub(crate) from_ms: i64,
    pub(crate) to_ms: i64,
}

/// Moves records from the feed log into the outbox, one destination at a time. A destination's
/// cursor moves only past records the outbox has accepted, so a record that could not be queued
/// stays in the log and is tried again. A record that can never be turned into a job is set
/// aside in the outbox's dead letters so it cannot hold the destination back.
pub(crate) struct Dispatcher<'a> {
    pub(crate) worker: &'a OutboxWorker,
    pub(crate) org: &'a OrgId,
    pub(crate) console_base_url: Option<&'a str>,
    pub(crate) batch_max: usize,
    pub(crate) backlog_max: usize,
}

impl Dispatcher<'_> {
    pub(crate) fn subscribed_destinations(&self) -> Result<Vec<OutboxDestinationSpec>, CodedError> {
        Ok(self
            .worker
            .active_destinations(self.org)?
            .into_iter()
            .filter(|d| !d.feed.streams.is_empty())
            .collect())
    }

    /// Gives every subscribed destination its pending records and returns the records that had
    /// to be set aside. A failure for one destination is logged and does not hold up the others.
    pub(crate) fn deliver_pending(&self) -> Result<Vec<DroppedRange>, CodedError> {
        let destinations = self.subscribed_destinations()?;
        let mut parked = Vec::new();
        for dest in &destinations {
            if let Err(err) = self.deliver_to(dest, &mut parked) {
                tracing::error!(
                    code = %err.code,
                    destination = %dest.destination_id,
                    "feed records stay queued for retry"
                );
            }
        }
        Ok(parked)
    }

    fn deliver_to(
        &self,
        dest: &OutboxDestinationSpec,
        parked: &mut Vec<DroppedRange>,
    ) -> Result<(), CodedError> {
        let store = &self.worker.store;
        loop {
            let cursor = store.feed_cursor(self.org, &dest.destination_id)?;
            let rows = store.read_feed_rows_after(self.org, cursor, self.batch_max)?;
            let Some(last) = rows.last() else {
                return Ok(());
            };
            let last_seq = last.seq;
            let mut events = Vec::with_capacity(rows.len());
            for row in &rows {
                match FeedEvent::from_row(row) {
                    Ok(event) => events.push((row, event)),
                    Err(err) => parked.push(self.set_aside(dest, row, &err)?),
                }
            }
            for job in self.jobs_for(dest, &events, parked)? {
                self.worker.enqueue_dispatch(
                    &dest.destination_id,
                    &job.dedup_key,
                    self.org.as_str(),
                    job.payload,
                )?;
            }
            store.advance_feed_cursor(self.org, &dest.destination_id, last_seq)?;
        }
    }

    /// Renders a group of records; when the group cannot be rendered, each record is tried alone
    /// so only the one that cannot be rendered is set aside.
    fn jobs_for(
        &self,
        dest: &OutboxDestinationSpec,
        events: &[(&FeedLogRow, FeedEvent)],
        parked: &mut Vec<DroppedRange>,
    ) -> Result<Vec<Rendered>, CodedError> {
        let render = |group: &[&FeedEvent]| {
            render_for_destination(
                dest,
                self.org.as_str(),
                group,
                self.console_base_url,
                self.batch_max,
            )
        };
        let all: Vec<&FeedEvent> = events.iter().map(|(_, e)| e).collect();
        if let Ok(jobs) = render(&all) {
            return Ok(jobs);
        }
        let mut jobs = Vec::new();
        for (row, event) in events {
            match render(&[event]) {
                Ok(mut rendered) => jobs.append(&mut rendered),
                Err(err) => parked.push(self.set_aside(dest, row, &err)?),
            }
        }
        Ok(jobs)
    }

    fn set_aside(
        &self,
        dest: &OutboxDestinationSpec,
        row: &FeedLogRow,
        err: &CodedError,
    ) -> Result<DroppedRange, CodedError> {
        let dedup_key = format!("{}:{}:{}", row.stream, row.record_id, row.revision);
        self.worker.dead_letter_unqueueable(
            self.org,
            &dest.destination_id,
            &dedup_key,
            &format!("feed record could not be turned into a job ({})", err.code),
        )?;
        Ok(DroppedRange {
            destination_id: dest.destination_id.clone(),
            reason: GapReason::Unreadable,
            dropped: 1,
            from_seq: row.seq,
            through_seq: row.seq,
            from_ms: row.occurred_at_ms,
            to_ms: row.occurred_at_ms,
        })
    }

    /// Finds the oldest waiting records of destinations whose backlog is over the bound. Nothing
    /// moves yet: the caller records the gap first and then calls `commit_drops`, so a crash in
    /// between leaves the records in place and the gap is found again.
    pub(crate) fn plan_surplus(&self) -> Result<Vec<DroppedRange>, CodedError> {
        let store = &self.worker.store;
        let mut planned = Vec::new();
        for dest in self.subscribed_destinations()? {
            let cursor = store.feed_cursor(self.org, &dest.destination_id)?;
            let (waiting, drop_through) =
                store.feed_backlog(self.org, cursor, self.keep_after_cut())?;
            let Some(through) = drop_through.filter(|_| waiting > self.backlog_max) else {
                continue;
            };
            let (from_ms, to_ms) = store.feed_span(self.org, cursor, through)?;
            planned.push(DroppedRange {
                destination_id: dest.destination_id,
                reason: GapReason::FellBehind,
                dropped: waiting.saturating_sub(self.keep_after_cut()),
                from_seq: cursor.saturating_add(1),
                through_seq: through,
                from_ms,
                to_ms,
            });
        }
        Ok(planned)
    }

    /// A destination over the bound is cut back to half of it. The coverage-gap finding the cut
    /// raises is itself a record for that destination, and cutting to the bound exactly would
    /// make every finding cause another cut.
    fn keep_after_cut(&self) -> usize {
        (self.backlog_max / 2).max(1)
    }

    pub(crate) fn commit_drops(&self, planned: &[DroppedRange]) -> Result<(), CodedError> {
        for range in planned {
            self.worker.store.advance_feed_cursor(
                self.org,
                &range.destination_id,
                range.through_seq,
            )?;
        }
        Ok(())
    }

    /// Removes the records every destination has taken and retention no longer keeps for a
    /// reader. A record waits for both.
    pub(crate) fn prune(&self, destinations: &[OutboxDestinationSpec]) -> Result<(), CodedError> {
        let store = &self.worker.store;
        let ids: Vec<String> = destinations
            .iter()
            .map(|d| d.destination_id.clone())
            .collect();
        let taken = store.lowest_feed_cursor(self.org, &ids)?;
        let expired = store.feed_retention_cut(self.org, &retention()?)?;
        store.prune_feed_log(self.org, taken.min(expired))
    }
}

/// How much of the log a reader may count on, from `[server.integrations]`.
pub(crate) fn retention() -> Result<FeedRetention, CodedError> {
    let limits = &tuning()?.integrations;
    let window = SignedDuration::from_hours(i64::from(limits.feed_retention_hours));
    Ok(FeedRetention {
        oldest_kept_ms: Timestamp::now()
            .as_millisecond()
            .saturating_sub(window.as_millis().try_into().unwrap_or(i64::MAX)),
        most_kept: usize::try_from(limits.feed_retained_max_events).unwrap_or(usize::MAX),
    })
}
