// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, OnceLock};

use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_model::{CodedError, Finding, FindingClass, FindingLifecycle, FindingSeverity};
use grdr_ports::OrgId;
use jiff::Timestamp;
use tokio::sync::Notify;

use super::dispatch::{Dispatcher, DroppedRange, GapReason};
use super::record::changes_since;
use crate::auth::DEFAULT_TENANT;
use crate::store::operations::WaitSlots;
use crate::store::outbox::OutboxWorker;
use crate::store::outbox::bootstrap::resolve_org_id;
use crate::store::outbox::dispatch::OutboxDestinationSpec;
use crate::store::outbox::tuning::tuning;
use crate::store::{AppState, OutboxMode, StoreData};

enum FeedBaseline {
    Pending,
    Ready(BTreeSet<String>),
}

/// Turns what changes in the store into feed records and hands them to destinations.
///
/// `known` stays pending until startup calls `baseline`, then holds the records and revisions
/// the store held at the last look. It is rebuilt from the store on every look, so it shrinks
/// when the store trims and is never saved: what is saved is the feed log and each
/// destination's cursor in it.
pub struct EventFeed {
    known: Mutex<FeedBaseline>,
    console_base_url: OnceLock<String>,
    /// Records set aside as unreadable, waiting for a finding to say so.
    parked: Mutex<Vec<DroppedRange>>,
    /// Woken whenever records are added to the log, for readers waiting on `Follow`.
    appended: Notify,
    /// The `Follow` calls open now.
    follows: Arc<WaitSlots>,
    #[cfg(test)]
    pub(crate) fail_prune: std::sync::atomic::AtomicBool,
}

impl EventFeed {
    pub(crate) fn new() -> Self {
        Self {
            known: Mutex::new(FeedBaseline::Pending),
            console_base_url: OnceLock::new(),
            parked: Mutex::new(Vec::new()),
            appended: Notify::new(),
            follows: Arc::default(),
            #[cfg(test)]
            fail_prune: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(super) fn follow_slots(&self) -> &Arc<WaitSlots> {
        &self.follows
    }

    pub(super) fn appended(&self) -> &Notify {
        &self.appended
    }

    /// The address of the console, the base of every link in an alert.
    pub(crate) fn set_console_base_url(&self, url: &str) -> Result<(), CodedError> {
        let parsed = url::Url::parse(url.trim());
        let valid = parsed
            .as_ref()
            .is_ok_and(|u| u.scheme() == "https" && u.host_str().is_some());
        if !valid {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "The console URL must be an https address.",
                "Set server.public_url, --public-url, --console-url, or GRDR_CONSOLE_URL to an https address.",
            ));
        }
        self.console_base_url
            .set(url.trim().trim_end_matches('/').to_owned())
            .map_err(|_| {
                CodedError::new(
                    CODE_INVALID_INPUT,
                    "The console URL was already set.",
                    "Set it once at startup.",
                )
            })
    }

    /// Takes the store as it is now as already known, so only records written from here on
    /// reach destinations.
    pub(crate) fn baseline(&self, data: &StoreData, local: bool) -> Result<(), CodedError> {
        let (_, keys) = changes_since(data, DEFAULT_TENANT, local, &BTreeSet::new());
        *self.lock()? = FeedBaseline::Ready(keys);
        Ok(())
    }

    /// Queues what changed since the last look. A failure is logged and the same records are
    /// tried again on the next write, so the caller's own write never fails because of a
    /// destination.
    pub(crate) fn observe(&self, state: &AppState, data: &StoreData) {
        if let Err(err) = self.observe_changes(state, data) {
            tracing::error!(code = %err.code, "event feed could not log new records");
        }
    }

    fn observe_changes(&self, state: &AppState, data: &StoreData) -> Result<(), CodedError> {
        let mut baseline = self.lock()?;
        let FeedBaseline::Ready(known) = &mut *baseline else {
            return Ok(());
        };
        let worker = OutboxWorker::for_app_state(state)?;
        let org = resolve_org_id(DEFAULT_TENANT)?;
        let local = state.outbox_mode() != OutboxMode::Shared;
        let (fresh, keys) = changes_since(data, DEFAULT_TENANT, local, known);
        let dispatcher = self.dispatcher(&worker, &org)?;
        if fresh.is_empty() {
            *known = keys;
            return Ok(());
        }
        let destinations = dispatcher.subscribed_destinations()?;
        for dest in &destinations {
            worker.store.feed_cursor(&org, &dest.destination_id)?;
        }
        let rows = fresh
            .iter()
            .map(|event| event.to_row())
            .collect::<Result<Vec<_>, _>>()?;
        worker.store.append_feed_rows(&org, &rows)?;
        *known = keys;
        drop(baseline);
        self.appended.notify_waiters();
        let parked = dispatcher.deliver_pending()?;
        self.remember_parked(parked);
        self.prune_log(&dispatcher, &destinations);
        Ok(())
    }

    /// Retries what could not be queued, and drops, with a coverage-gap finding, what a
    /// destination is too far behind to receive.
    pub(crate) async fn flush(&self, state: &AppState) {
        self.flush_bounded(state, None).await;
    }

    /// `flush` with the backlog bound replaced, for tests that need a small one.
    pub(crate) async fn flush_bounded(&self, state: &AppState, backlog_max: Option<usize>) {
        if let Err(err) = self.flush_pending(state, backlog_max).await {
            tracing::error!(code = %err.code, "event feed could not retry pending records");
        }
    }

    async fn flush_pending(
        &self,
        state: &AppState,
        backlog_max: Option<usize>,
    ) -> Result<(), CodedError> {
        let worker = OutboxWorker::for_app_state(state)?;
        let org = resolve_org_id(DEFAULT_TENANT)?;
        let mut dispatcher = self.dispatcher(&worker, &org)?;
        if let Some(max) = backlog_max {
            dispatcher.backlog_max = max;
        }
        let parked = dispatcher.deliver_pending()?;
        self.remember_parked(parked);
        let planned = dispatcher.plan_surplus()?;
        let waiting_parked = self.take_parked()?;
        let mut gaps = waiting_parked.clone();
        gaps.extend(planned.iter().cloned());
        if !gaps.is_empty() {
            // The finding is stored before any cursor moves, so a failure here loses nothing:
            // the same ranges are found again on the next look.
            if let Err(err) = state.record_feed_gaps(&gaps).await {
                self.remember_parked(waiting_parked);
                return Err(err);
            }
            dispatcher.commit_drops(&planned)?;
        }
        self.prune_log(&dispatcher, &dispatcher.subscribed_destinations()?);
        Ok(())
    }

    /// Removes the log rows every destination has taken and retention no longer keeps. A failure
    /// only leaves rows to be removed next time, so it is logged and nothing else waits on it.
    fn prune_log(&self, dispatcher: &Dispatcher<'_>, destinations: &[OutboxDestinationSpec]) {
        #[cfg(test)]
        if self.fail_prune.load(std::sync::atomic::Ordering::SeqCst) {
            tracing::error!("injected feed log prune failure");
            return;
        }
        if let Err(err) = dispatcher.prune(destinations) {
            tracing::error!(code = %err.code, "feed log could not be pruned");
        }
    }

    fn remember_parked(&self, parked: Vec<DroppedRange>) {
        if parked.is_empty() {
            return;
        }
        match self.parked.lock() {
            Ok(mut waiting) => waiting.extend(parked),
            Err(_) => {
                tracing::error!("feed set-aside list poisoned; the dead letters still hold them")
            }
        }
    }

    fn take_parked(&self) -> Result<Vec<DroppedRange>, CodedError> {
        let mut waiting = self.parked.lock().map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "Event feed set-aside list poisoned.",
                "Restart grdr-server.",
            )
        })?;
        Ok(std::mem::take(&mut *waiting))
    }

    fn dispatcher<'a>(
        &'a self,
        worker: &'a OutboxWorker,
        org: &'a OrgId,
    ) -> Result<Dispatcher<'a>, CodedError> {
        let limits = &tuning()?.integrations;
        Ok(Dispatcher {
            worker,
            org,
            console_base_url: self.console_base_url.get().map(String::as_str),
            batch_max: usize::try_from(limits.feed_batch_max_events).unwrap_or(usize::MAX),
            backlog_max: usize::try_from(limits.feed_backlog_max_events).unwrap_or(usize::MAX),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, FeedBaseline>, CodedError> {
        self.known.lock().map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "Event feed state mutex poisoned.",
                "Restart grdr-server.",
            )
        })
    }
}

impl AppState {
    /// Raises one coverage-gap finding for each range a destination lost, and stores them. The
    /// ids follow the range, so recording the same range twice adds nothing.
    pub(crate) async fn record_feed_gaps(
        &self,
        dropped: &[DroppedRange],
    ) -> Result<(), CodedError> {
        let mut guard = self.inner.write().await;
        for range in dropped {
            let id = format!(
                "feedgap_{}_{}_{}",
                range.destination_id, range.from_seq, range.through_seq
            );
            if guard.findings.iter().any(|f| f.id == id) {
                continue;
            }
            guard.findings.insert(0, gap_finding(id, range));
        }
        self.persist_store(&guard)
    }
}

fn gap_finding(id: String, range: &DroppedRange) -> Finding {
    let (title, cause) = match range.reason {
        GapReason::FellBehind => (
            format!(
                "Export destination {} lost {} record(s)",
                range.destination_id, range.dropped
            ),
            "were dropped because the destination fell too far behind",
        ),
        GapReason::Unreadable => (
            format!(
                "Export destination {} skipped {} record(s)",
                range.destination_id, range.dropped
            ),
            "could not be turned into a delivery and were set aside in the dead letters",
        ),
    };
    Finding {
        id,
        session_id: "event-feed".to_owned(),
        device_id: "server".to_owned(),
        device_name: "server".to_owned(),
        agent_name: "event feed".to_owned(),
        class: FindingClass::CoverageGap,
        finding_class_other: None,
        severity: FindingSeverity::Medium,
        lifecycle: FindingLifecycle::Open,
        rule_id: None,
        title,
        summary: format!(
            "Feed records {} to {} (from {} to {}) {cause}.",
            range.from_seq,
            range.through_seq,
            millis_label(range.from_ms),
            millis_label(range.to_ms)
        ),
        target: range.destination_id.clone(),
        detected_at: Timestamp::now(),
    }
}

fn millis_label(ms: i64) -> String {
    Timestamp::from_millisecond(ms).map_or_else(|_| ms.to_string(), |t| t.to_string())
}
