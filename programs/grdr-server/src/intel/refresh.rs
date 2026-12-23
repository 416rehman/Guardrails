// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::time::Duration;

use grdr_model::CodedError;
use grdr_model::error::CODE_NOT_FOUND;
use grdr_ports::OrgId;
use grdr_schema::limits::IntelLimits;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};
use tracing::{error, info};

use crate::auth::DEFAULT_TENANT;
use crate::store::AppState;
use crate::store::org_intel_ops::UpsertOrgIntelPackInput;

use super::collect::{RunBounds, collect};
use super::feeds::{FeedDecl, MirrorConfig};
use super::fetch::{Transport, kib};
use super::status::{AttemptResult, FeedStatus, Refreshed};
use super::{CODE_INTEL_FETCH_FAILED, export, pack};

const ACTOR: &str = "system:intel-mirror";
const AUDIT_REFRESHED: &str = "intel.mirror_refreshed";
const AUDIT_FAILED: &str = "intel.mirror_failed";
const HOURS_PER_DAY: i64 = 24;

/// Keeps the feeds of a [`MirrorConfig`] current: fetches each when due and publishes the
/// result to devices as a deployment-signed organisation intel pack.
pub(super) struct Mirror<T: Transport> {
    state: AppState,
    transport: T,
    config: MirrorConfig,
    limits: IntelLimits,
}

impl<T: Transport> Mirror<T> {
    pub(super) fn new(
        state: AppState,
        transport: T,
        config: MirrorConfig,
        limits: IntelLimits,
    ) -> Self {
        Self {
            state,
            transport,
            config,
            limits,
        }
    }

    pub(super) fn spawn(self) {
        let tick = Duration::from_secs(self.limits.mirror_tick_s);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(tick).await;
                self.run_due(Timestamp::now()).await;
            }
        });
    }

    /// Refreshes every feed that is due at `now` and returns what each attempt came to.
    pub(super) async fn run_due(&self, now: Timestamp) -> Vec<FeedStatus> {
        let mut attempted = Vec::new();
        for feed in &self.config.feeds {
            let previous = match self.state.load_feed_status(&feed.id) {
                Ok(previous) => previous,
                Err(err) => {
                    error!(feed = %feed.id, code = %err.code, "intel mirror status unreadable");
                    continue;
                }
            };
            if FeedStatus::is_due(previous.as_ref(), feed.interval_secs, &self.limits, now) {
                attempted.push(self.refresh(feed, previous, now).await);
            }
        }
        attempted
    }

    async fn refresh(
        &self,
        feed: &FeedDecl,
        previous: Option<FeedStatus>,
        now: Timestamp,
    ) -> FeedStatus {
        let outcome = self.try_refresh(feed, previous.as_ref(), now).await;
        let status = FeedStatus::after(previous.as_ref(), &feed.id, now, outcome);
        if let Err(err) = self.state.save_feed_status(&status) {
            error!(feed = %feed.id, code = %err.code, "intel mirror status not saved");
        }
        self.report(feed, &status, previous.as_ref(), now).await;
        status
    }

    async fn try_refresh(
        &self,
        feed: &FeedDecl,
        previous: Option<&FeedStatus>,
        now: Timestamp,
    ) -> Result<Refreshed, CodedError> {
        let bounds = RunBounds {
            requests: self.limits.mirror_requests_per_refresh_max,
            listing_prefix_bytes: kib(self.limits.mirror_listing_prefix_kb),
            fetch_max_bytes: kib(self.limits.mirror_fetch_max_kb),
            records_max_bytes: usize::try_from(self.limits.mirror_pack_max_kb)
                .map_or(0, kib)
                .saturating_sub(pack::frame_len(feed, now)),
        };
        let collected = collect(&self.transport, feed, bounds, year_of(now)?).await?;
        if collected.records.is_empty() && collected.skipped > 0 {
            return Err(CodedError::new(
                CODE_INTEL_FETCH_FAILED,
                format!("No record of intel feed `{}` could be read.", feed.id),
                "Check the feed's url and normaliser in the intel feed list.",
            ));
        }
        let json = pack::build(feed, now, &collected.records)?;
        if let Some(dir) = &self.config.operator.export_dir {
            let partition = export::redistributable(feed, &collected.records, &self.config.policy)?;
            export::write(dir, feed, now, &partition).await?;
        }
        let reaches_devices = feed.redistribution.reaches_devices();
        let pack_version = if reaches_devices {
            let version = next_version(previous, now);
            self.publish(feed, json, version, now).await?;
            Some(version)
        } else {
            self.retract(feed).await?;
            None
        };
        Ok(Refreshed {
            at: now,
            as_of: now,
            records_read: collected.records.len(),
            records_published: if reaches_devices {
                collected.records.len()
            } else {
                0
            },
            records_skipped: collected.skipped,
            truncated: collected.truncated,
            pack_version,
        })
    }

    async fn publish(
        &self,
        feed: &FeedDecl,
        json: String,
        version: u64,
        now: Timestamp,
    ) -> Result<(), CodedError> {
        let validity_hours =
            i64::from(self.limits.mirror_pack_validity_days).saturating_mul(HOURS_PER_DAY);
        let expires_at = now
            .checked_add(SignedDuration::from_hours(validity_hours))
            .unwrap_or(Timestamp::MAX);
        self.state
            .upsert_org_intel_pack(
                DEFAULT_TENANT,
                ACTOR,
                UpsertOrgIntelPackInput::Draft {
                    id: pack::org_pack_id(feed),
                    version,
                    expires_at,
                    mode: feed.mode.mode(),
                    pack: json,
                },
                now,
            )
            .await
            .map(drop)
    }

    async fn retract(&self, feed: &FeedDecl) -> Result<(), CodedError> {
        match self
            .state
            .delete_org_intel_pack(DEFAULT_TENANT, ACTOR, &pack::org_pack_id(feed))
            .await
        {
            Err(err) if err.code != CODE_NOT_FOUND => Err(err),
            _ => Ok(()),
        }
    }

    async fn report(
        &self,
        feed: &FeedDecl,
        status: &FeedStatus,
        previous: Option<&FeedStatus>,
        now: Timestamp,
    ) {
        let summary = status.summary(&feed.publisher);
        match &status.last_attempt.result {
            AttemptResult::Succeeded => info!(feed = %feed.id, "{summary}"),
            AttemptResult::Failed { code, .. } => {
                error!(feed = %feed.id, code = %code, "{summary}");
            }
        }
        if status.repeats_failure_of(previous) {
            return;
        }
        let kind = match status.last_attempt.result {
            AttemptResult::Succeeded => AUDIT_REFRESHED,
            AttemptResult::Failed { .. } => AUDIT_FAILED,
        };
        let Ok(org) = OrgId::new(DEFAULT_TENANT) else {
            return;
        };
        if let Err(err) = self
            .state
            .record_org_intel_audit(&org, ACTOR, now, kind, &feed.id, summary)
            .await
        {
            error!(feed = %feed.id, code = %err.code, "intel mirror audit entry not saved");
        }
    }
}

fn next_version(previous: Option<&FeedStatus>, now: Timestamp) -> u64 {
    let clock = u64::try_from(now.as_second()).unwrap_or(1);
    previous
        .and_then(|status| status.last_good.as_ref())
        .and_then(|good| good.pack_version)
        .map_or(clock, |last| clock.max(last.saturating_add(1)))
}

fn year_of(now: Timestamp) -> Result<u16, CodedError> {
    u16::try_from(TimeZone::UTC.to_datetime(now).year()).map_err(|_| {
        CodedError::new(
            CODE_INTEL_FETCH_FAILED,
            "The server clock is outside the years intel records can carry.",
            "Correct the server clock.",
        )
    })
}
