// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod declared;
mod health;
mod run;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use grdr_integrations::outbox::CircuitBreakerConfig;
use grdr_integrations::saas::RateBudgetTracker;
use grdr_model::CodedError;
use grdr_ports::OrgId;
use grdr_schema::limits::ServerIntegrationsLimits;
use jiff::Timestamp;

pub use declared::{PollerKind, PollerSourceSpec, declared_sources};
use health::SourceSchedule;
use run::{PollContext, PollSummary, poll_source};

use crate::store::AppState;
use crate::store::outbox::OutboxWorker;
use crate::store::outbox::tuning::tuning;

const RATE_WINDOW_SECS: i64 = 60;

/// What one source did when it was due.
pub(crate) struct PollReport {
    pub(crate) source_id: String,
    pub(crate) result: Result<PollSummary, CodedError>,
}

/// Reads every declared source when it is due: the compliance feeds of AI vendors and MCP
/// registries. Each source has its own resume cursor in the outbox store, and sources of one
/// kind in one organisation share a request budget.
pub struct Poller {
    state: AppState,
    worker: Arc<OutboxWorker>,
    sources: Vec<(OrgId, PollerSourceSpec)>,
    schedules: BTreeMap<(OrgId, String), SourceSchedule>,
    budgets: BTreeMap<(OrgId, PollerKind), RateBudgetTracker>,
    limits: ServerIntegrationsLimits,
    breaker: CircuitBreakerConfig,
}

impl Poller {
    pub fn new(
        state: &AppState,
        worker: Arc<OutboxWorker>,
        sources: Vec<PollerSourceSpec>,
    ) -> Result<Self, CodedError> {
        let tuning = tuning()?;
        let sources = sources
            .into_iter()
            .map(|spec| Ok((spec.org()?, spec)))
            .collect::<Result<Vec<_>, CodedError>>()?;
        Ok(Self {
            state: state.clone(),
            worker,
            sources,
            schedules: BTreeMap::new(),
            budgets: BTreeMap::new(),
            limits: tuning.integrations.clone(),
            breaker: tuning.breaker(),
        })
    }

    pub(crate) async fn run_due(&mut self, now: Timestamp) -> Vec<PollReport> {
        let mut reports = Vec::new();
        for index in 0..self.sources.len() {
            let Some((org, spec)) = self.sources.get(index).cloned() else {
                continue;
            };
            if spec.paused {
                continue;
            }
            let key = (org.clone(), spec.source_id.clone());
            let schedule = *self
                .schedules
                .entry(key.clone())
                .or_insert_with(|| SourceSchedule::due_now(now));
            if !schedule.is_due(now) {
                continue;
            }
            let result = self.poll_one(&org, &spec, now).await;
            let next = match &result {
                Ok(summary) if summary.more_waiting => {
                    schedule.after_success(now, self.limits.poller_tick_secs)
                }
                Ok(_) => schedule.after_success(now, spec.interval_secs),
                Err(_) => schedule.after_failure(now, spec.interval_secs, self.breaker),
            };
            self.schedules.insert(key, next);
            self.report_health(&spec, next, &result).await;
            reports.push(PollReport {
                source_id: spec.source_id.clone(),
                result,
            });
        }
        reports
    }

    async fn poll_one(
        &mut self,
        org: &OrgId,
        spec: &PollerSourceSpec,
        now: Timestamp,
    ) -> Result<PollSummary, CodedError> {
        let rate = self.limits.poller_rate_per_minute;
        let budget = self
            .budgets
            .entry((org.clone(), spec.kind))
            .or_insert_with(|| RateBudgetTracker::new(rate, RATE_WINDOW_SECS, now));
        let ctx = PollContext {
            state: &self.state,
            worker: &self.worker,
            limits: &self.limits,
        };
        poll_source(&ctx, org, spec, budget).await
    }

    async fn report_health(
        &self,
        spec: &PollerSourceSpec,
        schedule: SourceSchedule,
        result: &Result<PollSummary, CodedError>,
    ) {
        let (added, error) = match result {
            Ok(summary) => (summary.records_added, None),
            Err(err) => (0, Some(err.message.as_str())),
        };
        self.state
            .report_connector_poll(
                &spec.organisation_id,
                &spec.source_id,
                schedule.circuit_label(),
                added,
                error,
            )
            .await;
    }

    /// Runs the poller for the life of the server.
    pub fn spawn(mut self) {
        let tick = Duration::from_secs(self.limits.poller_tick_secs);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(tick).await;
                for report in self.run_due(Timestamp::now()).await {
                    match report.result {
                        Ok(summary) => tracing::info!(
                            source = %report.source_id,
                            records = summary.records_added,
                            "poller source read"
                        ),
                        Err(err) => tracing::error!(
                            source = %report.source_id,
                            code = %err.code,
                            "poller source failed"
                        ),
                    }
                }
            }
        });
    }
}

impl AppState {
    /// The sources named by the operator's poller sources file, refused on a shared server.
    pub fn declared_poller_sources(&self) -> Result<Vec<PollerSourceSpec>, CodedError> {
        let sources = declared_sources(self.org_id())?;
        if !sources.is_empty() && self.outbox_mode() == crate::store::OutboxMode::Shared {
            return Err(CodedError::new(
                grdr_model::error::CODE_INVALID_INPUT,
                "Scheduled integration sources require a single server.",
                "Remove the shared server's poller sources file or run the sources on an Embedded server.",
            ));
        }
        Ok(sources)
    }

    /// The poller for the sources the operator declared, delivering through the worker built
    /// at start; none when no source is declared. `Poller::spawn` starts it.
    pub fn build_pollers(
        &self,
        worker: Option<Arc<OutboxWorker>>,
        sources: Vec<PollerSourceSpec>,
    ) -> Result<Option<Poller>, CodedError> {
        if sources.is_empty() {
            return Ok(None);
        }
        let worker = worker.ok_or_else(|| {
            CodedError::new(
                grdr_model::error::CODE_STORE_IO,
                "Poller sources started without the delivery worker built at start.",
                "Restart grdr-server.",
            )
        })?;
        Poller::new(self, worker, sources).map(Some)
    }
}
