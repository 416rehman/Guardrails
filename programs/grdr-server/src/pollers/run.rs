// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use grdr_integrations::saas::RateBudgetTracker;
use grdr_integrations::transport::HttpTransportPolicy;
use grdr_integrations::{
    CompliancePage, CompliancePollRequest, IntegrationError, poll_anthropic_compliance_live,
    poll_mcp_registry_all, poll_openai_compliance_live,
};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::OrgId;
use grdr_schema::limits::ServerIntegrationsLimits;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::declared::{PollerKind, PollerSourceSpec};
use crate::store::outbox::OutboxWorker;
use crate::store::outbox::cursors::CursorScope;
use crate::store::{AppState, MAX_RETAINED_EVENTS};

/// Where a source left off. The kind of cursor follows the kind of source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cursor", rename_all = "snake_case")]
pub(super) enum SourceCursor {
    Compliance { after_id: Option<String> },
    Registry { known: BTreeSet<String> },
}

/// What one run of a source changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PollSummary {
    pub(crate) records_added: usize,
    /// The feed was not drained, because the request budget ran out or the run reached the
    /// most records the store keeps; the next run continues from the cursor.
    pub(crate) more_waiting: bool,
}

pub(super) struct PollContext<'a> {
    pub(super) state: &'a AppState,
    pub(super) worker: &'a OutboxWorker,
    pub(super) limits: &'a ServerIntegrationsLimits,
}

enum Stop {
    Drained,
    PageLimit,
    Budget,
    Failed(IntegrationError),
}

struct Fetched {
    page: CompliancePage,
    stop: Stop,
}

pub(super) async fn poll_source(
    ctx: &PollContext<'_>,
    org: &OrgId,
    spec: &PollerSourceSpec,
    budget: &mut RateBudgetTracker,
) -> Result<PollSummary, CodedError> {
    let policy = HttpTransportPolicy {
        allow_private_ranges: spec.allow_private_ranges,
        host_constraints: spec.host_constraints.clone(),
        ..HttpTransportPolicy::default()
    };
    match spec.kind {
        PollerKind::AnthropicCompliance | PollerKind::OpenAiCompliance => {
            poll_compliance(ctx, org, spec, &policy, budget).await
        }
        PollerKind::McpRegistry => poll_registry(ctx, org, spec, &policy).await,
    }
}

async fn poll_compliance(
    ctx: &PollContext<'_>,
    org: &OrgId,
    spec: &PollerSourceSpec,
    policy: &HttpTransportPolicy,
    budget: &mut RateBudgetTracker,
) -> Result<PollSummary, CodedError> {
    let credential = resolve_credential(ctx.worker, org, spec).await?;
    let after = match load_cursor(ctx.worker, org, spec)? {
        Some(SourceCursor::Compliance { after_id }) => after_id,
        _ => None,
    };
    let fetched = fetch_pages(ctx, spec, policy, budget, &credential, after.as_deref()).await;
    let mut attempts = fetched.page.attempts;
    let mut last_id = fetched.page.last_id;
    let mut capped = false;
    if attempts.len() > MAX_RETAINED_EVENTS {
        attempts.truncate(MAX_RETAINED_EVENTS);
        last_id = attempts.last().map(|a| a.id.clone());
        capped = true;
    }
    let recorded = ctx
        .state
        .ingest_observed_attempts(&spec.source_id, attempts)
        .await?;
    if let Some(last_id) = last_id {
        save_cursor(
            ctx.worker,
            org,
            spec,
            &SourceCursor::Compliance {
                after_id: Some(last_id),
            },
        )?;
    }
    match fetched.stop {
        Stop::Failed(err) => Err(failure(&err)),
        Stop::Budget | Stop::PageLimit => Ok(PollSummary {
            records_added: recorded,
            more_waiting: true,
        }),
        Stop::Drained => Ok(PollSummary {
            records_added: recorded,
            more_waiting: capped,
        }),
    }
}

/// Reads pages until the feed is drained, the page limit is reached, the request budget runs
/// out or a request fails. Whatever was read before a stop is kept.
async fn fetch_pages(
    ctx: &PollContext<'_>,
    spec: &PollerSourceSpec,
    policy: &HttpTransportPolicy,
    budget: &mut RateBudgetTracker,
    credential: &str,
    start_after: Option<&str>,
) -> Fetched {
    let mut collected = CompliancePage {
        attempts: Vec::new(),
        assurance: grdr_model::AssuranceLevel::Al1Observed,
        last_id: None,
        has_more: false,
    };
    let mut after = start_after.map(ToOwned::to_owned);
    for _ in 0..ctx.limits.poller_max_pages {
        let request = CompliancePollRequest {
            endpoint_url: &spec.endpoint_url,
            credential,
            cursor_param: &spec.cursor_param,
            after_id: after.as_deref(),
            default_device_id: &spec.source_id,
            default_device_name: &spec.source_id,
        };
        let now = Timestamp::now();
        let result = match spec.kind {
            PollerKind::OpenAiCompliance => {
                poll_openai_compliance_live(&request, policy, budget, now).await
            }
            _ => poll_anthropic_compliance_live(&request, policy, budget, now).await,
        };
        let page = match result {
            Ok(page) => page,
            Err(IntegrationError::RateBudgetExceeded) => {
                return Fetched {
                    page: collected,
                    stop: Stop::Budget,
                };
            }
            Err(err) => {
                return Fetched {
                    page: collected,
                    stop: Stop::Failed(err),
                };
            }
        };
        let has_more = page.has_more;
        collected.attempts.extend(page.attempts);
        if page.last_id.is_some() {
            collected.last_id.clone_from(&page.last_id);
        }
        if !has_more {
            return Fetched {
                page: collected,
                stop: Stop::Drained,
            };
        }
        if collected.attempts.len() >= MAX_RETAINED_EVENTS {
            return Fetched {
                page: collected,
                stop: Stop::PageLimit,
            };
        }
        after = page.last_id;
    }
    Fetched {
        page: collected,
        stop: Stop::PageLimit,
    }
}

async fn poll_registry(
    ctx: &PollContext<'_>,
    org: &OrgId,
    spec: &PollerSourceSpec,
    policy: &HttpTransportPolicy,
) -> Result<PollSummary, CodedError> {
    let max_pages = usize::try_from(ctx.limits.poller_max_pages).unwrap_or(usize::MAX);
    let entries = poll_mcp_registry_all(&spec.endpoint_url, policy, max_pages)
        .await
        .map_err(|e| failure(&e))?;
    let listed: BTreeSet<String> = entries
        .iter()
        .map(|e| format!("{}@{}", e.server_name, e.version))
        .collect();
    let previous = match load_cursor(ctx.worker, org, spec)? {
        Some(SourceCursor::Registry { known }) => Some(known),
        _ => None,
    };
    let added = match &previous {
        Some(known) => listed.difference(known).count(),
        None => listed.len(),
    };
    if added > 0 {
        let summary = format!(
            "MCP registry lists {added} new server version(s); {} in total",
            listed.len()
        );
        ctx.state
            .record_feed_audit("mcp.registry.synced", &spec.source_id, summary)
            .await?;
    }
    save_cursor(
        ctx.worker,
        org,
        spec,
        &SourceCursor::Registry { known: listed },
    )?;
    Ok(PollSummary {
        records_added: added,
        more_waiting: false,
    })
}

async fn resolve_credential(
    worker: &OutboxWorker,
    org: &OrgId,
    spec: &PollerSourceSpec,
) -> Result<String, CodedError> {
    let Some(secret_ref) = spec.secret_ref.as_ref() else {
        return Err(unreadable(&format!(
            "Poller source `{}` has no secret reference.",
            spec.source_id
        )));
    };
    let mut resolved = worker.resolve_secret_refs(org, &[secret_ref]).await?;
    resolved.remove(&secret_ref.key).ok_or_else(|| {
        unreadable(&format!(
            "Secret `{}` for poller source `{}` is not provisioned.",
            secret_ref.key, spec.source_id
        ))
    })
}

fn load_cursor(
    worker: &OutboxWorker,
    org: &OrgId,
    spec: &PollerSourceSpec,
) -> Result<Option<SourceCursor>, CodedError> {
    let Some(raw) = worker
        .store
        .load_cursor(org, CursorScope::Poller, &spec.source_id)?
    else {
        return Ok(None);
    };
    serde_json::from_str(&raw).map(Some).map_err(|e| {
        unreadable(&format!(
            "The cursor of poller source `{}` is unreadable: {e}",
            spec.source_id
        ))
    })
}

fn save_cursor(
    worker: &OutboxWorker,
    org: &OrgId,
    spec: &PollerSourceSpec,
    cursor: &SourceCursor,
) -> Result<(), CodedError> {
    let json = serde_json::to_string(cursor)
        .map_err(|e| unreadable(&format!("A poller cursor could not be encoded: {e}")))?;
    worker
        .store
        .save_cursor(org, CursorScope::Poller, &spec.source_id, &json)
}

fn failure(err: &IntegrationError) -> CodedError {
    unreadable(&err.to_string())
}

fn unreadable(message: &str) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        message,
        "Check the poller source, its credential and its endpoint.",
    )
}
