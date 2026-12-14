// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Re-hosted `command-hook` providers run under the shim's shared watchdog budget (`docs/design/07`).

use std::path::Path;
use std::time::{Duration, Instant};

use grdr_wire::messages::WireVerdict;

use crate::floor_fallback::HookVerdictOutcome;
use crate::provider_exec::{
    ProviderHookOutcome, ProviderIndexEntry, evaluate_command_hook_outcome,
    execute_command_hook_until, failure_mode_outcome, lookup_provider_index,
};

pub type Publish<'a> = &'a mut dyn FnMut(Option<&HookVerdictOutcome>);

/// Reserves the configured margin for delivering a verdict before the watchdog fires.
pub fn provider_deadline(
    started: Instant,
    watchdog_deadline: Instant,
    watchdog_margin_ms: u64,
) -> Instant {
    watchdog_deadline
        .checked_sub(Duration::from_millis(watchdog_margin_ms))
        .map_or(started, |deadline| deadline.max(started))
}

/// Applies each provider the daemon asked for, stopping at the first `Block`.
///
/// Each provider gets `min(timeout_ms, time left before provider_deadline)`; a provider that finds
/// no budget left is not started and its `on_failure` mode decides.
///
/// `publish` tells the shim which verdict to honour if the watchdog fires, `None` meaning nothing
/// restrictive is pending: before a provider starts, the stricter of the current verdict and that
/// provider's `on_failure` verdict; after it returns, the merged verdict of the daemon and every
/// provider so far. The held verdict therefore never depends on how fast a provider is killed, and
/// a provider that finished cleanly stops being blamed for a later one that hangs.
pub fn apply_rehosted_providers(
    state_dir: &Path,
    protected: bool,
    raw_bytes: &[u8],
    provider_deadline: Instant,
    outcome: &mut HookVerdictOutcome,
    publish: Publish<'_>,
) {
    let provider_ids = std::mem::take(&mut outcome.run_provider_ids);
    for prov_id in provider_ids {
        if verdict_rank(outcome.verdict) == verdict_rank(WireVerdict::Block) {
            return;
        }
        let entry = match lookup_provider_index(state_dir, &prov_id, protected) {
            Ok(entry) => entry,
            Err(err) => {
                outcome.verdict = WireVerdict::Block;
                outcome.rule_id = format!("provider/{prov_id}");
                outcome.reason =
                    format!("re-hosted provider `{prov_id}` failed index check: {err}");
                outcome.degraded_reason = "provider-index-untrusted".to_string();
                publish(Some(outcome));
                return;
            }
        };
        publish_before_run(outcome, &entry, publish);
        let prov_outcome = run_within_budget(entry, raw_bytes, protected, provider_deadline);
        if !prov_outcome.degraded_reason.is_empty() {
            outcome.degraded_reason = prov_outcome.degraded_reason;
        }
        if verdict_rank(prov_outcome.verdict) > verdict_rank(outcome.verdict) {
            outcome.verdict = prov_outcome.verdict;
            outcome.rule_id = prov_outcome.rule_id;
            outcome.reason = prov_outcome.reason;
        }
        publish_current(outcome, publish);
    }
}

fn publish_before_run(
    outcome: &HookVerdictOutcome,
    entry: &ProviderIndexEntry,
    publish: Publish<'_>,
) {
    let unfinished = failure_mode_outcome(
        entry,
        format!("re-hosted provider `{}` did not finish", entry.provider_id),
        "provider-unfinished",
    );
    let mut pending = outcome.clone();
    if verdict_rank(unfinished.verdict) > verdict_rank(pending.verdict) {
        pending.verdict = unfinished.verdict;
        pending.rule_id = unfinished.rule_id;
        pending.reason = unfinished.reason;
    }
    pending.degraded_reason = unfinished.degraded_reason;
    publish_current(&pending, publish);
}

fn publish_current(outcome: &HookVerdictOutcome, publish: Publish<'_>) {
    if outcome.verdict == WireVerdict::Allow {
        publish(None);
    } else {
        publish(Some(outcome));
    }
}

fn run_within_budget(
    mut entry: ProviderIndexEntry,
    raw_bytes: &[u8],
    protected: bool,
    provider_deadline: Instant,
) -> ProviderHookOutcome {
    let budget_ms = remaining_ms(provider_deadline);
    if budget_ms == 0 {
        let reason = format!(
            "re-hosted provider `{}` not started: shim time budget exhausted",
            entry.provider_id
        );
        return failure_mode_outcome(&entry, reason, "provider-budget-exhausted");
    }
    entry.timeout_ms = entry.timeout_ms.min(budget_ms);
    match execute_command_hook_until(&entry, raw_bytes, protected, provider_deadline) {
        Ok(out) => evaluate_command_hook_outcome(&entry, &out),
        Err(err) => {
            let reason = format!(
                "re-hosted provider `{}` execution error: {err}",
                entry.provider_id
            );
            failure_mode_outcome(&entry, reason, &format!("provider-exec-error: {err}"))
        }
    }
}

fn remaining_ms(deadline: Instant) -> u64 {
    let remaining = deadline.saturating_duration_since(Instant::now());
    u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX)
}

const fn verdict_rank(verdict: WireVerdict) -> u8 {
    match verdict {
        WireVerdict::Allow => 0,
        WireVerdict::Ask => 1,
        WireVerdict::Block | WireVerdict::Unspecified => 2,
    }
}
