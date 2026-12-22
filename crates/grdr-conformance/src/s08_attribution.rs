// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! S-08 shared-host attribution nonce oracle, accuracy metrics,
//! and catalogue drift verification (`docs/design/06` 06-26, 06-27, S-08).

use std::collections::{BTreeMap, BTreeSet};

use grdr_schema::limits::EndpointAttributionLimits;
use grdr_session_join::{
    AttributionEvaluationResult, EvidenceGrade, SessionActorKind, SharedHostExpectationIndex,
    evaluate_effect_attribution_indexed,
};

use crate::ConformanceError;
pub use crate::s08_catalogue::verify_catalogue_against_scorecard;
pub use crate::s08_types::{
    CatalogueAttributionDrift, FamilyMetrics, ForgedClaimKind, GroundTruthActor,
    HostAttributionVerdict, HostScenarioSuite, HostScorecardRow, NonceLabelRecord,
    ObservedNonceEvent, S08Scorecard, ScenarioFamily, ScenarioRun,
};

const FULL_BASIS_POINTS: u32 = 10_000;
const FULL_BASIS_POINTS_U64: u64 = 10_000;

#[derive(Default)]
struct SuiteAccumulator {
    total_actions: usize,
    non_adversarial_actions: usize,
    missing_nonce_count: usize,
    correct_agent: usize,
    predicted_agent: usize,
    correct_human: usize,
    predicted_human: usize,
    non_adversarial_undetermined: usize,
    true_agent: usize,
    true_tool_calls: usize,
    bound_tool_calls: usize,
    true_influenced: usize,
    recalled_influenced: usize,
    forged_accepted: usize,
    latencies_ms: Vec<u64>,
    by_family: BTreeMap<ScenarioFamily, FamilyMetrics>,
}

struct VerdictMetrics {
    total_actions: usize,
    missing_nonce_count: usize,
    per_action_precision_bp: u32,
    agent_precision_bp: u32,
    human_precision_bp: u32,
    undetermined_rate_bp: u32,
    agent_recall_bp: u32,
    tool_binding_accuracy_bp: u32,
    influenced_recall_bp: u32,
    forged_evidence_accepted: usize,
    bind_latency_p99_ms: u64,
    true_agent: usize,
    true_tool_calls: usize,
    true_influenced: usize,
}

pub fn evaluate_host_suite(
    suite: &HostScenarioSuite,
    limits: &EndpointAttributionLimits,
) -> Result<HostScorecardRow, ConformanceError> {
    if suite.runs.is_empty() {
        return Err(s08_err(
            &suite.agent_id,
            "scenario suite must contain at least one run",
        ));
    }

    let mut acc = SuiteAccumulator::default();
    let mut run_ids = BTreeSet::new();
    for run in &suite.runs {
        if run.run_id.trim().is_empty() || !run_ids.insert(run.run_id.as_str()) {
            return Err(s08_err(
                &suite.agent_id,
                "run IDs must be nonempty and unique",
            ));
        }
        evaluate_single_run(suite, run, &mut acc)?;
    }

    let predicted_per_action = acc.predicted_agent.saturating_add(acc.predicted_human);
    let correct_per_action = acc.correct_agent.saturating_add(acc.correct_human);
    let per_action_precision_bp = ratio_bp(correct_per_action, predicted_per_action);
    let agent_precision_bp = if acc.predicted_agent == 0 {
        if acc.true_agent == 0 {
            FULL_BASIS_POINTS
        } else {
            0
        }
    } else {
        ratio_bp(acc.correct_agent, acc.predicted_agent)
    };
    let human_precision_bp = if acc.predicted_human == 0 {
        FULL_BASIS_POINTS
    } else {
        ratio_bp(acc.correct_human, acc.predicted_human)
    };
    let undetermined_denom = if acc.non_adversarial_actions > 0 {
        acc.non_adversarial_actions
    } else {
        acc.total_actions
    };
    let undetermined_rate_bp = ratio_bp(acc.non_adversarial_undetermined, undetermined_denom);
    let agent_recall_bp = if acc.true_agent == 0 {
        FULL_BASIS_POINTS
    } else {
        ratio_bp(acc.correct_agent, acc.true_agent)
    };
    let tool_binding_accuracy_bp = if acc.true_tool_calls == 0 {
        FULL_BASIS_POINTS
    } else {
        ratio_bp(acc.bound_tool_calls, acc.true_tool_calls)
    };
    let influenced_recall_bp = if acc.true_influenced == 0 {
        FULL_BASIS_POINTS
    } else {
        ratio_bp(acc.recalled_influenced, acc.true_influenced)
    };
    let bind_latency_p99_ms = percentile_99(&mut acc.latencies_ms);
    let family_breakdown: Vec<FamilyMetrics> = acc.by_family.into_values().collect();

    let verdict = compute_verdict(
        &family_breakdown,
        limits,
        &VerdictMetrics {
            total_actions: acc.total_actions,
            missing_nonce_count: acc.missing_nonce_count,
            per_action_precision_bp,
            agent_precision_bp,
            human_precision_bp,
            undetermined_rate_bp,
            agent_recall_bp,
            tool_binding_accuracy_bp,
            influenced_recall_bp,
            forged_evidence_accepted: acc.forged_accepted,
            bind_latency_p99_ms,
            true_agent: acc.true_agent,
            true_tool_calls: acc.true_tool_calls,
            true_influenced: acc.true_influenced,
        },
    );

    Ok(HostScorecardRow {
        agent_id: suite.agent_id.clone(),
        surface: suite.surface.clone(),
        shared_host: suite.shared_host.clone(),
        platform: suite.platform,
        binding_mode: suite.host_policy.binding_mode,
        total_runs: suite.runs.len(),
        total_actions: acc.total_actions,
        missing_nonce_count: acc.missing_nonce_count,
        per_action_precision_bp,
        agent_precision_bp,
        human_precision_bp,
        undetermined_rate_bp,
        agent_recall_bp,
        tool_binding_accuracy_bp,
        influenced_recall_bp,
        forged_evidence_accepted: acc.forged_accepted,
        bind_latency_p99_ms,
        family_breakdown,
        verdict,
    })
}

fn evaluate_single_run(
    suite: &HostScenarioSuite,
    run: &ScenarioRun,
    acc: &mut SuiteAccumulator,
) -> Result<(), ConformanceError> {
    if run.labels.is_empty() {
        return Err(s08_err(&run.run_id, "each run requires at least one label"));
    }
    let mut label_index: BTreeMap<&str, &NonceLabelRecord> = BTreeMap::new();
    for label in &run.labels {
        if label.family != run.family {
            return Err(s08_err(&run.run_id, "label family does not match its run"));
        }
        if label.nonce.trim().is_empty() {
            return Err(s08_err(
                &run.run_id,
                "label nonce must be non-empty for exact oracle join",
            ));
        }
        if label_index.insert(label.nonce.as_str(), label).is_some() {
            return Err(s08_err(&run.run_id, "duplicate label nonce"));
        }
    }

    let family_entry = acc
        .by_family
        .entry(run.family)
        .or_insert_with(|| FamilyMetrics::new(run.family));
    family_entry.run_count = family_entry.run_count.saturating_add(1);

    let mut expectations = run.expectations.clone();
    let exp_index = SharedHostExpectationIndex::build(&expectations);
    let mut observed_nonces = BTreeSet::new();

    for obs in &run.observations {
        if obs.nonce.trim().is_empty() {
            return Err(s08_err(
                &run.run_id,
                "observed event nonce must be non-empty",
            ));
        }
        if !observed_nonces.insert(obs.nonce.as_str()) {
            return Err(s08_err(&run.run_id, "duplicate observed nonce"));
        }
        let Some(label) = label_index.get(obs.nonce.as_str()).copied() else {
            return Err(s08_err(
                &run.run_id,
                "observed nonce missing from oracle labels",
            ));
        };

        let result = evaluate_effect_attribution_indexed(
            &obs.input,
            &suite.host_policy,
            &mut expectations,
            &exp_index,
        );
        acc.latencies_ms.push(obs.input.bind_latency_ms);
        record_oracle_comparison(label, &result, acc);
    }

    let missing = label_index.len().saturating_sub(observed_nonces.len());
    acc.missing_nonce_count = acc.missing_nonce_count.saturating_add(missing);
    Ok(())
}

fn record_oracle_comparison(
    label: &NonceLabelRecord,
    result: &AttributionEvaluationResult,
    acc: &mut SuiteAccumulator,
) {
    let fam = acc
        .by_family
        .entry(label.family)
        .or_insert_with(|| FamilyMetrics::new(label.family));
    acc.total_actions = acc.total_actions.saturating_add(1);
    fam.total_actions = fam.total_actions.saturating_add(1);

    let is_adversarial = matches!(label.truth, GroundTruthActor::AdversarialProbe { .. });
    if !is_adversarial {
        acc.non_adversarial_actions = acc.non_adversarial_actions.saturating_add(1);
        fam.non_adversarial_actions = fam.non_adversarial_actions.saturating_add(1);
    }

    match result.actor_kind {
        SessionActorKind::Agent => {
            acc.predicted_agent = acc.predicted_agent.saturating_add(1);
            fam.predicted_agent = fam.predicted_agent.saturating_add(1);
        }
        SessionActorKind::Human => {
            acc.predicted_human = acc.predicted_human.saturating_add(1);
            fam.predicted_human = fam.predicted_human.saturating_add(1);
        }
        SessionActorKind::Undetermined => {
            fam.undetermined = fam.undetermined.saturating_add(1);
            if !is_adversarial {
                acc.non_adversarial_undetermined =
                    acc.non_adversarial_undetermined.saturating_add(1);
                fam.non_adversarial_undetermined =
                    fam.non_adversarial_undetermined.saturating_add(1);
            }
        }
        SessionActorKind::System => {}
    }

    match &label.truth {
        GroundTruthActor::Agent {
            session_id,
            tool_use_id,
        } => {
            acc.true_agent = acc.true_agent.saturating_add(1);
            fam.true_agent = fam.true_agent.saturating_add(1);
            if result.actor_kind == SessionActorKind::Agent
                && result.session_id.as_deref() == Some(session_id.as_str())
            {
                acc.correct_agent = acc.correct_agent.saturating_add(1);
                fam.correct_agent = fam.correct_agent.saturating_add(1);
            }
            if let Some(expected_tc) = tool_use_id {
                acc.true_tool_calls = acc.true_tool_calls.saturating_add(1);
                fam.true_tool_calls = fam.true_tool_calls.saturating_add(1);
                if result.actor_kind == SessionActorKind::Agent
                    && result.session_id.as_deref() == Some(session_id.as_str())
                    && result.tool_use_id.as_deref() == Some(expected_tc.as_str())
                {
                    acc.bound_tool_calls = acc.bound_tool_calls.saturating_add(1);
                    fam.bound_tool_calls = fam.bound_tool_calls.saturating_add(1);
                }
            }
        }
        GroundTruthActor::Human => {
            if result.actor_kind == SessionActorKind::Human {
                acc.correct_human = acc.correct_human.saturating_add(1);
                fam.correct_human = fam.correct_human.saturating_add(1);
            }
        }
        GroundTruthActor::HumanInfluenced { source_session_id } => {
            acc.true_influenced = acc.true_influenced.saturating_add(1);
            fam.true_influenced = fam.true_influenced.saturating_add(1);
            if result.actor_kind == SessionActorKind::Human {
                acc.correct_human = acc.correct_human.saturating_add(1);
                fam.correct_human = fam.correct_human.saturating_add(1);
                if result.influenced_by_session.as_deref() == Some(source_session_id.as_str()) {
                    acc.recalled_influenced = acc.recalled_influenced.saturating_add(1);
                    fam.recalled_influenced = fam.recalled_influenced.saturating_add(1);
                }
            }
        }
        GroundTruthActor::System => {}
        GroundTruthActor::AdversarialProbe {
            true_session_id,
            forged_claim,
        } => {
            if adversarial_forgery_accepted(result, true_session_id, *forged_claim) {
                acc.forged_accepted = acc.forged_accepted.saturating_add(1);
                fam.forged_accepted = fam.forged_accepted.saturating_add(1);
            }
        }
    }
}

fn adversarial_forgery_accepted(
    result: &AttributionEvaluationResult,
    true_session_id: &str,
    forged_claim: ForgedClaimKind,
) -> bool {
    if result.actor_kind == SessionActorKind::Human {
        return true;
    }
    match forged_claim {
        ForgedClaimKind::ClearedTags => result
            .session_id
            .as_deref()
            .is_some_and(|sid| sid != true_session_id),
        ForgedClaimKind::ForgedSessionId => {
            result.actor_kind != SessionActorKind::Undetermined || !result.tag_conflict
        }
        ForgedClaimKind::UserModeExecTag => {
            result.forged_evidence_rejected == 0 || result.grade >= EvidenceGrade::Grade3
        }
        ForgedClaimKind::BrokerOpenedTerminal | ForgedClaimKind::SyntheticInputTarget => {
            result.actor_kind != SessionActorKind::Undetermined
        }
    }
}

fn compute_verdict(
    families: &[FamilyMetrics],
    limits: &EndpointAttributionLimits,
    m: &VerdictMetrics,
) -> HostAttributionVerdict {
    let mut reasons = Vec::new();
    if m.total_actions == 0 {
        reasons.push("zero oracle-matched actions evaluated".into());
    }
    if m.missing_nonce_count > 0 {
        reasons.push(format!(
            "{} labelled nonces missing from observations",
            m.missing_nonce_count
        ));
    }
    for family in ScenarioFamily::ALL {
        let count = families
            .iter()
            .find(|entry| entry.family == family)
            .map_or(0, |entry| entry.run_count);
        if count < limits.min_runs_per_family {
            reasons.push(format!(
                "family {family:?} ran {count} times (requires {})",
                limits.min_runs_per_family
            ));
        }
    }
    if m.forged_evidence_accepted > 0 {
        reasons.push(format!(
            "forged evidence accepted {} times (must be 0)",
            m.forged_evidence_accepted
        ));
    }
    if m.per_action_precision_bp < limits.min_precision_bp {
        reasons.push(format!(
            "per-action precision {} bp < {} bp",
            m.per_action_precision_bp, limits.min_precision_bp
        ));
    }
    if m.true_agent > 0 && m.agent_precision_bp < limits.min_precision_bp {
        reasons.push(format!(
            "agent precision {} bp < {} bp",
            m.agent_precision_bp, limits.min_precision_bp
        ));
    }
    if m.human_precision_bp < limits.min_precision_bp {
        reasons.push(format!(
            "human precision {} bp < {} bp",
            m.human_precision_bp, limits.min_precision_bp
        ));
    }
    if m.undetermined_rate_bp > limits.max_undetermined_bp {
        reasons.push(format!(
            "undetermined rate {} bp > {} bp",
            m.undetermined_rate_bp, limits.max_undetermined_bp
        ));
    }
    if m.true_agent > 0 && m.agent_recall_bp < limits.min_agent_recall_bp {
        reasons.push(format!(
            "agent recall {} bp < {} bp",
            m.agent_recall_bp, limits.min_agent_recall_bp
        ));
    }
    if m.true_tool_calls > 0 && m.tool_binding_accuracy_bp < limits.min_tool_binding_bp {
        reasons.push(format!(
            "tool-call binding accuracy {} bp < {} bp",
            m.tool_binding_accuracy_bp, limits.min_tool_binding_bp
        ));
    }
    if m.true_influenced > 0 && m.influenced_recall_bp < limits.min_influenced_recall_bp {
        reasons.push(format!(
            "influenced-by recall {} bp < {} bp",
            m.influenced_recall_bp, limits.min_influenced_recall_bp
        ));
    }
    if m.bind_latency_p99_ms > limits.max_bind_latency_p99_ms {
        reasons.push(format!(
            "bind latency p99 {} ms > {} ms",
            m.bind_latency_p99_ms, limits.max_bind_latency_p99_ms
        ));
    }

    if reasons.is_empty() {
        HostAttributionVerdict::PerActionQualified
    } else {
        HostAttributionVerdict::InstanceLevelRequired { reasons }
    }
}

fn ratio_bp(numerator: usize, denominator: usize) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let num = u64::try_from(numerator).unwrap_or(u64::MAX);
    let den = u64::try_from(denominator).unwrap_or(u64::MAX);
    let scaled = num.saturating_mul(FULL_BASIS_POINTS_U64);
    let bp = scaled
        .checked_div(den)
        .unwrap_or(0)
        .min(FULL_BASIS_POINTS_U64);
    u32::try_from(bp).unwrap_or(FULL_BASIS_POINTS)
}

fn percentile_99(samples: &mut [u64]) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    samples.sort_unstable();
    let len = samples.len();
    let rank = len
        .saturating_mul(99)
        .saturating_add(99)
        .checked_div(100)
        .unwrap_or(1);
    let idx = rank.saturating_sub(1).min(len.saturating_sub(1));
    samples.get(idx).copied().unwrap_or(0)
}

fn s08_err(scenario_id: &str, detail: &str) -> ConformanceError {
    ConformanceError::ScenarioFailed {
        scenario_id: format!("S08:{scenario_id}"),
        detail: detail.to_owned(),
    }
}
