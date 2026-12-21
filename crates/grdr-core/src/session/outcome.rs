// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Session source-outcome state transitions and bulk-mutation tracking (`D-54`, `D-28`).

use std::collections::BTreeSet;

use grdr_model::{ActionAttempt, ActionClass, SessionLabel};

use super::SessionRuleState;
use crate::analyze::TargetAnalysis;
use crate::session::baseline::MassChangeBreakerState;
use crate::session::file_labels::{
    WrittenFileLabels, apply_labels_to_session, normalize_mutation_target,
    normalize_tracked_file_path, propagatable_file_labels,
};
use crate::session::taint::{ConfidentialityAxis, IntegrityTaintAxis};

const MAX_ACTION_HISTORY_PER_CLASS: usize = 2_048;
const MAX_ACTION_HISTORY_SECS: i64 = 3_600;
const MAX_OVERWRITES_IN_WINDOW: usize = 2_000;

enum RiskAxisMapping {
    Conf(ConfidentialityAxis, &'static str),
    Int(IntegrityTaintAxis, &'static str),
}

fn map_risk_tag(tag: &str) -> Option<RiskAxisMapping> {
    match tag {
        "sensitive:confidential" | "sensitive-confidential" => Some(RiskAxisMapping::Conf(
            ConfidentialityAxis::SensitiveConfidential,
            "sensitive-confidential",
        )),
        "sensitive:secret" | "sensitive-secret" | "content.secret" | "secret.present"
        | "dlp.secret" => Some(RiskAxisMapping::Conf(
            ConfidentialityAxis::SensitiveSecret,
            "sensitive-secret",
        )),
        "sensitive:regulated" | "sensitive-regulated" => Some(RiskAxisMapping::Conf(
            ConfidentialityAxis::SensitiveRegulated,
            "sensitive-regulated",
        )),
        "honeytoken-touched" | "honeytoken" => Some(RiskAxisMapping::Conf(
            ConfidentialityAxis::HoneytokenTouched,
            "honeytoken-touched",
        )),
        "untrusted-web" => Some(RiskAxisMapping::Int(
            IntegrityTaintAxis::UntrustedWeb,
            "untrusted-web",
        )),
        "untrusted-mcp" => Some(RiskAxisMapping::Int(
            IntegrityTaintAxis::UntrustedMcp,
            "untrusted-mcp",
        )),
        "untrusted-repo" => Some(RiskAxisMapping::Int(
            IntegrityTaintAxis::UntrustedRepo,
            "untrusted-repo",
        )),
        "untrusted-paste" => Some(RiskAxisMapping::Int(
            IntegrityTaintAxis::UntrustedPaste,
            "untrusted-paste",
        )),
        _ => None,
    }
}

pub(super) fn advance_action_clock_and_history(
    state: &mut SessionRuleState,
    attempt: &ActionAttempt,
) -> (i64, i64, bool) {
    let had_prior_events = state.event_seq > 0;
    state.event_seq = state.event_seq.saturating_add(1);
    let raw_sec = attempt.timestamp.as_second();
    let prev_latest = state.latest_ts_sec;
    // Guard active rolling windows against backward clock regression, single spikes, and alternating jumps.
    let mut is_future_outlier =
        had_prior_events && raw_sec.saturating_sub(prev_latest) > MAX_ACTION_HISTORY_SECS;
    if is_future_outlier {
        if let Some(pending) = state.pending_future_ts
            && raw_sec >= pending.saturating_sub(state.mass_change_limits().window_secs)
            && raw_sec.saturating_sub(pending) <= MAX_ACTION_HISTORY_SECS
        {
            state.latest_ts_sec = prev_latest.max(pending.max(raw_sec));
            state.pending_future_ts = None;
            is_future_outlier = false;
        } else {
            state.pending_future_ts = Some(raw_sec);
        }
    } else {
        state.latest_ts_sec = if had_prior_events {
            prev_latest.max(raw_sec)
        } else {
            raw_sec
        };
        state.pending_future_ts = None;
    }
    let anchor_sec = if is_future_outlier {
        prev_latest
    } else {
        state.latest_ts_sec
    };
    let recorded_ts = if !had_prior_events {
        raw_sec
    } else if is_future_outlier {
        prev_latest
    } else {
        raw_sec.max(prev_latest)
    };
    let hist = state
        .action_history
        .entry(attempt.action_class.as_str().to_owned())
        .or_default();
    hist.push_back(recorded_ts);
    if !is_future_outlier {
        let cutoff = anchor_sec.saturating_sub(MAX_ACTION_HISTORY_SECS);
        hist.retain(|&ts| ts >= cutoff);
    }
    while hist.len() > MAX_ACTION_HISTORY_PER_CLASS {
        hist.pop_front();
    }
    (recorded_ts, anchor_sec, is_future_outlier)
}

pub(super) fn apply_executed_read_and_tag_labels(
    state: &mut SessionRuleState,
    attempt: &ActionAttempt,
    analysis: &TargetAnalysis,
    external_files: Option<&WrittenFileLabels>,
    content_sha256: Option<&str>,
) {
    if attempt.action_class == ActionClass::CredUse
        || analysis.risk_tags.iter().any(|t| {
            matches!(
                t.as_str(),
                "sensitive-credential" | "content.secret" | "secret.present" | "dlp.secret"
            )
        })
    {
        state.labels.insert(SessionLabel::CredentialAccessed);
        state.extra_labels.insert("secret-read".into());
        state
            .taint
            .record_confidentiality(ConfidentialityAxis::SecretRead);
    }

    for tag in &analysis.risk_tags {
        match map_risk_tag(tag.as_str()) {
            Some(RiskAxisMapping::Conf(axis, lbl)) => {
                state.extra_labels.insert(lbl.to_owned());
                state.taint.record_confidentiality(axis);
            }
            Some(RiskAxisMapping::Int(axis, lbl)) => {
                if axis == IntegrityTaintAxis::UntrustedWeb {
                    state.labels.insert(SessionLabel::UntrustedWebFetched);
                }
                state.extra_labels.insert(lbl.to_owned());
                state.extra_labels.insert("untrusted-input".into());
                state.taint.record_integrity_taint(axis);
            }
            None => {
                let norm = tag.trim().to_ascii_lowercase().replace('_', "-");
                if norm.starts_with("untrusted-") && norm.len() > "untrusted-".len() {
                    state.extra_labels.insert(norm);
                    state.extra_labels.insert("untrusted-input".into());
                    state.extra_labels.insert("untrusted".into());
                }
            }
        }
    }

    if attempt.action_class == ActionClass::FileRead {
        let inherited =
            state.file_labels_for_attempt(attempt, analysis, external_files, content_sha256);
        if !inherited.is_empty() {
            apply_labels_to_session(
                &inherited,
                &mut state.labels,
                &mut state.extra_labels,
                &mut state.taint,
            );
        }
    }
}

pub(super) fn apply_executed_file_mutation(
    state: &mut SessionRuleState,
    attempt: &ActionAttempt,
    analysis: &TargetAnalysis,
    content_sha256: Option<&str>,
    recorded_ts: i64,
    anchor_sec: i64,
    is_future_outlier: bool,
) -> Option<(String, Option<String>, BTreeSet<String>)> {
    let limits = state.mass_change_limits();
    let norm_target = normalize_mutation_target(
        &attempt.target,
        &analysis.normalized_target,
        state.baseline.as_ref(),
    );
    state.bulk_mutations.push_back((recorded_ts, norm_target));
    if !is_future_outlier {
        let mut_cutoff = anchor_sec.saturating_sub(limits.window_secs);
        state.bulk_mutations.retain(|(ts, _)| *ts >= mut_cutoff);
    }
    while state.bulk_mutations.len() > MAX_ACTION_HISTORY_PER_CLASS {
        state.bulk_mutations.pop_front();
    }
    let eval_end = anchor_sec;
    let eval_start = eval_end.saturating_sub(limits.window_secs);
    let mut distinct_targets = BTreeSet::new();
    let mut total_in_win: usize = 0;
    for (ts, tgt) in &state.bulk_mutations {
        if *ts >= eval_start && *ts <= eval_end {
            distinct_targets.insert(tgt.as_str());
            total_in_win = total_in_win.saturating_add(1);
        }
    }
    if distinct_targets.len() >= limits.threshold
        || total_in_win >= MAX_OVERWRITES_IN_WINDOW.max(limits.threshold.saturating_mul(2))
    {
        state.breaker_state = MassChangeBreakerState::TrippedPausedForRestore;
        state.extra_labels.insert("mass-change".into());
    }
    if let Some(tracker) = state.baseline.as_mut() {
        let ts_ms = attempt.timestamp.as_millisecond();
        tracker.limits = limits;
        let bstate =
            tracker.record_mutation(&attempt.target, content_sha256.map(str::to_owned), ts_ms);
        if bstate == MassChangeBreakerState::TrippedPausedForRestore {
            state.breaker_state = MassChangeBreakerState::TrippedPausedForRestore;
            state.extra_labels.insert("mass-change".into());
        }
    }
    if attempt.action_class == ActionClass::FileWrite {
        let props = propagatable_file_labels(&state.enforcing_cedar_labels());
        if !props.is_empty()
            && let Some(tracked_path) =
                normalize_tracked_file_path(&attempt.target, state.baseline.as_ref())
        {
            state
                .written_files
                .record(&tracked_path, content_sha256, &props);
            return Some((tracked_path, content_sha256.map(str::to_owned), props));
        }
    }
    None
}
