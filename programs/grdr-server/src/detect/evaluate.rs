// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Judging actions: against a tenant's stored state, or against a scratch store for the
//! synthetic sensor.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::{Mutex, PoisonError};

use jiff::Timestamp;

use grdr_core::analyze::classify_target;
use grdr_core::detect::types::{CODE_DETECT_STATE_RESTORE, DetectOutput, DetectionEngine as _};
use grdr_core::session::SessionRuleState;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_UNAUTHORIZED};
use grdr_model::proto_conv::is_valid_event_id;
use grdr_model::{ActionAttempt, CodedError, Finding};

use super::state::EventDecision;
use super::{
    DetectClock, DetectEvalReport, DetectHost, EngineCache, ObservedAction, restore_org_state,
    session_labels, store_findings,
};
use crate::store::{StoreData, org_owns_record};

impl DetectHost {
    /// Judges `actions` strictly inside the verified `org_id` in session order and stores the
    /// Findings they raise in `data`. Rejects any action belonging to another organisation (or
    /// unbound when `!local`) before mutating state.
    pub(crate) fn evaluate(
        &self,
        data: &mut StoreData,
        org_id: &str,
        local: bool,
        actions: Vec<ObservedAction>,
        clock: DetectClock,
    ) -> Result<DetectEvalReport, CodedError> {
        let judged = actions.len();
        let report = self.evaluate_in(&self.engines, data, org_id, local, actions, clock)?;
        crate::metrics::record_detect(judged, report.findings_created);
        Ok(report)
    }

    fn evaluate_in(
        &self,
        engines: &Mutex<EngineCache>,
        data: &mut StoreData,
        org_id: &str,
        local: bool,
        mut actions: Vec<ObservedAction>,
        clock: DetectClock,
    ) -> Result<DetectEvalReport, CodedError> {
        if org_id.trim().is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Detection evaluation requires a non-empty organisation ID.",
                "Specify the verified caller organisation ID.",
            ));
        }
        for action in &actions {
            let attempt = &action.attempt;
            if !org_owns_record(data, org_id, &attempt.session_id, &attempt.device_id, local) {
                return Err(CodedError::new(
                    CODE_UNAUTHORIZED,
                    "Detection action does not belong to the caller organisation.",
                    "Submit actions strictly within the authenticated tenant organisation.",
                ));
            }
            self.validate_action_ids(attempt)?;
        }
        actions.sort_by_key(|action| action.attempt.timestamp);
        self.evaluate_org(engines, data, org_id, &actions, clock)
    }

    fn validate_action_ids(&self, attempt: &ActionAttempt) -> Result<(), CodedError> {
        if !is_valid_event_id(&attempt.id, self.limits.max_id_bytes) {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Detection event ID is empty, too long, or contains disallowed characters.",
                "Provide a valid attempt ID within server.detect.max_id_bytes.",
            ));
        }
        if attempt.device_id.is_empty() || attempt.device_id.len() > self.limits.max_id_bytes {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Detection device ID is empty or exceeds server.detect.max_id_bytes.",
                "Provide a bounded device ID.",
            ));
        }
        if attempt.session_id.is_empty()
            || attempt.session_id.len() > self.limits.max_session_id_bytes
        {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Detection session ID is empty or exceeds server.detect.max_session_id_bytes.",
                "Provide a bounded session ID.",
            ));
        }
        Ok(())
    }

    fn evaluate_org(
        &self,
        engines: &Mutex<EngineCache>,
        data: &mut StoreData,
        org_id: &str,
        actions: &[ObservedAction],
        clock: DetectClock,
    ) -> Result<DetectEvalReport, CodedError> {
        let pack_id = self.pack.content.pack_id.as_str();
        let modes = data.detections.resolved_modes(org_id, pack_id)?;
        let mut org = data
            .detections
            .detect
            .get(org_id)
            .cloned()
            .unwrap_or_default();
        let mut cache = engines.lock().unwrap_or_else(PoisonError::into_inner);
        cache.tick = cache.tick.saturating_add(1);
        let stamp = cache.tick;
        let cached = match cache.by_org.entry(org_id.to_owned()) {
            Entry::Occupied(entry) => {
                let cached = entry.into_mut();
                if cached.modes != modes {
                    *cached = self.compile(org_id, modes, stamp)?;
                } else {
                    cached.last_used = stamp;
                }
                cached
            }
            Entry::Vacant(_) => {
                let compiled = self.compile(org_id, modes, stamp)?;
                let max_entries = self.limits.max_engines_cache;
                while cache.by_org.len() >= max_entries {
                    let Some(oldest) = cache
                        .by_org
                        .iter()
                        .min_by_key(|(_, entry)| entry.last_used)
                        .map(|(id, _)| id.clone())
                    else {
                        break;
                    };
                    cache.by_org.remove(&oldest);
                }
                cache.by_org.insert(org_id.to_owned(), compiled);
                match cache.by_org.get_mut(org_id) {
                    Some(slot) => slot,
                    None => {
                        return Err(CodedError::new(
                            CODE_DETECT_STATE_RESTORE,
                            "Detection engine cache entry missing after insertion.",
                            "Retry detection evaluation.",
                        ));
                    }
                }
            }
        };

        let mut report = DetectEvalReport::default();
        let mut raised: Vec<Finding> = Vec::new();
        if let Some((quarantined, finding)) = restore_org_state(
            &mut cached.engine,
            &mut org,
            org_id,
            &self.limits,
            clock.now,
        )? {
            report.quarantined.push(quarantined);
            raised.push(finding);
        }

        let org_suppressions: Vec<grdr_model::Suppression> = data
            .respond
            .suppressions
            .iter()
            .filter(|s| s.org_id == org_id)
            .cloned()
            .collect();
        let org_tunables: Vec<grdr_core::detect::tunables::TunableLayerOverride> = data
            .detections
            .tunable_overrides
            .iter()
            .filter(|o| o.org_id == org_id)
            .cloned()
            .collect();
        let org_device_groups = data.all_device_groups_for_org(org_id);
        {
            let tuning = cached.engine.tuning_mut();
            tuning.set_clock_now(clock.now);
            tuning.set_suppressions(org_suppressions);
            tuning.set_tunable_overrides(org_tunables);
            tuning.device_groups = org_device_groups;
        }

        let latest_believed = clock
            .now
            .as_second()
            .saturating_add(i64::try_from(clock.max_future_skew_secs).unwrap_or(i64::MAX));
        let mut sessions: BTreeMap<String, SessionRuleState> = BTreeMap::new();
        for action in actions {
            let attempt = &action.attempt;
            let decision = org.claim_event(
                &attempt.device_id,
                &attempt.id,
                action.verdict,
                &self.limits,
            );
            if decision == EventDecision::Skip {
                continue;
            }
            let observed_at =
                Timestamp::from_second(attempt.timestamp.as_second().min(latest_believed))
                    .unwrap_or(clock.now);
            let analysis = classify_target(attempt.action_class, &attempt.target);
            let session = sessions
                .entry(attempt.session_id.clone())
                .or_insert_with(|| org.session_state(&attempt.session_id));
            let labels = session_labels(session);
            let event = self
                .facts
                .event(org_id, action, &labels, &analysis, observed_at);
            let mut out = DetectOutput::default();
            cached.engine.on_event(&event.view(), &mut out);
            raised.extend(
                std::mem::take(&mut out.findings)
                    .into_iter()
                    .map(|finding| self.attribute(finding, &attempt.id)),
            );
            data.detections
                .record_output(org_id, pack_id, observed_at, &out);
            if matches!(decision, EventDecision::Evaluate { finalized: true })
                && let Some(verdict) = action.verdict
            {
                session.record_outcome_with_context(attempt, &analysis, verdict, None, None, false);
            }
        }
        let mut tick = DetectOutput::default();
        cached.engine.on_tick(clock.now, &mut tick);

        for updated in &cached.engine.tuning().suppressions {
            if let Some(slot) =
                data.respond.suppressions.iter_mut().find(|s| {
                    s.org_id == updated.org_id && s.suppression_id == updated.suppression_id
                })
            {
                slot.suppressed_count = slot.suppressed_count.max(updated.suppressed_count);
                if updated.last_matched_at.is_some() {
                    slot.last_matched_at = updated.last_matched_at;
                }
            }
        }

        org.engine = cached.engine.snapshot();
        let now_sec = clock.now.as_second();
        for (session_id, session) in &sessions {
            org.remember_session(session_id, session, now_sec, &self.limits);
        }
        data.detections.detect.insert(org_id.to_owned(), org);
        report.findings_created = store_findings(data, raised);
        Ok(report)
    }

    /// Judges `actions` for `device_id` of the synthetic organisation `org_id` and returns the
    /// ids of the rules that fired. The store, the engine cache and the metrics are all fresh
    /// and thrown away, so no tenant's state is read, written or counted.
    pub(crate) fn judge_on_scratch_store(
        &self,
        org_id: &str,
        device_id: &str,
        actions: Vec<ObservedAction>,
        clock: DetectClock,
    ) -> Result<Vec<String>, CodedError> {
        let mut scratch = StoreData::default();
        scratch
            .respond
            .device_orgs
            .insert(device_id.to_owned(), org_id.to_owned());
        let engines = Mutex::new(EngineCache::default());
        self.evaluate_in(&engines, &mut scratch, org_id, true, actions, clock)?;
        Ok(scratch
            .findings
            .into_iter()
            .filter_map(|finding| finding.rule_id)
            .collect())
    }
}
