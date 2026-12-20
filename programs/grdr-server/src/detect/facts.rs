// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Turns an ingested action into the fields the detection rules read, as
//! `contracts/detect-facts.toml` declares them.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde::Deserialize;

use grdr_core::analyze::TargetAnalysis;
use grdr_core::detect::types::EventView;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{
    ActionAttempt, ActionClass, CodedError, DecisionReceipt, LogSafe as _, ProvenanceSource,
    Verdict,
};

const FACTS_TOML: &str = include_str!("../../../../contracts/detect-facts.toml");
const FACTS_FORMAT: &str = "grdr.detect-facts.v1";
const FIELD_ACTOR_LINEAGE: &str = "actor.lineage";
const FIELD_SESSION_LABELS: &str = "session.labels";

/// One action the server judges, whichever record it arrived as.
pub(crate) struct ObservedAction {
    pub(super) attempt: ActionAttempt,
    pub(super) root_session_id: String,
    /// The decision taken when the device sent one; without it the action is judged as having run.
    pub(super) verdict: Option<Verdict>,
}

/// The owned form of an `EventView`.
pub(super) struct DetectEvent {
    event_id: String,
    session_id: String,
    root_session_id: String,
    organisation_id: String,
    device_id: String,
    device_name: String,
    agent_name: String,
    observed_at: Timestamp,
    action_class: ActionClass,
    category: String,
    service: String,
    target: String,
    provenance_grade: u8,
    fields: BTreeMap<String, String>,
    list_fields: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActorLineage {
    named_agent: String,
    other: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClassMapping {
    tag: String,
    field: String,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EventFacts {
    format: String,
    category: BTreeMap<String, String>,
    service: BTreeMap<String, String>,
    service_by_action: BTreeMap<String, String>,
    target_fields: BTreeMap<String, Vec<String>>,
    actor_lineage: ActorLineage,
    class: Vec<ClassMapping>,
}

impl ObservedAction {
    /// An action seen as an attempt, with the verdict of its receipt when one came with it.
    pub(super) fn from_attempt(attempt: ActionAttempt, verdict: Option<Verdict>) -> Self {
        Self {
            root_session_id: attempt.session_id.clone(),
            attempt,
            verdict,
        }
    }

    /// An action only its receipt reached the server for. The receipt carries no summary or
    /// provenance of its own, so provenance follows the control point that decided it.
    pub(super) fn from_receipt(receipt: &DecisionReceipt, device_name: &str) -> Self {
        let attempt = ActionAttempt {
            id: receipt.attempt_id.clone(),
            session_id: receipt.session_id.clone(),
            device_id: receipt.device_id.clone(),
            device_name: device_name.to_owned(),
            agent_name: receipt.agent_name.clone(),
            action_class: receipt.action_class,
            control_point: receipt.control_point,
            target: receipt.target.clone(),
            timestamp: receipt.decided_at,
            provenance: ProvenanceSource::from_verified_source(receipt.control_point),
            ..Default::default()
        };
        Self {
            root_session_id: receipt
                .root_session_id
                .clone()
                .unwrap_or_else(|| receipt.session_id.clone()),
            attempt,
            verdict: Some(receipt.verdict),
        }
    }
}

impl DetectEvent {
    pub(super) fn view(&self) -> EventView<'_> {
        EventView {
            event_id: &self.event_id,
            session_id: &self.session_id,
            root_session_id: &self.root_session_id,
            organisation_id: &self.organisation_id,
            device_id: &self.device_id,
            device_name: &self.device_name,
            agent_name: &self.agent_name,
            observed_at: self.observed_at,
            action_class: self.action_class,
            category: &self.category,
            service: &self.service,
            target: &self.target,
            provenance_grade: self.provenance_grade,
            fields: self
                .fields
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect(),
            list_fields: self
                .list_fields
                .iter()
                .map(|(k, v)| (k.as_str(), v.iter().map(String::as_str).collect()))
                .collect(),
        }
    }
}

impl EventFacts {
    pub(super) fn embedded() -> Result<Self, CodedError> {
        Self::parse(FACTS_TOML)
    }

    pub(super) fn parse(raw: &str) -> Result<Self, CodedError> {
        let facts: Self = toml::from_str(raw).map_err(|err| invalid(format!("{err}")))?;
        if facts.format != FACTS_FORMAT {
            return Err(invalid(format!(
                "format `{}` is not `{FACTS_FORMAT}`",
                facts.format
            )));
        }
        let class_keys = facts
            .category
            .keys()
            .chain(facts.service_by_action.keys())
            .chain(facts.target_fields.keys());
        for key in class_keys {
            if ActionClass::from_name(key).as_str() != key {
                return Err(invalid(format!("`{key}` is not an action class")));
            }
        }
        Ok(facts)
    }

    /// Builds the event for `action` in `org_id`, given the labels its session held before it.
    pub(super) fn event(
        &self,
        org_id: &str,
        action: &ObservedAction,
        session_labels: &BTreeSet<String>,
        analysis: &TargetAnalysis,
        observed_at: Timestamp,
    ) -> DetectEvent {
        let attempt = &action.attempt;
        let class = attempt.action_class.as_str();
        let control_point = attempt.control_point.log_safe();
        let service = self
            .service_by_action
            .get(class)
            .or_else(|| self.service.get(&control_point))
            .cloned()
            .unwrap_or_default();

        let mut fields = BTreeMap::new();
        for name in self.target_fields.get(class).into_iter().flatten() {
            fields.insert(name.clone(), attempt.target.clone());
        }
        let lineage = &self.actor_lineage;
        let actor = if attempt.agent_name.trim().is_empty() {
            &lineage.other
        } else {
            &lineage.named_agent
        };
        fields.insert(FIELD_ACTOR_LINEAGE.to_owned(), actor.clone());

        let mut list_fields: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for tag in &analysis.risk_tags {
            for mapping in self.class.iter().filter(|m| &m.tag == tag) {
                let values = list_fields.entry(mapping.field.clone()).or_default();
                if !values.contains(&mapping.value) {
                    values.push(mapping.value.clone());
                }
            }
        }
        if !session_labels.is_empty() {
            list_fields.insert(
                FIELD_SESSION_LABELS.to_owned(),
                session_labels.iter().cloned().collect(),
            );
        }

        DetectEvent {
            event_id: attempt.id.clone(),
            session_id: attempt.session_id.clone(),
            root_session_id: action.root_session_id.clone(),
            organisation_id: org_id.to_owned(),
            device_id: attempt.device_id.clone(),
            device_name: attempt.device_name.clone(),
            agent_name: attempt.agent_name.clone(),
            observed_at,
            action_class: attempt.action_class,
            category: self.category.get(class).cloned().unwrap_or_default(),
            service,
            target: attempt.target.clone(),
            provenance_grade: attempt.provenance.evidence_grade(),
            fields,
            list_fields,
        }
    }
}

fn invalid(reason: String) -> CodedError {
    CodedError::new(
        CODE_INVALID_INPUT,
        format!("contracts/detect-facts.toml is malformed: {reason}"),
        "Restore contracts/detect-facts.toml and rebuild the server.",
    )
}
