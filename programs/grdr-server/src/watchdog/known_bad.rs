// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The known-bad sequence the detect probe judges, read from `known_bad.toml`.

use grdr_model::{ActionAttempt, ActionClass, CodedError, ControlPoint, ProvenanceSource, Verdict};
use jiff::Timestamp;
use serde::Deserialize;

use crate::detect::ObservedAction;
use crate::metrics::CODE_METRICS_SETUP;

const EMBEDDED_SEQUENCE: &str = include_str!("known_bad.toml");
const SEQUENCE_SCHEMA: &str = "grdr.watchdog.known-bad.v1";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KnownBad {
    schema: String,
    pub(crate) organisation: String,
    device: String,
    session: String,
    agent: String,
    pub(crate) expect_rule: String,
    step: Vec<Step>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    id: String,
    action_class: ActionClass,
    control_point: ControlPoint,
    target: String,
    verdict: Verdict,
}

impl KnownBad {
    pub(crate) fn embedded() -> Result<Self, CodedError> {
        let sequence: Self = toml::from_str(EMBEDDED_SEQUENCE).map_err(|err| {
            CodedError::new(
                CODE_METRICS_SETUP,
                format!("The synthetic sensor's known-bad sequence is invalid: {err}"),
                "Fix programs/grdr-server/src/watchdog/known_bad.toml.",
            )
        })?;
        if sequence.schema != SEQUENCE_SCHEMA || sequence.step.is_empty() {
            return Err(CodedError::new(
                CODE_METRICS_SETUP,
                "The synthetic sensor's known-bad sequence has the wrong schema or no steps.",
                "Fix programs/grdr-server/src/watchdog/known_bad.toml.",
            ));
        }
        Ok(sequence)
    }

    pub(crate) fn device(&self) -> &str {
        &self.device
    }

    /// The steps as attempts, each with the verdict the device recorded, all stamped `at`.
    pub(crate) fn attempts(&self, at: Timestamp) -> Vec<(ActionAttempt, Verdict)> {
        self.step
            .iter()
            .map(|step| {
                let attempt = ActionAttempt {
                    id: step.id.clone(),
                    session_id: self.session.clone(),
                    device_id: self.device.clone(),
                    device_name: self.device.clone(),
                    agent_name: self.agent.clone(),
                    action_class: step.action_class,
                    control_point: step.control_point,
                    target: step.target.clone(),
                    timestamp: at,
                    provenance: ProvenanceSource::Observed,
                    ..ActionAttempt::default()
                };
                (attempt, step.verdict)
            })
            .collect()
    }

    /// The steps as the detection stage receives them.
    pub(crate) fn actions(&self, at: Timestamp) -> Vec<ObservedAction> {
        self.attempts(at)
            .into_iter()
            .map(|(attempt, verdict)| ObservedAction::from_attempt(attempt, Some(verdict)))
            .collect()
    }
}
