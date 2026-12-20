// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The setup checklist of each persona, declared in `contracts/interface/setup.toml`. The server
//! and the desktop view-model resolve their lists from this one file, so a step has one id on
//! every surface and is done only when its fact reads true from a stored record.

use std::collections::BTreeSet;

use serde::Deserialize;
use thiserror::Error;

use crate::codes::{CODE_SCHEMA_SETUP_INVALID, CODE_SCHEMA_SETUP_MALFORMED};

pub const SETUP_SCHEMA: &str = "grdr.interface.setup.v1";
pub const EMBEDDED_SETUP_TOML: &str = include_str!("../../../contracts/interface/setup.toml");

/// A thing that really happened, read from a stored record, that completes a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupFact {
    DeviceInventoryReported,
    PolicyReachedDevice,
    TargetModeConfirmed,
    DevicesRunTargetMode,
    HookCanaryFired,
    ApprovalMethodEnrolled,
}

/// What a surface could read about one fact. A fact it cannot read is never drawn as unmet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactReading {
    Met,
    Unmet,
    NotChecked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupPersona {
    Organisation,
    DeveloperDevice,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct SetupStepDecl {
    pub id: String,
    pub fact: SetupFact,
    /// Language token of the step title.
    pub title: String,
    /// Language token shown when the fact is met.
    pub done: String,
    /// Language token shown while the fact is unmet.
    pub todo: String,
    /// Route id the step's button opens, when a person can act from the console.
    #[serde(default)]
    pub action: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
struct PersonaDecl {
    id: SetupPersona,
    #[serde(rename = "step")]
    steps: Vec<SetupStepDecl>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
struct SetupFile {
    schema: String,
    #[serde(rename = "persona")]
    personas: Vec<PersonaDecl>,
}

/// The declared lists of every persona.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupLists {
    personas: Vec<(SetupPersona, Vec<SetupStepDecl>)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SetupError {
    #[error("{CODE_SCHEMA_SETUP_MALFORMED}: the setup list does not match its schema: {detail}")]
    Malformed { detail: String },
    #[error("{CODE_SCHEMA_SETUP_INVALID}: the setup list is invalid: {detail}")]
    Invalid { detail: String },
}

/// One step with its done state resolved from the facts a surface could read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedStep<'a> {
    pub decl: &'a SetupStepDecl,
    pub reading: FactReading,
}

impl ResolvedStep<'_> {
    /// The token that describes the step in its current state.
    pub fn detail_token(&self) -> &str {
        match self.reading {
            FactReading::Met => &self.decl.done,
            FactReading::Unmet | FactReading::NotChecked => &self.decl.todo,
        }
    }
}

impl SetupLists {
    pub fn parse(src: &str) -> Result<Self, SetupError> {
        let file: SetupFile = toml::from_str(src).map_err(|err| SetupError::Malformed {
            detail: err.to_string(),
        })?;
        if file.schema != SETUP_SCHEMA {
            return Err(SetupError::Invalid {
                detail: format!("schema `{}` is not `{SETUP_SCHEMA}`", file.schema),
            });
        }
        let mut personas = Vec::new();
        for persona in file.personas {
            if personas.iter().any(|(id, _)| *id == persona.id) {
                return Err(SetupError::Invalid {
                    detail: format!("persona {:?} is declared twice", persona.id),
                });
            }
            check_steps(&persona.steps)?;
            personas.push((persona.id, persona.steps));
        }
        Ok(Self { personas })
    }

    pub fn embedded() -> Result<Self, SetupError> {
        Self::parse(EMBEDDED_SETUP_TOML)
    }

    pub fn steps(&self, persona: SetupPersona) -> &[SetupStepDecl] {
        self.personas
            .iter()
            .find(|(id, _)| *id == persona)
            .map_or(&[], |(_, steps)| steps.as_slice())
    }

    /// Resolves every step of `persona` through `read`; a step is done only when its fact is met.
    pub fn resolve(
        &self,
        persona: SetupPersona,
        read: impl Fn(SetupFact) -> FactReading,
    ) -> Vec<ResolvedStep<'_>> {
        self.steps(persona)
            .iter()
            .map(|decl| ResolvedStep {
                decl,
                reading: read(decl.fact),
            })
            .collect()
    }
}

fn check_steps(steps: &[SetupStepDecl]) -> Result<(), SetupError> {
    if steps.is_empty() {
        return Err(SetupError::Invalid {
            detail: "a persona declares no steps".to_owned(),
        });
    }
    let mut seen = BTreeSet::new();
    for step in steps {
        let tokens = [&step.id, &step.title, &step.done, &step.todo];
        if tokens.iter().any(|value| value.trim().is_empty()) {
            return Err(SetupError::Invalid {
                detail: format!("step `{}` has an empty id or token", step.id),
            });
        }
        if !seen.insert(step.id.as_str()) {
            return Err(SetupError::Invalid {
                detail: format!("step `{}` is declared twice", step.id),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
schema = "grdr.interface.setup.v1"
[[persona]]
id = "organisation"
[[persona.step]]
id = "a"
fact = "device_inventory_reported"
title = "t"
done = "d"
todo = "o"
"#;

    #[test]
    fn embedded_file_parses_with_both_personas() {
        let lists = SetupLists::embedded().expect("embedded setup list");
        assert!(!lists.steps(SetupPersona::Organisation).is_empty());
        assert!(!lists.steps(SetupPersona::DeveloperDevice).is_empty());
    }

    #[test]
    fn no_step_is_done_when_no_fact_is_met() {
        let lists = SetupLists::embedded().expect("embedded setup list");
        for persona in [SetupPersona::Organisation, SetupPersona::DeveloperDevice] {
            let steps = lists.resolve(persona, |_| FactReading::Unmet);
            assert!(!steps.is_empty());
            assert!(steps.iter().all(|s| s.reading != FactReading::Met));
        }
    }

    #[test]
    fn a_step_follows_only_its_own_fact() {
        let lists = SetupLists::parse(MINIMAL).expect("minimal list");
        let met = lists.resolve(SetupPersona::Organisation, |fact| {
            if fact == SetupFact::DeviceInventoryReported {
                FactReading::Met
            } else {
                FactReading::Unmet
            }
        });
        assert_eq!(met.len(), 1);
        assert_eq!(met[0].reading, FactReading::Met);
        assert_eq!(met[0].detail_token(), "d");
    }

    #[test]
    fn an_unread_fact_shows_the_to_do_token() {
        let lists = SetupLists::parse(MINIMAL).expect("minimal list");
        let steps = lists.resolve(SetupPersona::Organisation, |_| FactReading::NotChecked);
        assert_eq!(steps[0].detail_token(), "o");
    }

    #[test]
    fn duplicate_ids_unknown_facts_and_wrong_schema_are_refused() {
        let dup = format!(
            "{MINIMAL}[[persona.step]]\nid = \"a\"\nfact = \"hook_canary_fired\"\ntitle = \"t\"\ndone = \"d\"\ntodo = \"o\"\n"
        );
        assert!(matches!(
            SetupLists::parse(&dup),
            Err(SetupError::Invalid { .. })
        ));
        let unknown = MINIMAL.replace("device_inventory_reported", "made_up");
        assert!(matches!(
            SetupLists::parse(&unknown),
            Err(SetupError::Malformed { .. })
        ));
        let schema = MINIMAL.replace("setup.v1", "setup.v9");
        assert!(matches!(
            SetupLists::parse(&schema),
            Err(SetupError::Invalid { .. })
        ));
    }

    #[test]
    fn a_step_shared_by_both_personas_means_the_same_thing_in_each() {
        let lists = SetupLists::embedded().expect("embedded setup list");
        for device in lists.steps(SetupPersona::DeveloperDevice) {
            if let Some(org) = lists
                .steps(SetupPersona::Organisation)
                .iter()
                .find(|s| s.id == device.id)
            {
                assert_eq!(org.fact, device.fact, "{}", device.id);
                assert_eq!(org.title, device.title, "{}", device.id);
                assert_eq!(org.done, device.done, "{}", device.id);
                assert_eq!(org.todo, device.todo, "{}", device.id);
            }
        }
    }

    #[test]
    fn step_ids_are_unique_within_each_persona() {
        let lists = SetupLists::embedded().expect("embedded setup list");
        for persona in [SetupPersona::Organisation, SetupPersona::DeveloperDevice] {
            let ids: BTreeSet<_> = lists.steps(persona).iter().map(|s| &s.id).collect();
            assert_eq!(ids.len(), lists.steps(persona).len());
        }
    }
}
