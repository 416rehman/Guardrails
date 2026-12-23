// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::sync::Arc;

use grdr_model::CodedError;

use super::declaration::{ListenerRole, TargetDecl, TargetTable, Task, Tier};

pub(crate) const CODE_TARGET_UNKNOWN: &str = "GRDR-BOOT-0005";
const ALL: &str = "all";

/// The `--target` flag: every target of the process shape, or one named target.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum TargetChoice {
    #[default]
    All,
    Named(String),
}

/// What one server process runs: the targets chosen at start, resolved against the declared
/// table. Everything the process starts (listeners, background tasks, tier runtimes) asks it.
#[derive(Clone, Debug)]
pub(crate) struct Selection {
    table: Arc<TargetTable>,
    running: BTreeSet<String>,
    shape: Shape,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// One process runs every target, each tier on its own runtime.
    Combined,
    /// The process runs one target and the rest run in other processes.
    Single,
}

impl TargetChoice {
    /// A clap value parser: names the declared targets when the value is none of them.
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        if value == ALL {
            return Ok(Self::All);
        }
        let table = TargetTable::embedded().map_err(|err| err.message)?;
        if table.find(value).is_some() {
            return Ok(Self::Named(value.to_owned()));
        }
        let names: Vec<&str> = std::iter::once(ALL)
            .chain(table.targets().iter().map(|target| target.name.as_str()))
            .collect();
        Err(format!(
            "unknown target `{value}`; choose one of {}",
            names.join(", ")
        ))
    }
}

impl Selection {
    /// `configured_optional` names the optional targets the operator configured, which `all`
    /// then includes.
    pub(crate) fn resolve(
        choice: &TargetChoice,
        configured_optional: &[&str],
    ) -> Result<Self, CodedError> {
        let table = Arc::new(TargetTable::embedded()?);
        match choice {
            TargetChoice::All => {
                let running = table
                    .targets()
                    .iter()
                    .filter(|target| {
                        !target.optional || configured_optional.contains(&target.name.as_str())
                    })
                    .map(|target| target.name.clone())
                    .collect();
                Ok(Self {
                    table,
                    running,
                    shape: Shape::Combined,
                })
            }
            TargetChoice::Named(name) => {
                if table.find(name).is_none() {
                    return Err(CodedError::new(
                        CODE_TARGET_UNKNOWN,
                        format!("The server target `{name}` is not declared."),
                        "Choose a target from contracts/architecture.toml, or `all`.",
                    ));
                }
                Ok(Self {
                    table,
                    running: BTreeSet::from([name.clone()]),
                    shape: Shape::Single,
                })
            }
        }
    }

    pub(crate) fn table(&self) -> &TargetTable {
        &self.table
    }

    pub(crate) fn runs(&self, target: &TargetDecl) -> bool {
        self.running.contains(&target.name)
    }

    pub(crate) fn runs_listener(&self, role: ListenerRole) -> bool {
        self.running_targets().any(|target| target.listener == role)
    }

    pub(crate) fn runs_task(&self, task: Task) -> bool {
        self.table
            .task_owner(task)
            .is_some_and(|owner| self.runs(owner))
    }

    /// The tier a task runs on, when the process isolates tiers.
    pub(crate) fn task_tier(&self, task: Task) -> Option<Tier> {
        self.isolates_tiers()
            .then(|| self.table.task_owner(task).map(|owner| owner.tier))
            .flatten()
    }

    /// The names of the targets this process runs, for the start-up log.
    pub(crate) fn describe(&self) -> String {
        self.running.iter().cloned().collect::<Vec<_>>().join(",")
    }

    /// True when the process holds every tier, so each needs its own runtime.
    pub(crate) fn isolates_tiers(&self) -> bool {
        self.shape == Shape::Combined
    }

    /// True when the process runs the router and nothing that needs the server store.
    pub(crate) fn router_only(&self) -> bool {
        self.running_targets()
            .all(|target| target.listener == ListenerRole::Router)
    }

    fn running_targets(&self) -> impl Iterator<Item = &TargetDecl> {
        self.table
            .targets()
            .iter()
            .filter(|target| self.runs(target))
    }
}
