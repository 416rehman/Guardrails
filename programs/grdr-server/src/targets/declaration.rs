// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use grdr_model::CodedError;
use serde::Deserialize;

pub(crate) const CODE_TARGET_TABLE: &str = "GRDR-BOOT-0004";

const ARCHITECTURE: &str = include_str!("../../../../contracts/architecture.toml");

/// The server's latency classes (design/20 section 1): tier 0 decides, tier 1 moves data and
/// control state, tier 2 serves people.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "u8")]
pub(crate) enum Tier {
    Zero,
    One,
    Two,
}

/// The listener a target's `paths` are served on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ListenerRole {
    Api,
    Operator,
    Router,
    None,
}

/// A background task of the server process. Each belongs to exactly one target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Task {
    Pollers,
    GitopsSweep,
    StorageSchemaMonitor,
    OutboxDelivery,
    OperatorBootstrap,
    OperatorSessionExpiry,
    OperatorCeilingSync,
    OperatorApplyReaper,
    SupportRetention,
    SilentDeviceSweep,
    ServerCertificateGate,
    ConsoleSessionExpiry,
    FederationPrune,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TargetDecl {
    pub(crate) name: String,
    pub(crate) tier: Tier,
    pub(crate) listener: ListenerRole,
    pub(crate) paths: Vec<String>,
    pub(crate) tasks: Vec<Task>,
    /// Part of `all` only when the operator configured it.
    #[serde(default)]
    pub(crate) optional: bool,
}

#[derive(Clone, Debug, Deserialize)]
struct ArchitectureFile {
    server_target: Vec<TargetDecl>,
}

/// Every declared target, validated: the one place the process shapes of design/20 are written.
#[derive(Clone, Debug)]
pub(crate) struct TargetTable {
    targets: Vec<TargetDecl>,
}

impl Task {
    pub(crate) const ALL: [Task; 13] = [
        Task::Pollers,
        Task::GitopsSweep,
        Task::StorageSchemaMonitor,
        Task::OutboxDelivery,
        Task::OperatorBootstrap,
        Task::OperatorSessionExpiry,
        Task::OperatorCeilingSync,
        Task::OperatorApplyReaper,
        Task::SupportRetention,
        Task::SilentDeviceSweep,
        Task::ServerCertificateGate,
        Task::ConsoleSessionExpiry,
        Task::FederationPrune,
    ];
}

impl TryFrom<u8> for Tier {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Zero),
            1 => Ok(Self::One),
            2 => Ok(Self::Two),
            other => Err(format!("tier {other} does not exist; tiers are 0, 1 and 2")),
        }
    }
}

impl Tier {
    pub(crate) fn index(self) -> usize {
        match self {
            Self::Zero => 0,
            Self::One => 1,
            Self::Two => 2,
        }
    }
}

impl TargetDecl {
    /// The length of the longest declared path entry that matches `path`. Entries ending with
    /// `/` or `.` match by prefix; all other entries require an exact match.
    fn claim_len(&self, path: &str) -> Option<usize> {
        self.paths
            .iter()
            .filter(|entry| {
                if entry.ends_with('/') || entry.ends_with('.') {
                    path.starts_with(entry.as_str())
                } else {
                    path == entry.as_str()
                }
            })
            .map(String::len)
            .max()
    }
}

impl TargetTable {
    pub(crate) fn embedded() -> Result<Self, CodedError> {
        Self::from_toml(ARCHITECTURE)
    }

    pub(crate) fn from_toml(text: &str) -> Result<Self, CodedError> {
        let file: ArchitectureFile =
            toml::from_str(text).map_err(|err| invalid(err.to_string()))?;
        let table = Self {
            targets: file.server_target,
        };
        table.validate()?;
        Ok(table)
    }

    pub(crate) fn targets(&self) -> &[TargetDecl] {
        &self.targets
    }

    pub(crate) fn find(&self, name: &str) -> Option<&TargetDecl> {
        self.targets.iter().find(|target| target.name == name)
    }

    /// The target that serves `path` on `listener`: the longest path prefix claimed on it.
    pub(crate) fn owner_of(&self, listener: ListenerRole, path: &str) -> Option<&TargetDecl> {
        self.targets
            .iter()
            .filter(|target| target.listener == listener)
            .filter_map(|target| target.claim_len(path).map(|len| (len, target)))
            .max_by_key(|(len, _)| *len)
            .map(|(_, target)| target)
    }

    pub(crate) fn task_owner(&self, task: Task) -> Option<&TargetDecl> {
        self.targets
            .iter()
            .find(|target| target.tasks.contains(&task))
    }

    fn validate(&self) -> Result<(), CodedError> {
        let mut names = BTreeSet::new();
        let mut prefixes = BTreeSet::new();
        for target in &self.targets {
            if target.name.is_empty() || target.name == "all" || !names.insert(target.name.as_str())
            {
                return Err(invalid(format!(
                    "target name `{}` is empty, reserved or declared twice",
                    target.name
                )));
            }
            let serves = target.listener != ListenerRole::None;
            if serves == target.paths.is_empty() {
                return Err(invalid(format!(
                    "target `{}` must list paths exactly when it has a listener",
                    target.name
                )));
            }
            if !serves && target.tasks.is_empty() {
                return Err(invalid(format!(
                    "target `{}` serves nothing and owns no task",
                    target.name
                )));
            }
            for path in &target.paths {
                if !path.starts_with('/') || !prefixes.insert((target.listener as u8, path)) {
                    return Err(invalid(format!(
                        "path `{path}` of target `{}` is not absolute or is claimed twice on its listener",
                        target.name
                    )));
                }
            }
        }
        for task in Task::ALL {
            let owners = self
                .targets
                .iter()
                .filter(|target| target.tasks.contains(&task))
                .count();
            if owners != 1 {
                return Err(invalid(format!(
                    "task {task:?} has {owners} owners; every task belongs to exactly one target"
                )));
            }
        }
        Ok(())
    }
}

fn invalid(detail: String) -> CodedError {
    CodedError::new(
        CODE_TARGET_TABLE,
        format!("The server target declarations are invalid: {detail}."),
        "Fix the `server_target` entries of contracts/architecture.toml.",
    )
}
