// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The composition root's view of the server's targets (design/20 section 1). The targets, their
//! tiers, paths and background tasks are declared in `contracts/architecture.toml`; a process
//! runs the ones `--target` selects, and in the `all` shape runs each tier on its own runtime.

mod declaration;
mod layer;
mod selection;
mod tasks;
mod tiers;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tier_isolation_tests;

pub(crate) use declaration::{ListenerRole, TargetTable, Task, Tier};
pub(crate) use layer::TargetLayers;
pub(crate) use selection::{Selection, TargetChoice};
pub(crate) use tasks::TaskStarter;
pub(crate) use tiers::{CODE_TIER_START, TierRuntimes};
