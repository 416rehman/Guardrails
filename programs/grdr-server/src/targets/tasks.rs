// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use super::declaration::Task;
use super::selection::Selection;
use super::tiers::TierRuntimes;

/// Starts a background task only in a process that runs the target owning it, on the runtime
/// of that target's tier when the process holds every tier.
#[derive(Clone)]
pub(crate) struct TaskStarter {
    selection: Arc<Selection>,
    tiers: Option<Arc<TierRuntimes>>,
}

impl TaskStarter {
    pub(crate) fn new(selection: Arc<Selection>, tiers: Option<Arc<TierRuntimes>>) -> Self {
        Self { selection, tiers }
    }

    /// Calls `spawn`, which starts the task with `tokio::spawn`, when this process runs `task`.
    pub(crate) fn start<R>(&self, task: Task, spawn: impl FnOnce() -> R) -> Option<R> {
        if !self.selection.runs_task(task) {
            return None;
        }
        let _on_tier = self
            .selection
            .task_tier(task)
            .zip(self.tiers.as_deref())
            .and_then(|(tier, tiers)| tiers.enter(tier));
        Some(spawn())
    }
}
