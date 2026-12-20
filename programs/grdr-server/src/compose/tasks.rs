// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::bff::Notice;
use crate::bff::config::Listeners;
use crate::federation::FederationState;
use crate::startup::RuntimeServices;
use crate::store::AppState;
use crate::targets::{Task, TaskStarter};

/// Starts the background tasks of the targets this process runs, each on its tier's runtime,
/// and hands back where to find the Operator bootstrap credential, if one is open.
pub(super) fn start(
    starter: &TaskStarter,
    state: &AppState,
    services: RuntimeServices,
    browser: &Listeners,
    federation: Option<&FederationState>,
) -> Option<Notice> {
    let notice = services.start(state, starter);
    if let Some(operator) = &browser.operator {
        starter.start(Task::OperatorBootstrap, || {
            operator.start_bootstrap_worker()
        });
        starter.start(Task::OperatorSessionExpiry, || {
            operator.start_expiry_worker()
        });
    }
    if let Some(console) = &browser.console {
        starter.start(Task::ConsoleSessionExpiry, || console.start_expiry_worker());
    }
    if let Some(federation) = federation {
        starter.start(Task::FederationPrune, || federation.start_prune_worker());
    }
    starter.start(Task::StorageSchemaMonitor, || {
        state.monitor_storage_schema()
    });
    notice
}
