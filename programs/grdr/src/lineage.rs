// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! D-31 / 23-24 process parent-chain and command-line agent lineage verification (`H-1`).

use std::process::ExitCode;

pub(crate) fn caller_in_agent_lineage() -> bool {
    match grdr_agents::lineage::caller_lineage_finding(crate::caller::is_script_interpreter) {
        Some(reason) => {
            eprintln!("GRDR-CLI-0006: caller treated as an agent: {reason}.");
            true
        }
        None => false,
    }
}

pub(crate) fn refuse_mutating_command_from_agent(command_label: &str) -> Option<ExitCode> {
    if caller_in_agent_lineage() {
        eprintln!("GRDR-CLI-0006: `{command_label}` refused from agent lineage (D-31 / 23-24).");
        return Some(
            crate::caller::Contract::load().map_or(ExitCode::FAILURE, |c| c.refused_exit()),
        );
    }
    None
}
