// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Picks the agent a command acts on when `--agent` is not given: the one agent found on this
//! host, or an error that lists the candidates.

use std::process::ExitCode;

use grdr_agents::{HookTargetKind, discover_local_agents};
use grdr_model::UNATTRIBUTED_AGENT;

use crate::check;

const CODE_NO_AGENT: &str = "GRDR-CLI-0007";
const CODE_AMBIGUOUS_AGENT: &str = "GRDR-CLI-0008";
const DISCOVERY_HOOK_COMMAND: &str = "grdr-hook";

/// Which discovered agents a command can act on, and what happens when none is found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AgentScope {
    /// Agents Guardrails can install hooks into. Finding none is an error.
    HookTargets,
    /// Every agent found on the host. Finding none leaves the action unattributed.
    Discovered,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct AgentCandidate {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AgentChoice {
    Chosen(String),
    NoneFound,
    Ambiguous(Vec<AgentCandidate>),
}

pub(crate) fn choose_agent(mut candidates: Vec<AgentCandidate>) -> AgentChoice {
    candidates.sort();
    candidates.dedup_by(|a, b| a.id == b.id);
    match candidates.as_slice() {
        [] => AgentChoice::NoneFound,
        [only] => AgentChoice::Chosen(only.id.clone()),
        _ => AgentChoice::Ambiguous(candidates),
    }
}

/// The agent named by `--agent`, or the only one found on this host.
pub(crate) fn resolve_agent(explicit: Option<&str>, scope: AgentScope) -> Result<String, ExitCode> {
    resolve_agent_with(explicit, scope, || discovered_candidates(scope))
}

fn resolve_agent_with(
    explicit: Option<&str>,
    scope: AgentScope,
    discover: impl FnOnce() -> Vec<AgentCandidate>,
) -> Result<String, ExitCode> {
    if let Some(agent) = explicit {
        let trimmed = agent.trim();
        if trimmed.is_empty() {
            eprintln!("{CODE_NO_AGENT}: --agent cannot be empty. Pass a valid agent id.");
            return Err(ExitCode::from(2));
        }
        return Ok(trimmed.to_owned());
    }
    match choose_agent(discover()) {
        AgentChoice::Chosen(id) => Ok(id),
        AgentChoice::NoneFound if scope == AgentScope::Discovered => {
            Ok(UNATTRIBUTED_AGENT.to_owned())
        }
        AgentChoice::NoneFound => {
            eprintln!("{CODE_NO_AGENT}: no agent found on this host. Name one with --agent <id>.");
            Err(ExitCode::from(2))
        }
        AgentChoice::Ambiguous(candidates) => {
            eprintln!(
                "{CODE_AMBIGUOUS_AGENT}: more than one agent found. Pass --agent with one of:"
            );
            for candidate in candidates {
                eprintln!("  {} ({})", candidate.id, candidate.name);
            }
            Err(ExitCode::from(2))
        }
    }
}

fn discovered_candidates(scope: AgentScope) -> Vec<AgentCandidate> {
    let profile = check::wire_to_install_profile(check::active_default_profile());
    discover_local_agents(profile, DISCOVERY_HOOK_COMMAND, &grdr_peer_os::OsLocalFs)
        .agents
        .into_iter()
        .filter(|agent| match scope {
            AgentScope::Discovered => true,
            AgentScope::HookTargets => HookTargetKind::from_name(&agent.kind).is_ok(),
        })
        .map(|agent| AgentCandidate {
            id: agent.kind,
            name: agent.name,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(id: &str, name: &str) -> AgentCandidate {
        AgentCandidate {
            id: id.to_owned(),
            name: name.to_owned(),
        }
    }

    #[test]
    fn the_only_agent_found_is_chosen() {
        assert_eq!(
            choose_agent(vec![candidate("acme-agent", "Acme Agent")]),
            AgentChoice::Chosen("acme-agent".to_owned())
        );
    }

    #[test]
    fn the_same_agent_found_twice_is_still_one_agent() {
        let twice = vec![
            candidate("acme-agent", "Acme Agent"),
            candidate("acme-agent", "Acme Agent"),
        ];
        assert_eq!(
            choose_agent(twice),
            AgentChoice::Chosen("acme-agent".to_owned())
        );
    }

    #[test]
    fn two_agents_are_listed_in_id_order() {
        let found = vec![
            candidate("zed", "Zed"),
            candidate("acme-agent", "Acme Agent"),
        ];
        assert_eq!(
            choose_agent(found),
            AgentChoice::Ambiguous(vec![
                candidate("acme-agent", "Acme Agent"),
                candidate("zed", "Zed"),
            ])
        );
    }

    #[test]
    fn no_agent_found_is_reported() {
        assert_eq!(choose_agent(Vec::new()), AgentChoice::NoneFound);
    }

    #[test]
    fn an_explicit_agent_skips_discovery() {
        let discovered = std::cell::Cell::new(false);
        let resolved = resolve_agent_with(Some("custom-bot"), AgentScope::HookTargets, || {
            discovered.set(true);
            Vec::new()
        });
        assert_eq!(resolved.ok().as_deref(), Some("custom-bot"));
        assert!(!discovered.get());
        assert!(resolve_agent_with(Some(""), AgentScope::Discovered, Vec::new).is_err());
        assert!(resolve_agent_with(Some("   "), AgentScope::HookTargets, Vec::new).is_err());
    }

    #[test]
    fn a_hook_command_with_no_candidate_is_a_usage_error() {
        assert!(resolve_agent_with(None, AgentScope::HookTargets, Vec::new).is_err());
    }

    #[test]
    fn an_action_with_no_candidate_is_left_unattributed() {
        let resolved = resolve_agent_with(None, AgentScope::Discovered, Vec::new);
        assert_eq!(resolved.ok().as_deref(), Some(UNATTRIBUTED_AGENT));
    }

    #[test]
    fn a_missing_agent_with_two_candidates_is_a_usage_error() {
        let found = || vec![candidate("a-one", "A"), candidate("b-two", "B")];
        assert!(resolve_agent_with(None, AgentScope::Discovered, found).is_err());
    }

    #[test]
    fn a_missing_agent_with_one_candidate_picks_it() {
        let found = || vec![candidate("a-one", "A")];
        assert_eq!(
            resolve_agent_with(None, AgentScope::HookTargets, found)
                .ok()
                .as_deref(),
            Some("a-one")
        );
    }
}
