// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Who started this command, and what that caller may run. The command table and the exit codes
//! come from `contracts/interface/cli.toml` (through its generated JSON), so refusing an agent
//! is one lookup, not a check inside each command.

use std::process::ExitCode;
use std::sync::OnceLock;

use serde::Deserialize;

const CLI_CONTRACT: &str = include_str!("../../../contracts/interface/generated/cli-contract.json");
const EXIT_REFUSED: &str = "refused";
/// Behind the `test-caller-override` feature: lets tests fix the caller, because a test run
/// started by an agent has an agent above it that no test can remove. A build without the feature
/// does not read it.
#[cfg(feature = "test-caller-override")]
pub const TEST_CALLER_ENV: &str = "GRDR_TEST_CALLER";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    Person,
    Agent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Read,
    Propose,
    Mutate,
}

/// What the caller's kind and the command's effect decide together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Run,
    ProposeOnly,
    Refuse,
}

#[derive(Debug, Deserialize)]
struct ContractCommand {
    name: String,
    effect: Effect,
    #[serde(default)]
    read_verbs: Vec<String>,
    #[serde(default)]
    propose_verbs: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ContractExit {
    code: u8,
    name: String,
}

#[derive(Debug, Deserialize)]
pub struct Contract {
    exit_codes: Vec<ContractExit>,
    commands: Vec<ContractCommand>,
    #[serde(default)]
    interpreters: Vec<String>,
}

impl Contract {
    pub fn load() -> Result<Self, serde_json::Error> {
        serde_json::from_str(CLI_CONTRACT)
    }

    /// A command the table does not list is treated as one that changes state.
    pub fn effect_of(&self, command: &str, verb: Option<&str>) -> Effect {
        let Some(row) = self.commands.iter().find(|c| c.name == command) else {
            return Effect::Mutate;
        };
        match verb {
            Some(v) if row.read_verbs.iter().any(|r| r == v) => Effect::Read,
            Some(v) if row.propose_verbs.iter().any(|p| p == v) => Effect::Propose,
            _ => row.effect,
        }
    }

    #[cfg(test)]
    pub fn has_command(&self, command: &str) -> bool {
        self.commands.iter().any(|c| c.name == command)
    }

    pub fn refused_exit(&self) -> ExitCode {
        self.exit(EXIT_REFUSED)
    }

    pub fn exit(&self, name: &str) -> ExitCode {
        self.exit_codes
            .iter()
            .find(|e| e.name == name)
            .map_or(ExitCode::FAILURE, |e| ExitCode::from(e.code))
    }
}

/// True for a program that runs scripts, by lower-cased file stem without a version: the list in
/// `cli.toml` is the only source, and the lineage rule uses it to look at the script's name.
pub fn is_script_interpreter(stem_lower: &str) -> bool {
    static INTERPRETERS: OnceLock<Vec<String>> = OnceLock::new();
    INTERPRETERS
        .get_or_init(|| {
            Contract::load()
                .map(|contract| contract.interpreters)
                .unwrap_or_default()
        })
        .iter()
        .any(|interpreter| interpreter == stem_lower)
}

pub fn gate(effect: Effect, caller: &Caller) -> Gate {
    match (caller, effect) {
        (Caller::Person, _) | (Caller::Agent, Effect::Read) => Gate::Run,
        (Caller::Agent, Effect::Propose) => Gate::ProposeOnly,
        (Caller::Agent, Effect::Mutate) => Gate::Refuse,
    }
}

/// Who started this process, by the one agent-lineage rule (`lineage.rs`): an agent, an
/// unidentifiable process, an unreadable command line or a tree that stopped early above this
/// process all count as an agent.
///
/// This is a request control, not an enforcement point: a caller that detaches from its parent
/// (`setsid`, a double fork, `systemd-run`, a terminal multiplexer, a scheduled task, and on
/// Windows `explorer` or `ShellExecute` reparenting) is not seen.
pub fn detect_caller() -> Caller {
    #[cfg(feature = "test-caller-override")]
    if let Ok(forced) = std::env::var(TEST_CALLER_ENV) {
        return match forced.as_str() {
            "person" => Caller::Person,
            _ => Caller::Agent,
        };
    }
    if crate::lineage::caller_in_agent_lineage() {
        Caller::Agent
    } else {
        Caller::Person
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gate_runs_reads_proposes_for_propose_and_refuses_mutations_from_agents() {
        let agent = Caller::Agent;
        assert_eq!(gate(Effect::Read, &agent), Gate::Run);
        assert_eq!(gate(Effect::Propose, &agent), Gate::ProposeOnly);
        assert_eq!(gate(Effect::Mutate, &agent), Gate::Refuse);
        for effect in [Effect::Read, Effect::Propose, Effect::Mutate] {
            assert_eq!(gate(effect, &Caller::Person), Gate::Run);
        }
    }

    #[test]
    fn the_contract_marks_policy_apply_as_propose_and_unknown_commands_as_mutating() {
        let contract = Contract::load().unwrap();
        assert_eq!(contract.effect_of("policy", Some("apply")), Effect::Propose);
        for verb in [
            "status", "list", "check", "test", "replay", "diff", "explain",
        ] {
            assert_eq!(
                contract.effect_of("policy", Some(verb)),
                Effect::Read,
                "{verb}"
            );
        }
        for verb in ["set-mode", "undo", "fmt", "pull", "init"] {
            assert_eq!(
                contract.effect_of("policy", Some(verb)),
                Effect::Mutate,
                "{verb}"
            );
        }
        assert_eq!(
            contract.effect_of("exceptions", Some("request")),
            Effect::Propose
        );
        assert_eq!(contract.effect_of("scan", None), Effect::Read);
        assert_eq!(contract.effect_of("join", None), Effect::Mutate);
        assert_eq!(contract.effect_of("not-a-command", None), Effect::Mutate);
    }

    #[test]
    fn the_interpreter_list_comes_from_the_contract() {
        for stem in ["node", "python", "java"] {
            assert!(is_script_interpreter(stem), "{stem}");
        }
        for stem in ["bash", "grdr", "claude"] {
            assert!(!is_script_interpreter(stem), "{stem}");
        }
    }
}
