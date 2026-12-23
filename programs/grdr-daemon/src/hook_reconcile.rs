// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Protects the agents a scan finds, under the organisation's `hook_install` setting. The engine
//! plans each hook from the files the scan captured; this module writes the plan, so the
//! privileged daemon never parses an agent's configuration (design 05, ARCH-004). With
//! `auto` it installs or repairs hooks, with `ask` and `report` it writes nothing. In a Protected
//! install an agent that has a managed-settings route gets its hook there, where a person cannot
//! remove it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use grdr_model::discovery_probe::{DiscoveryProbeSnapshot, ManagedHookRoute};
use grdr_model::hook_reconcile::{
    HookPlanOutcome, HookReconcileRequest, HookReconcileResult, HookTarget, ManagedHookFile,
    PlannedOp, WritePlace,
};
use grdr_model::{HookProtection, DiscoveredAgent, HookInstallMode, InstallProfile};
use grdr_peer_os::OsLocalFs;
use grdr_ports::{LocalFsPort, validate_safe_rel_path};
use grdr_wire::limits::embedded_limits;
use serde::Serialize;

use crate::inventory_probe::ProbeRoots;
use crate::state::{DaemonState, now_wall};
use crate::types::FleetEnrollment;

const ENGINE_CMD_HOOK_RECONCILE: &str = "hook_reconcile";
const HOOK_FAILURE_CODE: &str = "GRDR-DAEM-0030";
const OUTSIDE_PLAN: &str = "the engine planned a write the daemon did not ask for";

/// The engine call both a scan and a reconcile make: the command and its encoded request in, the
/// encoded answer out.
pub(crate) type AskEngine<'a> = dyn FnMut(&str, Vec<u8>) -> Result<Vec<u8>, String> + 'a;

/// What the last reconcile found, for `grdr status`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum HookStatus {
    #[default]
    NeverRun,
    Ran {
        at_unix_s: i64,
        mode: HookInstallMode,
        /// Agents whose hook this pass installed or repaired.
        installed: Vec<String>,
        /// Agents still without a working hook because the mode leaves them alone.
        unprotected: Vec<String>,
        /// Agents that were protected on the previous scan and no longer are.
        drifted: Vec<String>,
        failures: Vec<HookFailure>,
    },
}

impl HookStatus {
    /// What an unprivileged caller may see: which agents, never why they failed.
    pub(crate) fn without_reasons(&self) -> Self {
        match self {
            Self::Ran {
                at_unix_s,
                mode,
                installed,
                unprotected,
                drifted,
                failures,
            } => Self::Ran {
                at_unix_s: *at_unix_s,
                mode: *mode,
                installed: installed.clone(),
                unprotected: unprotected.clone(),
                drifted: drifted.clone(),
                failures: failures
                    .iter()
                    .map(|failure| HookFailure {
                        agent_id: failure.agent_id.clone(),
                        reason: String::new(),
                    })
                    .collect(),
            },
            Self::NeverRun => Self::NeverRun,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HookFailure {
    pub(crate) agent_id: String,
    pub(crate) reason: String,
}

/// What a reconcile asks of the scan that ran it.
#[derive(Debug, Default)]
pub(crate) struct Reconciled {
    /// A file changed, so the scan runs again to see the new state.
    pub(crate) wrote: bool,
    /// Agents protected through a managed-settings file, which the scan cannot read.
    pub(crate) managed_protected: BTreeSet<String>,
}

struct Inputs {
    mode: HookInstallMode,
    profile: InstallProfile,
    managed_routes: Vec<ManagedHookRoute>,
    agents: Vec<(String, HookProtection)>,
    previous: BTreeMap<String, HookProtection>,
    max_file_bytes: usize,
    max_frame_bytes: usize,
}

/// A reconcile pass over `agents`, which `snapshot` was captured for.
pub(crate) fn reconcile(
    state: &DaemonState,
    roots: &ProbeRoots,
    snapshot: &DiscoveryProbeSnapshot,
    agents: &[DiscoveredAgent],
    ask_engine: &mut AskEngine<'_>,
) -> Reconciled {
    let Some(inputs) = Inputs::read(state, agents) else {
        return Reconciled::default();
    };
    let drifted = inputs.drifted();
    let mut failures = Vec::new();
    let targets = inputs.targets(&mut failures);
    let allowed: BTreeSet<PathBuf> = targets
        .iter()
        .filter_map(|target| target.managed.as_ref())
        .map(|file| PathBuf::from(&file.path))
        .collect();
    let result = plan(&inputs, snapshot, targets, ask_engine).unwrap_or_else(|reason| {
        failures.push(HookFailure {
            agent_id: String::new(),
            reason,
        });
        HookReconcileResult::default()
    });
    let apply = inputs.mode.writes_hooks();
    let wrote = !result.ops.is_empty()
        && apply
        && match apply_ops(roots, &result.ops, &allowed) {
            Ok(()) => true,
            Err(reason) => {
                failures.push(HookFailure {
                    agent_id: String::new(),
                    reason,
                });
                false
            }
        };
    let mut installed = Vec::new();
    let mut unprotected = Vec::new();
    let mut managed_protected = BTreeSet::new();
    for outcome in &result.outcomes {
        match &outcome.outcome {
            HookPlanOutcome::Applied if wrote => {
                installed.push(outcome.agent_id.clone());
                if outcome.managed {
                    managed_protected.insert(outcome.agent_id.clone());
                }
            }
            HookPlanOutcome::Applied | HookPlanOutcome::WouldApply => {
                unprotected.push(outcome.agent_id.clone());
            }
            HookPlanOutcome::AlreadyInstalled if outcome.managed => {
                managed_protected.insert(outcome.agent_id.clone());
            }
            HookPlanOutcome::Refused { reason } => failures.push(HookFailure {
                agent_id: outcome.agent_id.clone(),
                reason: reason.clone(),
            }),
            HookPlanOutcome::AlreadyInstalled | HookPlanOutcome::NotCatalogued => {}
        }
    }
    report(state, &inputs, installed, unprotected, drifted, failures);
    Reconciled {
        wrote: wrote && !result.ops.is_empty(),
        managed_protected,
    }
}

impl Inputs {
    fn read(state: &DaemonState, agents: &[DiscoveredAgent]) -> Option<Self> {
        let limits = embedded_limits().ok()?;
        let guard = state.inner.lock().ok()?;
        let configured = guard.inventory.hook_install;
        let mode = configured.unwrap_or(match guard.fleet {
            FleetEnrollment::Unenrolled => HookInstallMode::Auto,
            FleetEnrollment::Enrolled => HookInstallMode::Report,
        });
        Some(Self {
            mode,
            profile: guard.install_profile,
            managed_routes: guard
                .inventory
                .catalogue
                .plan()
                .map(|plan| plan.managed_hooks.clone())
                .unwrap_or_default(),
            agents: agents
                .iter()
                .map(|agent| (agent.kind.clone(), agent.protection))
                .collect(),
            previous: guard
                .discovery
                .agents
                .iter()
                .map(|agent| (agent.kind.clone(), agent.protection))
                .collect(),
            max_file_bytes: limits.discovery.max_probe_total_bytes,
            max_frame_bytes: limits.max_frame_bytes,
        })
    }

    /// Agents that had a working hook on the previous scan and have none now.
    fn drifted(&self) -> Vec<String> {
        self.agents
            .iter()
            .filter(|(kind, now)| {
                *now != HookProtection::Protected
                    && *now != HookProtection::NoHookFormat
                    && self.previous.get(kind) == Some(&HookProtection::Protected)
            })
            .map(|(kind, _)| kind.clone())
            .collect()
    }

    /// Who to plan a hook for: an agent without a working hook, and in a Protected install every
    /// agent with a managed route, so a removed or edited managed file is put back.
    fn targets(&self, failures: &mut Vec<HookFailure>) -> Vec<HookTarget> {
        let mut targets = Vec::new();
        for (kind, protection) in &self.agents {
            let route = (self.profile == InstallProfile::Protected)
                .then(|| self.managed_routes.iter().find(|route| route.agent_id == *kind))
                .flatten();
            match route.map(|route| managed_file(route, self.max_file_bytes)) {
                Some(Ok(file)) => targets.push(HookTarget {
                    agent_id: kind.clone(),
                    managed: Some(file),
                }),
                Some(Err(reason)) => failures.push(HookFailure {
                    agent_id: kind.clone(),
                    reason,
                }),
                None if matches!(
                    protection,
                    HookProtection::NotProtected | HookProtection::NeedsRepair
                ) =>
                {
                    targets.push(HookTarget {
                        agent_id: kind.clone(),
                        managed: None,
                    });
                }
                None => {}
            }
        }
        targets
    }
}

fn plan(
    inputs: &Inputs,
    snapshot: &DiscoveryProbeSnapshot,
    targets: Vec<HookTarget>,
    ask_engine: &mut AskEngine<'_>,
) -> Result<HookReconcileResult, String> {
    if targets.is_empty() {
        return Ok(HookReconcileResult::default());
    }
    let request = HookReconcileRequest {
        profile: inputs.profile,
        snapshot: snapshot.clone(),
        targets,
        apply: inputs.mode.writes_hooks(),
    };
    let encoded = serde_json::to_vec(&request).map_err(|err| format!("encode the plan: {err}"))?;
    if encoded.len() > inputs.max_frame_bytes.saturating_sub(crate::catalogue_packs::FRAME_HEADROOM_BYTES) {
        return Err("the hook plan request exceeds the IPC frame limit".to_owned());
    }
    let reply = ask_engine(ENGINE_CMD_HOOK_RECONCILE, encoded)?;
    serde_json::from_slice(&reply).map_err(|_| "the engine sent an unreadable hook plan".to_owned())
}

/// The managed-settings file for a route and what it holds now.
fn managed_file(route: &ManagedHookRoute, max_bytes: usize) -> Result<ManagedHookFile, String> {
    let path = expand_env(&route.path)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute() && !has_parent_segment(path))
        .ok_or_else(|| "the managed-settings path cannot be resolved on this machine".to_owned())?;
    let bound = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let existing = match OsLocalFs.inspect_nofollow(&path)? {
        grdr_ports::RegularEntryKind::Missing => None,
        grdr_ports::RegularEntryKind::File => {
            Some(OsLocalFs.read_bounded_regular_string(&path, bound)?)
        }
        _ => return Err("the managed-settings path is not a regular file".to_owned()),
    };
    Ok(ManagedHookFile {
        path: path.to_string_lossy().into_owned(),
        existing,
    })
}

fn has_parent_segment(path: &Path) -> bool {
    path.components()
        .any(|part| matches!(part, std::path::Component::ParentDir))
}

/// Replaces each `%NAME%` with the environment variable; an unset variable or a stray `%` fails.
fn expand_env(template: &str) -> Option<String> {
    let mut parts = template.split('%');
    let mut out = String::from(parts.next()?);
    while let Some(name) = parts.next() {
        let rest = parts.next()?;
        let value = std::env::var(name)
            .ok()
            .filter(|value| !value.is_empty() && !value.chars().any(char::is_control))?;
        out.push_str(&value);
        out.push_str(rest);
    }
    Some(out)
}

fn apply_ops(
    roots: &ProbeRoots,
    ops: &[PlannedOp],
    allowed: &BTreeSet<PathBuf>,
) -> Result<(), String> {
    let os = OsLocalFs;
    for op in ops {
        match op {
            PlannedOp::Write {
                place,
                bytes,
                private,
                executable,
            } => {
                let path = resolve(roots, place, allowed)?;
                if let Some(parent) = path.parent() {
                    os.ensure_dir_nofollow(parent, *private)?;
                }
                if *executable {
                    os.atomic_write_executable_nofollow(&path, bytes)?;
                } else {
                    os.atomic_write_nofollow(&path, bytes, *private)?;
                }
            }
            PlannedOp::Remove { place } => {
                os.remove_regular_file_nofollow(&resolve(roots, place, allowed)?)?;
            }
        }
    }
    Ok(())
}

fn resolve(
    roots: &ProbeRoots,
    place: &WritePlace,
    allowed: &BTreeSet<PathBuf>,
) -> Result<PathBuf, String> {
    match place {
        WritePlace::Probe { root, rel_path } => {
            validate_safe_rel_path(rel_path, false, false, false)?;
            roots
                .dir(*root)
                .map(|dir| dir.join(rel_path))
                .ok_or_else(|| "the scan found no such root to write under".to_owned())
        }
        WritePlace::Absolute { path } => {
            let path = PathBuf::from(path);
            if allowed.contains(&path) {
                Ok(path)
            } else {
                Err(OUTSIDE_PLAN.to_owned())
            }
        }
    }
}

fn report(
    state: &DaemonState,
    inputs: &Inputs,
    installed: Vec<String>,
    unprotected: Vec<String>,
    drifted: Vec<String>,
    failures: Vec<HookFailure>,
) {
    for agent_id in &drifted {
        tracing::warn!("{HOOK_FAILURE_CODE}: the hook of agent `{agent_id}` is gone or out of date");
    }
    for failure in &failures {
        tracing::warn!(
            "{HOOK_FAILURE_CODE}: could not protect agent `{}`: {}",
            failure.agent_id,
            failure.reason
        );
    }
    if let Ok(mut guard) = state.inner.lock() {
        guard.inventory.hooks = HookStatus::Ran {
            at_unix_s: now_wall().as_second(),
            mode: inputs.mode,
            installed,
            unprotected,
            drifted,
            failures,
        };
    }
}

/// Sets `protection` on the agents whose hook sits in a managed-settings file.
pub(crate) fn mark_managed_protected(agents: &mut [DiscoveredAgent], kinds: &BTreeSet<String>) {
    for agent in agents.iter_mut().filter(|agent| kinds.contains(&agent.kind)) {
        agent.protection = HookProtection::Protected;
        agent.hook_installed = true;
    }
}

#[cfg(test)]
#[path = "hook_reconcile_tests.rs"]
mod tests;
