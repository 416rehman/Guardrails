// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

use std::sync::LazyLock;

use crate::RunError;
use grdr_sandbox_engine::seccomp_catalogue::SeccompCatalogue;
use serde::Serialize;

use grdr_sensor_linux::probe::{
    BpfLsmSupport, BtfSupport, CgroupMode, CiEnvironment, DEFAULT_TRAMPOLINE_CAP,
    ExtendedProbeSignals, FanotifySupport, HostProfile, HostTier, KernelSysctls, LandlockSupport,
    LockdownState, ProbeAttempt, RealLinuxSysProbe, RuntimeEnvironment, SeccompKernelState,
    UsernsSupport, probe_host_capabilities,
};
use grdr_sensor_linux::slot_broker::{
    IncumbentCatalogue, SlotBrokerInputs, SlotBrokerPlan, SlotRung, broker_linux_slots,
    broker_live_host_slots,
};

pub use crate::linux_runtime::{
    compute_linux_assurance_level, resolve_runtime_proxy_port,
    resolve_runtime_proxy_port_for_profile, validate_host_path_canonical,
};
use crate::planner::ContainmentStrategy;

const EMBEDDED_CATALOGUE_YAML: &str = include_str!("../../../packs/catalogue/catalogue.yaml");

static EMBEDDED_AGENT_CATALOGUE: LazyLock<AgentCataloguePolicy> =
    LazyLock::new(|| AgentCataloguePolicy::from_yaml_str(EMBEDDED_CATALOGUE_YAML));

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogueAgentEntry {
    pub id: String,
    pub aliases: Vec<String>,
    pub catalogue_tier: String,
    pub containment_default: String,
    pub hook_supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentCataloguePolicy {
    pub entries: Vec<CatalogueAgentEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxProbeSnapshot {
    pub profile: HostProfile,
    pub slot_plan: SlotBrokerPlan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxPlanSpec<'a> {
    pub strategy: ContainmentStrategy,
    pub workspace_root: &'a str,
    pub protected_paths: &'a [String],
    pub state_dirs: &'a [String],
    pub proxy_port: u16,
    pub default_memory_limit_bytes: u64,
    pub default_cgroup_pids_max: u32,
    pub max_seccomp_rules: usize,
    pub host_is_current_linux: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinuxContainmentPlan {
    pub strategy: ContainmentStrategy,
    pub landlock_rw_paths: Vec<String>,
    pub landlock_deny_paths: Vec<String>,
    pub seccomp_denied_syscalls: Vec<&'static str>,
    pub cgroup_memory_bytes: u64,
    pub cgroup_pids_max: u32,
    pub unshare_network_except_proxy: bool,
    pub host_tier: HostTier,
    pub primary_rung: SlotRung,
    pub landlock_abi: Option<u32>,
    pub enforcement_possible: bool,
    pub allowed_proxy_port: Option<u16>,
    pub bwrap_path: Option<String>,
}

impl AgentCataloguePolicy {
    #[must_use]
    pub fn embedded() -> &'static Self {
        &EMBEDDED_AGENT_CATALOGUE
    }

    #[must_use]
    pub fn from_yaml_str(raw: &str) -> Self {
        let mut entries = Vec::new();
        let mut current: Option<CatalogueAgentEntry> = None;
        let mut in_hook = false;

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(id_val) = trimmed.strip_prefix("- id:") {
                if let Some(prev) = current.take() {
                    entries.push(prev);
                }
                in_hook = false;
                let id = unquote_yaml(id_val);
                if !id.is_empty() {
                    current = Some(CatalogueAgentEntry {
                        id,
                        aliases: Vec::new(),
                        catalogue_tier: String::new(),
                        containment_default: String::new(),
                        hook_supported: false,
                    });
                }
                continue;
            }
            let Some(entry) = current.as_mut() else {
                continue;
            };
            if trimmed == "hook:" {
                in_hook = true;
                continue;
            }
            if line.starts_with("    ") && !line.starts_with("      ") {
                in_hook = false;
            }
            if let Some(raw_aliases) = trimmed.strip_prefix("aliases:") {
                entry.aliases = parse_inline_yaml_list(raw_aliases);
            } else if let Some(raw_tier) = trimmed.strip_prefix("catalogue_tier:") {
                entry.catalogue_tier = unquote_yaml(raw_tier);
            } else if let Some(raw_default) = trimmed.strip_prefix("containment_default:") {
                entry.containment_default = unquote_yaml(raw_default);
            } else if in_hook && let Some(raw_sup) = trimmed.strip_prefix("supported:") {
                entry.hook_supported = unquote_yaml(raw_sup).eq_ignore_ascii_case("true");
            }
        }
        if let Some(last) = current {
            entries.push(last);
        }
        Self { entries }
    }

    #[must_use]
    pub fn lookup(&self, agent_name: &str) -> Option<&CatalogueAgentEntry> {
        let needle = agent_name.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return None;
        }
        self.entries.iter().find(|entry| {
            entry.id.eq_ignore_ascii_case(&needle)
                || entry
                    .aliases
                    .iter()
                    .any(|alias| alias.eq_ignore_ascii_case(&needle))
        })
    }

    #[must_use]
    pub fn supports_delegation(&self, agent_name: &str, agent_has_native_sandbox: bool) -> bool {
        agent_has_native_sandbox
            && self.lookup(agent_name).is_some_and(|entry| {
                entry.catalogue_tier.eq_ignore_ascii_case("A")
                    && entry.containment_default.eq_ignore_ascii_case("guided")
                    && entry.hook_supported
            })
    }
}

impl LinuxProbeSnapshot {
    fn embedded_trampoline_budget() -> (u16, u16, u16) {
        match grdr_wire::limits::embedded_limits() {
            Ok(lim) => {
                let mixed = (lim.trampoline_slots_enforce >> 1).max(1);
                (lim.trampoline_cap, lim.trampoline_slots_enforce, mixed)
            }
            Err(_) => (DEFAULT_TRAMPOLINE_CAP, 0, 0),
        }
    }

    #[must_use]
    pub fn from_host_profile(profile: HostProfile) -> Self {
        let (default_cap, enforce_slots, mixed_slots) = Self::embedded_trampoline_budget();
        let cap = if profile.extended.trampoline_budget.cap > 0 {
            profile.extended.trampoline_budget.cap
        } else {
            default_cap
        };
        let used = profile.extended.trampoline_budget.used;
        let slot_plan = broker_linux_slots(
            &SlotBrokerInputs {
                host: profile.clone(),
                active_bpf_progs: Vec::new(),
                active_proc_comms: Vec::new(),
                bpffs_pins: Vec::new(),
                trampoline_slots_used: used,
                trampoline_cap: cap,
                trampoline_slots_enforce: enforce_slots,
                trampoline_slots_mixed: mixed_slots,
            },
            &IncumbentCatalogue::empty(),
        );
        Self { profile, slot_plan }
    }

    #[must_use]
    pub fn live() -> Self {
        let profile = probe_host_capabilities(&RealLinuxSysProbe, &[]);
        let (cap, enforce_slots, mixed_slots) = Self::embedded_trampoline_budget();
        let slot_plan = broker_live_host_slots(
            &IncumbentCatalogue::empty(),
            cap,
            enforce_slots,
            mixed_slots,
        );
        Self { profile, slot_plan }
    }

    #[must_use]
    pub fn offline_baseline() -> Self {
        let profile = HostProfile {
            active_lsms: vec!["capability".into(), "landlock".into()],
            bpf_lsm: BpfLsmSupport::AbsentFromLsm,
            bpf_lsm_load_probe: ProbeAttempt::Skipped,
            lockdown: LockdownState::None,
            btf: BtfSupport::Present { size_bytes: 1_024 },
            landlock: LandlockSupport::Supported { abi: 4 },
            fanotify: FanotifySupport::ContentPerm,
            cgroup: CgroupMode::UnifiedV2,
            seccomp: SeccompKernelState::Filter,
            sysctls: KernelSysctls::default(),
            runtime: RuntimeEnvironment::BareMetalOrVm,
            ci: CiEnvironment::None,
            tier: HostTier::T3DegradedObserve,
            extended: ExtendedProbeSignals {
                userns: UsernsSupport::Available {
                    bwrap_path: Some("/usr/bin/bwrap".into()),
                    net_bridge_path: None,
                    live_unshare_ok: true,
                },
                ..ExtendedProbeSignals::default()
            },
        };
        let _ = DEFAULT_TRAMPOLINE_CAP;
        Self::from_host_profile(profile)
    }

    #[must_use]
    pub fn detect(host_is_current_linux: bool) -> Self {
        if host_is_current_linux && cfg!(target_os = "linux") {
            Self::live()
        } else {
            Self::offline_baseline()
        }
    }
}

/// A seccomp list that cannot be read is an error, never an empty denylist.
pub fn build_linux_plan_with_snapshot(
    spec: &LinuxPlanSpec<'_>,
    snapshot: &LinuxProbeSnapshot,
) -> Result<LinuxContainmentPlan, RunError> {
    let mut rw_paths = vec![spec.workspace_root.to_string()];
    rw_paths.extend(spec.state_dirs.iter().cloned());

    let seccomp_available = !matches!(snapshot.profile.seccomp, SeccompKernelState::Unavailable);
    let seccomp_denied_syscalls: Vec<&'static str> = if seccomp_available {
        SeccompCatalogue::embedded()
            .map_err(|err| RunError::InvalidPlan(format!("seccomp syscall list: {err}")))?
            .default_denied()
            .collect()
    } else {
        Vec::new()
    };
    if spec.max_seccomp_rules > 0 && seccomp_denied_syscalls.len() > spec.max_seccomp_rules {
        return Err(RunError::InvalidPlan(format!(
            "the seccomp denylist has {} syscalls and the limit is {}; raise the limit rather than drop denials",
            seccomp_denied_syscalls.len(),
            spec.max_seccomp_rules
        )));
    }

    let landlock_abi = match snapshot.profile.landlock {
        LandlockSupport::Supported { abi } if abi > 0 => Some(abi),
        _ => None,
    };
    let bwrap_path = match &snapshot.profile.extended.userns {
        UsernsSupport::Available { bwrap_path, .. }
        | UsernsSupport::Restricted { bwrap_path, .. } => bwrap_path.clone(),
        UsernsSupport::Unavailable => None,
    };
    let enforcement_possible = snapshot.slot_plan.enforcement_possible
        || landlock_abi.is_some()
        || (seccomp_available && !seccomp_denied_syscalls.is_empty());

    Ok(LinuxContainmentPlan {
        strategy: spec.strategy,
        landlock_rw_paths: rw_paths,
        landlock_deny_paths: spec.protected_paths.to_vec(),
        seccomp_denied_syscalls,
        cgroup_memory_bytes: spec.default_memory_limit_bytes,
        cgroup_pids_max: spec.default_cgroup_pids_max,
        unshare_network_except_proxy: spec.strategy != ContainmentStrategy::RequestOnly,
        host_tier: snapshot.slot_plan.selected_tier,
        primary_rung: snapshot.slot_plan.primary_rung,
        landlock_abi,
        enforcement_possible,
        allowed_proxy_port: (spec.proxy_port > 0).then_some(spec.proxy_port),
        bwrap_path,
    })
}

fn parse_inline_yaml_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or("");
    inner
        .split(',')
        .map(unquote_yaml)
        .filter(|item| !item.is_empty())
        .collect()
}

fn unquote_yaml(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        return s
            .get(1..s.len().saturating_sub(1))
            .unwrap_or("")
            .trim()
            .to_string();
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan_with_limit(max_seccomp_rules: usize) -> Result<LinuxContainmentPlan, RunError> {
        build_linux_plan_with_snapshot(
            &LinuxPlanSpec {
                strategy: ContainmentStrategy::RequestOnly,
                workspace_root: "/work",
                protected_paths: &[],
                state_dirs: &[],
                proxy_port: 0,
                default_memory_limit_bytes: 0,
                default_cgroup_pids_max: 0,
                max_seccomp_rules,
                host_is_current_linux: false,
            },
            &LinuxProbeSnapshot::offline_baseline(),
        )
    }

    #[test]
    fn a_denylist_longer_than_the_rule_limit_is_an_error_not_a_shorter_list() {
        let full = plan_with_limit(0).expect("no limit");
        let count = full.seccomp_denied_syscalls.len();
        assert!(count > 1);
        assert!(plan_with_limit(count).is_ok());
        assert!(matches!(
            plan_with_limit(count.saturating_sub(1)),
            Err(RunError::InvalidPlan(_))
        ));
    }
}
