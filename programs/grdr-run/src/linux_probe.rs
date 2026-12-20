// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

use std::sync::LazyLock;

use crate::RunError;
use grdr_agents::AgentCatalogue;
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

static EMBEDDED_AGENT_CATALOGUE: LazyLock<Result<AgentCataloguePolicy, String>> =
    LazyLock::new(|| {
        AgentCatalogue::embedded()
            .map(|catalogue| AgentCataloguePolicy::from_catalogue(&catalogue))
            .map_err(|e| format!("{}: {}", e.code, e.message))
    });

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
    pub seccomp_denied_syscalls: Vec<String>,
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
    /// The policy of the catalogue built into this binary. A catalogue that fails to load is a
    /// plan error naming its code, never an empty catalogue that silently delegates nothing.
    pub fn embedded() -> Result<&'static Self, RunError> {
        EMBEDDED_AGENT_CATALOGUE
            .as_ref()
            .map_err(|e| RunError::InvalidPlan(format!("agent catalogue unavailable: {e}")))
    }

    #[must_use]
    pub fn from_catalogue(catalogue: &AgentCatalogue) -> Self {
        let entries = catalogue
            .agents()
            .iter()
            .map(|agent| CatalogueAgentEntry {
                id: agent.id.clone(),
                aliases: agent.aliases.clone(),
                catalogue_tier: agent.catalogue_tier.clone(),
                containment_default: agent.containment_default.clone(),
                hook_supported: agent.hook.supported,
            })
            .collect();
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
    let catalogue = SeccompCatalogue::embedded()
        .map_err(|err| RunError::InvalidPlan(format!("seccomp syscall list: {err}")))?;
    build_linux_plan(spec, snapshot, catalogue)
}

fn build_linux_plan(
    spec: &LinuxPlanSpec<'_>,
    snapshot: &LinuxProbeSnapshot,
    catalogue: &SeccompCatalogue,
) -> Result<LinuxContainmentPlan, RunError> {
    let mut rw_paths = vec![spec.workspace_root.to_string()];
    rw_paths.extend(spec.state_dirs.iter().cloned());

    let seccomp_available = !matches!(snapshot.profile.seccomp, SeccompKernelState::Unavailable);
    let seccomp_denied_syscalls: Vec<String> = if seccomp_available {
        catalogue.default_denied().map(str::to_string).collect()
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

#[cfg(test)]
mod tests {
    use super::*;

    fn plan_with(
        catalogue: &SeccompCatalogue,
        max_seccomp_rules: usize,
    ) -> Result<LinuxContainmentPlan, RunError> {
        build_linux_plan(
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
            catalogue,
        )
    }

    fn plan_with_limit(max_seccomp_rules: usize) -> Result<LinuxContainmentPlan, RunError> {
        let catalogue = SeccompCatalogue::embedded().expect("shipped list");
        plan_with(catalogue, max_seccomp_rules)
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

    #[test]
    fn a_custom_syscall_list_changes_the_denied_set_of_the_plan() {
        let custom = SeccompCatalogue::from_yaml(
            "format: grdr.seccomp-syscalls.v1\nsyscalls:\n  - name: reboot\n    x86_64: 169\n    aarch64: 142\n    action: eperm\n    default_denied: true\n  - name: ptrace\n    x86_64: 101\n    aarch64: 117\n    action: eperm\n    default_denied: false\n",
        )
        .expect("custom list");
        let shipped = plan_with_limit(0).expect("shipped plan");
        let custom_plan = plan_with(&custom, 0).expect("custom plan");
        assert_eq!(custom_plan.seccomp_denied_syscalls, vec!["reboot"]);
        assert_ne!(
            custom_plan.seccomp_denied_syscalls,
            shipped.seccomp_denied_syscalls
        );
        assert!(
            shipped
                .seccomp_denied_syscalls
                .iter()
                .any(|s| s == "ptrace")
        );
    }

    #[test]
    fn the_rule_limit_applies_to_a_custom_list() {
        let custom = SeccompCatalogue::from_yaml(
            "format: grdr.seccomp-syscalls.v1\nsyscalls:\n  - name: reboot\n    x86_64: 169\n    action: eperm\n    default_denied: true\n  - name: kexec_load\n    x86_64: 246\n    action: eperm\n    default_denied: true\n",
        )
        .expect("custom list");
        assert!(plan_with(&custom, 2).is_ok());
        assert!(matches!(
            plan_with(&custom, 1),
            Err(RunError::InvalidPlan(_))
        ));
    }
}
