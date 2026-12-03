// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use serde::{Deserialize, Serialize};

pub const DEFAULT_TRAMPOLINE_CAP: u16 = 36;
pub const TRAMPOLINE_CAP_PRE_7_3: u16 = 38;
pub const TRAMPOLINE_CAP_AARCH64_7_3: u16 = 37;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeAttempt {
    Executed,
    Skipped,
    NotSupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BpfLsmSupport {
    Active,
    AbsentFromLsm,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockdownState {
    None,
    Integrity,
    Confidentiality,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BtfSupport {
    Present { size_bytes: u64 },
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LandlockSupport {
    Supported { abi: u32 },
    Unsupported { errno: i32 },
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FanotifySupport {
    PreContent,
    ContentPerm,
    NotifyOnly,
    Unsupported { errno: i32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CgroupMode {
    UnifiedV2,
    Hybrid,
    LegacyV1,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccompKernelState {
    Disabled,
    Strict,
    Filter,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeEnvironment {
    BareMetalOrVm,
    Wsl2,
    Docker,
    Containerd,
    CriO,
    KubernetesPod,
    GVisor,
    Kata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CiEnvironment {
    None,
    Ephemeral { provider: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostTier {
    T1FullEnforce,
    T2MixedEnforce,
    T3DegradedObserve,
    T4Sidecar,
    T5RestrictedHost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KprobeOverrideMethod {
    FunctionErrorInjection,
    FmodRet,
    TrialKprobeLoad,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KprobeOverrideSupport {
    Supported { method: KprobeOverrideMethod },
    Unsupported { errno: i32 },
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsernsSupport {
    Available {
        bwrap_path: Option<String>,
        net_bridge_path: Option<String>,
        live_unshare_ok: bool,
    },
    Restricted {
        reason: String,
        bwrap_path: Option<String>,
    },
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BpfTokenSupport {
    Supported { delegated_mount: bool },
    Unsupported { errno: i32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignedBpfSupport {
    Enforced,
    SupportedOptional,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrampolineCountSource {
    Debugfs,
    BpfProgEnumeration,
    DefaultBaseline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrampolineBudget {
    pub used: u16,
    pub cap: u16,
    pub headroom: u16,
    pub source: TrampolineCountSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiMarkerSpec {
    pub env_key: String,
    pub provider_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct KernelSysctls {
    pub unprivileged_bpf_disabled: Option<i32>,
    pub perf_event_paranoid: Option<i32>,
    pub max_user_namespaces: Option<i32>,
    pub config_bpf_lsm: Option<bool>,
    #[serde(default)]
    pub ftrace_enabled: Option<i32>,
    #[serde(default)]
    pub kprobes_optimization: Option<i32>,
    #[serde(default)]
    pub unprivileged_userns_clone: Option<i32>,
    #[serde(default)]
    pub apparmor_restrict_unpriv_userns: Option<i32>,
    #[serde(default)]
    pub bpf_stats_enabled: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtendedProbeSignals {
    pub kprobe_override: KprobeOverrideSupport,
    pub userns: UsernsSupport,
    pub bpf_token: BpfTokenSupport,
    pub signed_bpf: SignedBpfSupport,
    pub trampoline_budget: TrampolineBudget,
    pub btf_lsm_func_id: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProfile {
    pub active_lsms: Vec<String>,
    pub bpf_lsm: BpfLsmSupport,
    pub bpf_lsm_load_probe: ProbeAttempt,
    pub lockdown: LockdownState,
    pub btf: BtfSupport,
    pub landlock: LandlockSupport,
    pub fanotify: FanotifySupport,
    pub cgroup: CgroupMode,
    pub seccomp: SeccompKernelState,
    pub sysctls: KernelSysctls,
    pub runtime: RuntimeEnvironment,
    pub ci: CiEnvironment,
    pub tier: HostTier,
    #[serde(default)]
    pub extended: ExtendedProbeSignals,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostTierInputs {
    pub bpf_lsm: BpfLsmSupport,
    pub bpf_lsm_load_probe: ProbeAttempt,
    pub lockdown: LockdownState,
    pub btf: BtfSupport,
    pub landlock: LandlockSupport,
    pub fanotify: FanotifySupport,
    pub cgroup: CgroupMode,
    pub runtime: RuntimeEnvironment,
}

pub trait SysProbeReader {
    fn read_text(&self, path: &str) -> Option<String>;
    fn read_bytes(&self, _path: &str, _max_bytes: usize) -> Option<Vec<u8>> {
        None
    }
    fn file_size(&self, path: &str) -> Option<u64>;
    fn path_exists(&self, path: &str) -> bool;
    fn env_var(&self, key: &str) -> Option<String>;
    fn probe_bpf_lsm_load(&self) -> ProbeAttempt;
    fn probe_bpf_lsm_load_with_btf_id(&self, _btf_id: Option<u32>) -> ProbeAttempt {
        self.probe_bpf_lsm_load()
    }
    fn probe_landlock(&self) -> LandlockSupport;
    fn probe_fanotify(&self) -> FanotifySupport;
    fn probe_kprobe_override(&self) -> KprobeOverrideSupport {
        KprobeOverrideSupport::Unavailable
    }
    fn probe_userns(&self) -> UsernsSupport {
        UsernsSupport::Unavailable
    }
    fn probe_bpf_token(&self) -> BpfTokenSupport {
        BpfTokenSupport::Unsupported { errno: 38 }
    }
    fn probe_signed_bpf(&self) -> SignedBpfSupport {
        SignedBpfSupport::Unavailable
    }
    fn probe_trampoline_budget(&self, cap: u16) -> TrampolineBudget {
        TrampolineBudget {
            used: 0,
            cap,
            headroom: cap,
            source: TrampolineCountSource::DefaultBaseline,
        }
    }
}

impl Default for TrampolineBudget {
    fn default() -> Self {
        Self {
            used: 0,
            cap: DEFAULT_TRAMPOLINE_CAP,
            headroom: DEFAULT_TRAMPOLINE_CAP,
            source: TrampolineCountSource::DefaultBaseline,
        }
    }
}

impl Default for ExtendedProbeSignals {
    fn default() -> Self {
        Self {
            kprobe_override: KprobeOverrideSupport::Unavailable,
            userns: UsernsSupport::Unavailable,
            bpf_token: BpfTokenSupport::Unsupported { errno: 38 },
            signed_bpf: SignedBpfSupport::Unavailable,
            trampoline_budget: TrampolineBudget::default(),
            btf_lsm_func_id: None,
        }
    }
}

pub fn classify_host_tier(inputs: HostTierInputs) -> HostTier {
    if matches!(
        inputs.runtime,
        RuntimeEnvironment::GVisor | RuntimeEnvironment::Kata
    ) {
        return HostTier::T4Sidecar;
    }
    let has_btf = matches!(inputs.btf, BtfSupport::Present { .. });
    let has_landlock = matches!(inputs.landlock, LandlockSupport::Supported { .. });
    let has_cgroup_v2 = matches!(inputs.cgroup, CgroupMode::UnifiedV2 | CgroupMode::Hybrid);
    let has_fanotify_perm = matches!(
        inputs.fanotify,
        FanotifySupport::PreContent | FanotifySupport::ContentPerm
    );

    if matches!(inputs.lockdown, LockdownState::Confidentiality) {
        if has_landlock || has_fanotify_perm {
            return HostTier::T3DegradedObserve;
        }
        return HostTier::T5RestrictedHost;
    }
    if matches!(inputs.bpf_lsm, BpfLsmSupport::Active)
        && matches!(inputs.bpf_lsm_load_probe, ProbeAttempt::Executed)
        && has_btf
        && has_cgroup_v2
    {
        return HostTier::T1FullEnforce;
    }
    if has_btf || has_landlock || has_fanotify_perm {
        return HostTier::T3DegradedObserve;
    }
    HostTier::T5RestrictedHost
}
