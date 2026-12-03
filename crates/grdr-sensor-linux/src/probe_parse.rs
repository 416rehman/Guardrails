// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::io::Read;

use flate2::read::GzDecoder;

use crate::limits::linux_sensor;
use crate::probe_profile::{
    CgroupMode, CiEnvironment, CiMarkerSpec, DEFAULT_TRAMPOLINE_CAP, KernelSysctls, LockdownState,
    RuntimeEnvironment, SeccompKernelState, SysProbeReader, TRAMPOLINE_CAP_AARCH64_7_3,
    TRAMPOLINE_CAP_PRE_7_3,
};

const PROC_CONFIG_GZ: &str = "/proc/config.gz";

pub(crate) fn parse_lockdown(raw: Option<&str>) -> LockdownState {
    let Some(text) = raw else {
        return LockdownState::Unknown;
    };
    if text.contains("[confidentiality]") {
        LockdownState::Confidentiality
    } else if text.contains("[integrity]") {
        LockdownState::Integrity
    } else if text.contains("[none]") {
        LockdownState::None
    } else {
        LockdownState::Unknown
    }
}

pub(crate) fn detect_cgroup_mode(reader: &dyn SysProbeReader) -> CgroupMode {
    if reader.path_exists("/sys/fs/cgroup/cgroup.controllers") {
        if reader.path_exists("/sys/fs/cgroup/memory") {
            return CgroupMode::Hybrid;
        }
        return CgroupMode::UnifiedV2;
    }
    if reader.path_exists("/proc/self/cgroup") {
        return CgroupMode::LegacyV1;
    }
    CgroupMode::Unavailable
}

pub(crate) fn parse_seccomp(status_raw: Option<&str>) -> SeccompKernelState {
    let Some(raw) = status_raw else {
        return SeccompKernelState::Unavailable;
    };
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("Seccomp:") {
            return match rest.trim() {
                "0" => SeccompKernelState::Disabled,
                "1" => SeccompKernelState::Strict,
                "2" => SeccompKernelState::Filter,
                _ => SeccompKernelState::Unavailable,
            };
        }
    }
    SeccompKernelState::Unavailable
}

pub(crate) fn read_sysctls(reader: &dyn SysProbeReader) -> KernelSysctls {
    KernelSysctls {
        unprivileged_bpf_disabled: parse_sysctl_i32(
            reader,
            "/proc/sys/kernel/unprivileged_bpf_disabled",
        ),
        perf_event_paranoid: parse_sysctl_i32(reader, "/proc/sys/kernel/perf_event_paranoid"),
        max_user_namespaces: parse_sysctl_i32(reader, "/proc/sys/user/max_user_namespaces"),
        config_bpf_lsm: find_kernel_config_flag(reader, "CONFIG_BPF_LSM"),
        ftrace_enabled: parse_sysctl_i32(reader, "/proc/sys/kernel/ftrace_enabled"),
        kprobes_optimization: parse_sysctl_i32(reader, "/proc/sys/debug/kprobes-optimization"),
        unprivileged_userns_clone: parse_sysctl_i32(
            reader,
            "/proc/sys/kernel/unprivileged_userns_clone",
        ),
        apparmor_restrict_unpriv_userns: parse_sysctl_i32(
            reader,
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
        ),
        bpf_stats_enabled: parse_sysctl_i32(reader, "/proc/sys/kernel/bpf_stats_enabled"),
    }
}

pub(crate) fn find_kernel_config_flag(reader: &dyn SysProbeReader, flag: &str) -> Option<bool> {
    let mut candidates = Vec::new();
    if let Some(rel) = reader.read_text("/proc/sys/kernel/osrelease") {
        let trimmed = rel.trim();
        if !trimmed.is_empty()
            && !trimmed.contains('/')
            && !trimmed.contains("..")
            && !trimmed.contains('\0')
        {
            candidates.push(format!("/boot/config-{trimmed}"));
        }
    }
    candidates.push("/boot/config".into());
    candidates.push("/proc/config".into());
    candidates.push(PROC_CONFIG_GZ.into());

    let y_marker = format!("{flag}=y");
    let n_marker = format!("{flag}=n");
    let unset_marker = format!("# {flag} is not set");
    for path in candidates {
        let config = if path == PROC_CONFIG_GZ {
            read_compressed_kernel_config(reader)
        } else {
            reader.read_text(&path)
        };
        if let Some(cfg) = config {
            for line in cfg.lines() {
                if line == y_marker {
                    return Some(true);
                }
                if line == n_marker || line == unset_marker {
                    return Some(false);
                }
            }
        }
    }
    None
}

fn read_compressed_kernel_config(reader: &dyn SysProbeReader) -> Option<String> {
    let limit = linux_sensor().ok()?.kernel_config_max_bytes;
    let max_bytes = usize::try_from(limit).ok()?;
    let compressed = reader.read_bytes(PROC_CONFIG_GZ, max_bytes)?;
    let mut config = String::new();
    GzDecoder::new(compressed.as_slice())
        .take(u64::from(limit).saturating_add(1))
        .read_to_string(&mut config)
        .ok()?;
    (config.len() <= max_bytes).then_some(config)
}

pub(crate) fn parse_sysctl_i32(reader: &dyn SysProbeReader, path: &str) -> Option<i32> {
    reader
        .read_text(path)
        .and_then(|s| s.trim().parse::<i32>().ok())
}

pub(crate) fn recommended_trampoline_cap(osrelease: Option<&str>) -> u16 {
    let Some(raw) = osrelease else {
        return DEFAULT_TRAMPOLINE_CAP;
    };
    let mut parts = raw.trim().split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let minor = parts
        .next()
        .and_then(|s| s.split('-').next())
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if major > 7 || (major == 7 && minor >= 3) {
        if cfg!(target_arch = "aarch64") {
            TRAMPOLINE_CAP_AARCH64_7_3
        } else {
            DEFAULT_TRAMPOLINE_CAP
        }
    } else if major > 0 {
        TRAMPOLINE_CAP_PRE_7_3
    } else {
        DEFAULT_TRAMPOLINE_CAP
    }
}

pub(crate) fn detect_runtime(reader: &dyn SysProbeReader) -> RuntimeEnvironment {
    if reader.path_exists("/proc/sys/fs/binfmt_misc/WSLInterop")
        || has_icase_marker(
            reader,
            "/proc/sys/kernel/osrelease",
            &["microsoft-standard-wsl2", "wsl2"],
        )
        || has_icase_marker(reader, "/proc/version", &["microsoft-standard-wsl2"])
    {
        return RuntimeEnvironment::Wsl2;
    }
    if reader.path_exists("/.gvisor")
        || has_icase_marker(reader, "/proc/self/mountinfo", &["gvisor", "runsc"])
    {
        return RuntimeEnvironment::GVisor;
    }
    if has_icase_marker(reader, "/proc/cmdline", &["kata"]) {
        return RuntimeEnvironment::Kata;
    }
    if reader
        .env_var("KUBERNETES_SERVICE_HOST")
        .is_some_and(|v| !v.trim().is_empty())
    {
        return RuntimeEnvironment::KubernetesPod;
    }
    if has_icase_marker(reader, "/proc/self/cgroup", &["/crio-"]) {
        return RuntimeEnvironment::CriO;
    }
    if has_icase_marker(reader, "/proc/self/cgroup", &["/cri-containerd-"]) {
        return RuntimeEnvironment::Containerd;
    }
    if reader.path_exists("/.dockerenv") || reader.path_exists("/run/.containerenv") {
        return RuntimeEnvironment::Docker;
    }
    RuntimeEnvironment::BareMetalOrVm
}

pub(crate) fn detect_ci(reader: &dyn SysProbeReader, markers: &[CiMarkerSpec]) -> CiEnvironment {
    for marker in markers {
        if reader
            .env_var(&marker.env_key)
            .is_some_and(|val| val == "true" || !val.trim().is_empty())
        {
            return CiEnvironment::Ephemeral {
                provider: marker.provider_id.clone(),
            };
        }
    }
    if reader.env_var("CI").is_some_and(|v| v == "true") {
        return CiEnvironment::Ephemeral {
            provider: "generic-ci".into(),
        };
    }
    CiEnvironment::None
}

fn has_icase_marker(reader: &dyn SysProbeReader, path: &str, needles: &[&str]) -> bool {
    reader.read_text(path).is_some_and(|v| {
        let lower = v.to_ascii_lowercase();
        needles.iter().any(|n| lower.contains(n))
    })
}
