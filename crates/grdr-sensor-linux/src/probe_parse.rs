// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use crate::probe_profile::{
    CgroupMode, CiEnvironment, CiMarkerSpec, DEFAULT_TRAMPOLINE_CAP, KernelSysctls, LockdownState,
    RuntimeEnvironment, SeccompKernelState, SysProbeReader, TRAMPOLINE_CAP_AARCH64_7_3,
    TRAMPOLINE_CAP_PRE_7_3,
};

pub fn btf_find_func_id(btf_bytes: &[u8], target_name: &str) -> Option<u32> {
    if btf_bytes.len() < 24 {
        return None;
    }
    let magic = read_le_u16(btf_bytes, 0)?;
    if magic != 0xeb9f {
        return None;
    }
    let hdr_len = usize::try_from(read_le_u32(btf_bytes, 4)?).ok()?;
    let type_off = hdr_len.checked_add(usize::try_from(read_le_u32(btf_bytes, 8)?).ok()?)?;
    let type_len = usize::try_from(read_le_u32(btf_bytes, 12)?).ok()?;
    let str_off = hdr_len.checked_add(usize::try_from(read_le_u32(btf_bytes, 16)?).ok()?)?;
    let str_len = usize::try_from(read_le_u32(btf_bytes, 20)?).ok()?;

    let type_end = type_off.checked_add(type_len)?;
    let str_end = str_off.checked_add(str_len)?;
    let types = btf_bytes.get(type_off..type_end)?;
    let strings = btf_bytes.get(str_off..str_end)?;

    let mut pos = 0usize;
    let mut type_id = 1u32;
    while pos.saturating_add(12) <= types.len() {
        let name_off = usize::try_from(read_le_u32(types, pos)?).ok()?;
        let info = read_le_u32(types, pos.saturating_add(4))?;
        let kind = (info >> 24) & 0x1f;
        let vlen = usize::try_from(info & 0xffff).ok()?;
        let rec_end = pos
            .checked_add(12)?
            .checked_add(btf_kind_extra_bytes(kind, vlen)?)?;
        if rec_end > types.len() {
            return None;
        }
        if kind == 12 && btf_cstr_matches(strings, name_off, target_name) {
            return Some(type_id);
        }
        pos = rec_end;
        type_id = type_id.checked_add(1)?;
    }
    None
}

fn btf_cstr_matches(strings: &[u8], offset: usize, target: &str) -> bool {
    let Some(tail) = strings.get(offset..) else {
        return false;
    };
    let want = target.as_bytes();
    let Some(head) = tail.get(..want.len()) else {
        return false;
    };
    head == want && tail.get(want.len()) == Some(&0)
}

fn btf_kind_extra_bytes(kind: u32, vlen: usize) -> Option<usize> {
    match kind {
        // BTF_KIND_INT(1), BTF_KIND_VAR(14), BTF_KIND_DECL_TAG(17): 4 bytes.
        1 | 14 | 17 => Some(4),
        // BTF_KIND_PTR(2), FWD(7), TYPEDEF(8), VOLATILE(9), CONST(10), RESTRICT(11), FUNC(12), FLOAT(16), TYPE_TAG(18): 0 bytes.
        2 | 7 | 8 | 9 | 10 | 11 | 12 | 16 | 18 => Some(0),
        // BTF_KIND_ARRAY(3): sizeof(struct btf_array) = 12 bytes.
        3 => Some(12),
        // BTF_KIND_STRUCT(4), UNION(5), DATASEC(15), ENUM64(19): vlen * 12 bytes.
        4 | 5 | 15 | 19 => vlen.checked_mul(12),
        // BTF_KIND_ENUM(6), FUNC_PROTO(13): vlen * 8 bytes.
        6 | 13 => vlen.checked_mul(8),
        _ => None,
    }
}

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

    let y_marker = format!("{flag}=y");
    let n_marker = format!("{flag}=n");
    let unset_marker = format!("# {flag} is not set");
    for path in candidates {
        if let Some(cfg) = reader.read_text(&path) {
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
    if reader.path_exists("/var/run/crio/crio.sock") || reader.path_exists("/run/crio/crio.sock") {
        return RuntimeEnvironment::CriO;
    }
    if reader.path_exists("/var/run/containerd/containerd.sock")
        || reader.path_exists("/run/containerd/containerd.sock")
    {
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

fn read_le_u16(src: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let slice = src.get(off..end)?;
    let mut arr = [0u8; 2];
    arr.copy_from_slice(slice);
    Some(u16::from_le_bytes(arr))
}

fn read_le_u32(src: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = src.get(off..end)?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(slice);
    Some(u32::from_le_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_btf_rec(types: &mut Vec<u8>, name_off: u32, kind: u32, vlen: u16, extra: &[u8]) {
        types.extend_from_slice(&name_off.to_le_bytes());
        let info = ((kind & 0x1f) << 24) | u32::from(vlen);
        types.extend_from_slice(&info.to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes());
        types.extend_from_slice(extra);
    }

    #[test]
    fn btf_parser_handles_all_uapi_kinds_before_target_func() {
        let mut strings = vec![0u8];
        let func_name_off = u32::try_from(strings.len()).unwrap();
        strings.extend_from_slice(b"bprm_check_security\0");

        let mut types = Vec::new();
        push_btf_rec(&mut types, 0, 1, 0, &[0; 4]); // INT
        push_btf_rec(&mut types, 0, 3, 0, &[0; 12]); // ARRAY
        push_btf_rec(&mut types, 0, 6, 2, &[0; 16]); // ENUM (vlen=2 * 8)
        push_btf_rec(&mut types, 0, 13, 2, &[0; 16]); // FUNC_PROTO (vlen=2 * 8)
        push_btf_rec(&mut types, 0, 15, 2, &[0; 24]); // DATASEC (vlen=2 * 12)
        push_btf_rec(&mut types, 0, 17, 0, &[0; 4]); // DECL_TAG (4)
        push_btf_rec(&mut types, 0, 18, 0, &[]); // TYPE_TAG (0)
        push_btf_rec(&mut types, 0, 19, 2, &[0; 24]); // ENUM64 (vlen=2 * 12)
        push_btf_rec(&mut types, func_name_off, 12, 0, &[]); // FUNC #9

        let mut btf = Vec::new();
        btf.extend_from_slice(&0xeb9fu16.to_le_bytes());
        btf.push(1);
        btf.push(0);
        btf.extend_from_slice(&24u32.to_le_bytes());
        btf.extend_from_slice(&0u32.to_le_bytes());
        btf.extend_from_slice(&u32::try_from(types.len()).unwrap().to_le_bytes());
        btf.extend_from_slice(&u32::try_from(types.len()).unwrap().to_le_bytes());
        btf.extend_from_slice(&u32::try_from(strings.len()).unwrap().to_le_bytes());
        btf.extend_from_slice(&types);
        btf.extend_from_slice(&strings);

        assert_eq!(btf_find_func_id(&btf, "bprm_check_security"), Some(9));
    }
}
