// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

use crate::kernel_btf::KernelBtf;
use crate::limits::linux_sensor;
use crate::probe_parse::{
    detect_cgroup_mode, detect_ci, detect_runtime, find_kernel_config_flag, parse_lockdown,
    parse_seccomp, parse_sysctl_i32, read_sysctls, recommended_trampoline_cap,
};
pub use crate::probe_profile::{
    BpfLsmSupport, BpfTokenSupport, BtfSupport, CgroupMode, CiEnvironment, CiMarkerSpec,
    DEFAULT_TRAMPOLINE_CAP, ExtendedProbeSignals, FanotifySupport, HostProfile, HostTier,
    HostTierInputs, KernelSysctls, KprobeOverrideMethod, KprobeOverrideSupport, LandlockSupport,
    LockdownState, ProbeAttempt, RuntimeEnvironment, SeccompKernelState, SignedBpfSupport,
    SysProbeReader, TRAMPOLINE_CAP_AARCH64_7_3, TRAMPOLINE_CAP_PRE_7_3, TrampolineBudget,
    TrampolineCountSource, UsernsSupport, classify_host_tier,
};
use crate::probe_syscalls::{
    count_bpf_progs_os, probe_bpf_lsm_os, probe_bpf_token_os, probe_cgroup_sock_load_os,
    probe_fmodret_load_os, probe_kprobe_load_os, probe_userns_support,
};

const LSM_PROBE_HOOK_SYMBOL: &str = "bpf_lsm_bprm_check_security";

#[derive(Debug, Clone, Copy, Default)]
pub struct RealLinuxSysProbe;

#[derive(Debug, Clone, Default)]
pub struct SyntheticSysProbe {
    pub files: BTreeMap<String, String>,
    pub raw_files: BTreeMap<String, Vec<u8>>,
    pub file_sizes: BTreeMap<String, u64>,
    pub paths: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub bpf_lsm_load_result: Option<ProbeAttempt>,
    pub landlock_result: Option<LandlockSupport>,
    pub fanotify_result: Option<FanotifySupport>,
    pub kprobe_override_result: Option<KprobeOverrideSupport>,
    pub userns_result: Option<UsernsSupport>,
    pub bpf_token_result: Option<BpfTokenSupport>,
    pub signed_bpf_result: Option<SignedBpfSupport>,
    pub trampoline_budget_result: Option<TrampolineBudget>,
}

fn max_vmlinux_btf_bytes() -> usize {
    linux_sensor()
        .ok()
        .and_then(|limits| usize::try_from(limits.kernel_btf_max_bytes).ok())
        .unwrap_or(0)
}

impl SysProbeReader for RealLinuxSysProbe {
    fn read_text(&self, path: &str) -> Option<String> {
        fs::read_to_string(path).ok()
    }

    fn read_bytes(&self, path: &str, max_bytes: usize) -> Option<Vec<u8>> {
        let mut file = fs::File::open(path).ok()?;
        let cap = u64::try_from(max_bytes).ok()?.saturating_add(1);
        let mut out = Vec::new();
        file.by_ref().take(cap).read_to_end(&mut out).ok()?;
        if out.len() > max_bytes {
            return None;
        }
        Some(out)
    }

    fn file_size(&self, path: &str) -> Option<u64> {
        fs::metadata(path).ok().map(|meta| meta.len())
    }

    fn path_exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }

    fn env_var(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }

    fn probe_bpf_lsm_load(&self) -> ProbeAttempt {
        let lsm_ok = self
            .read_text("/sys/kernel/security/lsm")
            .is_some_and(|raw| raw.split(',').any(|s| s.trim() == "bpf"));
        let lockdown = parse_lockdown(self.read_text("/sys/kernel/security/lockdown").as_deref());
        if !lsm_ok || matches!(lockdown, LockdownState::Confidentiality) {
            return ProbeAttempt::Skipped;
        }
        let Some(btf) = self.read_bytes("/sys/kernel/btf/vmlinux", max_vmlinux_btf_bytes()) else {
            return ProbeAttempt::NotSupported;
        };
        let Some(btf_id) = lsm_probe_hook_id(&btf) else {
            return ProbeAttempt::NotSupported;
        };
        probe_bpf_lsm_os(btf_id)
    }

    fn probe_bpf_lsm_load_with_btf_id(&self, btf_id: Option<u32>) -> ProbeAttempt {
        let Some(id) = btf_id else {
            return ProbeAttempt::NotSupported;
        };
        probe_bpf_lsm_os(id)
    }

    fn probe_landlock(&self) -> LandlockSupport {
        probe_landlock_os()
    }

    fn probe_fanotify(&self) -> FanotifySupport {
        probe_fanotify_os()
    }

    fn probe_kprobe_override(&self) -> KprobeOverrideSupport {
        if find_kernel_config_flag(self, "CONFIG_FUNCTION_ERROR_INJECTION") == Some(true)
            || self.path_exists("/sys/kernel/debug/error_injection/list")
        {
            return KprobeOverrideSupport::Supported {
                method: KprobeOverrideMethod::FunctionErrorInjection,
            };
        }
        probe_kprobe_load_os()
    }

    fn probe_userns(&self) -> UsernsSupport {
        probe_userns_support(self)
    }

    fn probe_bpf_token(&self) -> BpfTokenSupport {
        let delegated_mount = self
            .read_text("/proc/self/mountinfo")
            .is_some_and(|m| m.contains("delegate_cmds="));
        probe_bpf_token_os(delegated_mount)
    }

    fn probe_signed_bpf(&self) -> SignedBpfSupport {
        if find_kernel_config_flag(self, "CONFIG_BPF_SYSCALL_SIG") == Some(true)
            || self.path_exists("/sys/module/bpf/parameters/sig_enforce")
        {
            if parse_sysctl_i32(self, "/sys/module/bpf/parameters/sig_enforce") == Some(1) {
                return SignedBpfSupport::Enforced;
            }
            return SignedBpfSupport::SupportedOptional;
        }
        SignedBpfSupport::Unavailable
    }

    fn probe_trampoline_budget(&self, cap: u16) -> TrampolineBudget {
        if let Some(used) = count_debugfs_trampolines(self) {
            return TrampolineBudget {
                used,
                cap,
                headroom: cap.saturating_sub(used),
                source: TrampolineCountSource::Debugfs,
            };
        }
        if let Some(used) = count_bpf_progs_os() {
            return TrampolineBudget {
                used,
                cap,
                headroom: cap.saturating_sub(used),
                source: TrampolineCountSource::BpfProgEnumeration,
            };
        }
        TrampolineBudget {
            used: 0,
            cap,
            headroom: cap,
            source: TrampolineCountSource::DefaultBaseline,
        }
    }
}

impl SysProbeReader for SyntheticSysProbe {
    fn read_text(&self, path: &str) -> Option<String> {
        self.files.get(path).cloned()
    }

    fn read_bytes(&self, path: &str, max_bytes: usize) -> Option<Vec<u8>> {
        let raw = self.raw_files.get(path)?;
        (raw.len() <= max_bytes).then(|| raw.clone())
    }

    fn file_size(&self, path: &str) -> Option<u64> {
        self.file_sizes.get(path).copied()
    }

    fn path_exists(&self, path: &str) -> bool {
        self.files.contains_key(path)
            || self.raw_files.contains_key(path)
            || self.file_sizes.contains_key(path)
            || self.paths.iter().any(|p| p == path)
    }

    fn env_var(&self, key: &str) -> Option<String> {
        self.env.get(key).cloned()
    }

    fn probe_bpf_lsm_load(&self) -> ProbeAttempt {
        self.bpf_lsm_load_result
            .unwrap_or(ProbeAttempt::NotSupported)
    }

    fn probe_landlock(&self) -> LandlockSupport {
        self.landlock_result.unwrap_or(LandlockSupport::Unavailable)
    }

    fn probe_fanotify(&self) -> FanotifySupport {
        self.fanotify_result
            .unwrap_or(FanotifySupport::Unsupported { errno: 38 })
    }

    fn probe_kprobe_override(&self) -> KprobeOverrideSupport {
        self.kprobe_override_result
            .unwrap_or(KprobeOverrideSupport::Unavailable)
    }

    fn probe_userns(&self) -> UsernsSupport {
        self.userns_result
            .clone()
            .unwrap_or(UsernsSupport::Unavailable)
    }

    fn probe_bpf_token(&self) -> BpfTokenSupport {
        self.bpf_token_result
            .unwrap_or(BpfTokenSupport::Unsupported { errno: 38 })
    }

    fn probe_signed_bpf(&self) -> SignedBpfSupport {
        self.signed_bpf_result
            .unwrap_or(SignedBpfSupport::Unavailable)
    }

    fn probe_trampoline_budget(&self, cap: u16) -> TrampolineBudget {
        self.trampoline_budget_result.unwrap_or(TrampolineBudget {
            used: 0,
            cap,
            headroom: cap,
            source: TrampolineCountSource::DefaultBaseline,
        })
    }
}

pub fn probe_host_capabilities(
    reader: &dyn SysProbeReader,
    ci_markers: &[CiMarkerSpec],
) -> HostProfile {
    let active_lsms = reader
        .read_text("/sys/kernel/security/lsm")
        .map(|raw| {
            raw.trim()
                .split(',')
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect::<Vec<String>>()
        })
        .unwrap_or_default();

    let btf = match reader.file_size("/sys/kernel/btf/vmlinux") {
        Some(size_bytes) if size_bytes > 0 => BtfSupport::Present { size_bytes },
        _ => BtfSupport::Missing,
    };
    let btf_lsm_func_id = if matches!(btf, BtfSupport::Present { .. }) {
        reader
            .read_bytes("/sys/kernel/btf/vmlinux", max_vmlinux_btf_bytes())
            .and_then(|raw| lsm_probe_hook_id(&raw))
    } else {
        None
    };

    let lockdown = parse_lockdown(reader.read_text("/sys/kernel/security/lockdown").as_deref());
    let (bpf_lsm, bpf_lsm_load_probe) = if active_lsms.is_empty() {
        (BpfLsmSupport::Unavailable, ProbeAttempt::Skipped)
    } else if !active_lsms.iter().any(|lsm| lsm == "bpf") {
        (BpfLsmSupport::AbsentFromLsm, ProbeAttempt::Skipped)
    } else if matches!(lockdown, LockdownState::Confidentiality) {
        (BpfLsmSupport::Unavailable, ProbeAttempt::Skipped)
    } else {
        (
            BpfLsmSupport::Active,
            reader.probe_bpf_lsm_load_with_btf_id(btf_lsm_func_id),
        )
    };

    let landlock = reader.probe_landlock();
    let fanotify = reader.probe_fanotify();
    let cgroup = detect_cgroup_mode(reader);
    let seccomp = parse_seccomp(reader.read_text("/proc/self/status").as_deref());
    let sysctls = read_sysctls(reader);
    let runtime = detect_runtime(reader);
    let ci = detect_ci(reader, ci_markers);
    let cap = recommended_trampoline_cap(reader.read_text("/proc/sys/kernel/osrelease").as_deref());
    let extended = ExtendedProbeSignals {
        kprobe_override: reader.probe_kprobe_override(),
        userns: reader.probe_userns(),
        bpf_token: reader.probe_bpf_token(),
        signed_bpf: reader.probe_signed_bpf(),
        trampoline_budget: reader.probe_trampoline_budget(cap),
        btf_lsm_func_id,
    };

    let tier = classify_host_tier(HostTierInputs {
        bpf_lsm,
        bpf_lsm_load_probe,
        lockdown,
        btf,
        landlock,
        fanotify,
        cgroup,
        runtime,
    });

    HostProfile {
        active_lsms,
        bpf_lsm,
        bpf_lsm_load_probe,
        lockdown,
        btf,
        landlock,
        fanotify,
        cgroup,
        seccomp,
        sysctls,
        runtime,
        ci,
        tier,
        extended,
    }
}

fn lsm_probe_hook_id(btf_bytes: &[u8]) -> Option<u32> {
    KernelBtf::parse(btf_bytes)
        .ok()?
        .function_id(LSM_PROBE_HOOK_SYMBOL)
        .ok()?
}

pub fn probe_fmodret_prog_load(attach_btf_id: u32) -> ProbeAttempt {
    probe_fmodret_load_os(attach_btf_id)
}

pub fn probe_cgroup_sock_prog_load() -> ProbeAttempt {
    probe_cgroup_sock_load_os()
}

fn count_debugfs_trampolines(reader: &dyn SysProbeReader) -> Option<u16> {
    let raw = reader.read_text("/sys/kernel/debug/bpf_trampolines")?;
    let count = raw.lines().filter(|l| !l.trim().is_empty()).count();
    Some(u16::try_from(count).unwrap_or(u16::MAX))
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code, reason = "query Landlock ABI version via kernel syscall")]
fn probe_landlock_os() -> LandlockSupport {
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    // SAFETY: passing null attr and size 0 with LANDLOCK_CREATE_RULESET_VERSION only queries the supported Landlock ABI integer without modifying kernel or process state.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            0 as libc::c_long,
            0 as libc::c_long,
            libc::c_long::from(LANDLOCK_CREATE_RULESET_VERSION),
        )
    };
    if rc >= 1 {
        LandlockSupport::Supported {
            abi: u32::try_from(rc).unwrap_or(1),
        }
    } else {
        let errno = if rc == 0 {
            libc::ENOSYS
        } else {
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOSYS)
        };
        LandlockSupport::Unsupported { errno }
    }
}

#[cfg(not(target_os = "linux"))]
fn probe_landlock_os() -> LandlockSupport {
    LandlockSupport::Unavailable
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "probe Linux fanotify capability descriptor and immediately close it"
)]
fn probe_fanotify_os() -> FanotifySupport {
    for (flag, tier) in [
        (libc::FAN_CLASS_PRE_CONTENT, FanotifySupport::PreContent),
        (libc::FAN_CLASS_CONTENT, FanotifySupport::ContentPerm),
        (0u32, FanotifySupport::NotifyOnly),
    ] {
        // SAFETY: fanotify_init takes integer flags and returns a new fd or -1 with errno.
        let fd = unsafe {
            libc::fanotify_init(
                flag | libc::FAN_CLOEXEC,
                libc::c_uint::try_from(libc::O_RDONLY).unwrap_or(0),
            )
        };
        if fd >= 0 {
            // SAFETY: fd is an owned open descriptor returned immediately above.
            unsafe {
                libc::close(fd);
            }
            return tier;
        }
    }
    let errno = std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EPERM);
    FanotifySupport::Unsupported { errno }
}

#[cfg(not(target_os = "linux"))]
fn probe_fanotify_os() -> FanotifySupport {
    FanotifySupport::Unsupported { errno: 38 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_btf(func_name: &str) -> Vec<u8> {
        let mut strings = vec![0u8];
        let name_off = u32::try_from(strings.len()).unwrap();
        strings.extend_from_slice(func_name.as_bytes());
        strings.push(0);

        let mut types = Vec::new();
        types.extend_from_slice(&name_off.to_le_bytes());
        let info: u32 = 12 << 24;
        types.extend_from_slice(&info.to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes());

        let mut out = Vec::new();
        out.extend_from_slice(&0xeb9fu16.to_le_bytes());
        out.push(1);
        out.push(0);
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&u32::try_from(types.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&u32::try_from(types.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&u32::try_from(strings.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&types);
        out.extend_from_slice(&strings);
        out
    }

    #[test]
    fn reads_flags_from_compressed_proc_config() {
        use std::io::Write;

        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(b"CONFIG_BPF_KPROBE_OVERRIDE=y\n# CONFIG_FPROBE is not set\n")
            .expect("write kernel config fixture");
        let mut sys = SyntheticSysProbe::default();
        sys.raw_files.insert(
            "/proc/config.gz".into(),
            gzip.finish().expect("finish kernel config fixture"),
        );

        assert_eq!(
            find_kernel_config_flag(&sys, "CONFIG_BPF_KPROBE_OVERRIDE"),
            Some(true)
        );
        assert_eq!(find_kernel_config_flag(&sys, "CONFIG_FPROBE"), Some(false));
    }

    #[test]
    fn runtime_sockets_do_not_identify_the_calling_process_as_a_container() {
        let mut sys = SyntheticSysProbe {
            paths: vec![
                "/run/containerd/containerd.sock".into(),
                "/run/crio/crio.sock".into(),
            ],
            ..SyntheticSysProbe::default()
        };
        assert_eq!(detect_runtime(&sys), RuntimeEnvironment::BareMetalOrVm);

        sys.files.insert(
            "/proc/self/cgroup".into(),
            "0::/kubepods.slice/cri-containerd-example.scope".into(),
        );
        assert_eq!(detect_runtime(&sys), RuntimeEnvironment::Containerd);
    }

    #[test]
    fn skips_bpf_lsm_probe_when_bpf_absent_from_lsm_list() {
        let mut sys = SyntheticSysProbe::default();
        sys.files.insert(
            "/sys/kernel/security/lsm".into(),
            "capability,yama,apparmor,landlock".into(),
        );
        sys.files.insert(
            "/sys/kernel/security/lockdown".into(),
            "[none] integrity".into(),
        );
        sys.file_sizes
            .insert("/sys/kernel/btf/vmlinux".into(), 4_194_304);
        sys.files.insert(
            "/sys/fs/cgroup/cgroup.controllers".into(),
            "cpu memory".into(),
        );
        sys.files.insert(
            "/proc/self/status".into(),
            "Name:\tgrdr\nSeccomp:\t2\n".into(),
        );
        sys.landlock_result = Some(LandlockSupport::Supported { abi: 4 });
        sys.fanotify_result = Some(FanotifySupport::ContentPerm);

        let profile = probe_host_capabilities(&sys, &[]);
        assert_eq!(profile.bpf_lsm, BpfLsmSupport::AbsentFromLsm);
        assert_eq!(profile.bpf_lsm_load_probe, ProbeAttempt::Skipped);
        assert_eq!(profile.tier, HostTier::T3DegradedObserve);
        assert_eq!(profile.seccomp, SeccompKernelState::Filter);
        assert_eq!(profile.lockdown, LockdownState::None);
        assert_eq!(max_vmlinux_btf_bytes(), 268_435_456);
    }

    #[test]
    fn detects_t1_wsl2_btf_func_id_and_ci_markers() {
        let mut sys = SyntheticSysProbe::default();
        sys.files.insert(
            "/sys/kernel/security/lsm".into(),
            "capability,bpf,landlock".into(),
        );
        let btf = build_synthetic_btf("bpf_lsm_bprm_check_security");
        sys.file_sizes.insert(
            "/sys/kernel/btf/vmlinux".into(),
            u64::try_from(btf.len()).unwrap(),
        );
        sys.raw_files.insert("/sys/kernel/btf/vmlinux".into(), btf);
        sys.files.insert(
            "/sys/fs/cgroup/cgroup.controllers".into(),
            "cpu memory".into(),
        );
        sys.paths.push("/proc/sys/fs/binfmt_misc/WSLInterop".into());
        sys.files.insert(
            "/proc/self/mountinfo".into(),
            "25 1 0:20 / /mnt/c rw - 9p drvfs rw".into(),
        );
        sys.files.insert(
            "/proc/sys/kernel/osrelease".into(),
            "6.6.36-microsoft-standard-WSL2".into(),
        );
        sys.files.insert(
            "/boot/config-6.6.36-microsoft-standard-WSL2".into(),
            "CONFIG_BPF_LSM=y\n".into(),
        );
        sys.files
            .insert("/proc/sys/kernel/ftrace_enabled".into(), "1\n".into());
        sys.env.insert("TEST_CI_FLAG".into(), "true".into());
        sys.bpf_lsm_load_result = Some(ProbeAttempt::Executed);
        sys.landlock_result = Some(LandlockSupport::Supported { abi: 5 });

        let markers = vec![CiMarkerSpec {
            env_key: "TEST_CI_FLAG".into(),
            provider_id: "sample-ci".into(),
        }];
        let profile = probe_host_capabilities(&sys, &markers);
        assert_eq!(profile.bpf_lsm, BpfLsmSupport::Active);
        assert_eq!(profile.bpf_lsm_load_probe, ProbeAttempt::Executed);
        assert_eq!(profile.extended.btf_lsm_func_id, Some(1));
        assert_eq!(profile.sysctls.config_bpf_lsm, Some(true));
        assert_eq!(profile.sysctls.ftrace_enabled, Some(1));
        assert_eq!(profile.runtime, RuntimeEnvironment::Wsl2);
        assert_eq!(
            profile.ci,
            CiEnvironment::Ephemeral {
                provider: "sample-ci".into()
            }
        );
        assert_eq!(profile.tier, HostTier::T1FullEnforce);

        let mut locked = sys.clone();
        locked.files.insert(
            "/sys/kernel/security/lockdown".into(),
            "[confidentiality]".into(),
        );
        let locked_profile = probe_host_capabilities(&locked, &markers);
        assert_eq!(locked_profile.lockdown, LockdownState::Confidentiality);
        assert_eq!(locked_profile.tier, HostTier::T3DegradedObserve);
        assert_eq!(locked_profile.bpf_lsm_load_probe, ProbeAttempt::Skipped);

        let mut failed_lsm_load = sys;
        failed_lsm_load.bpf_lsm_load_result = Some(ProbeAttempt::NotSupported);
        let failed_profile = probe_host_capabilities(&failed_lsm_load, &markers);
        assert_eq!(failed_profile.bpf_lsm, BpfLsmSupport::Active);
        assert_eq!(
            failed_profile.bpf_lsm_load_probe,
            ProbeAttempt::NotSupported
        );
        assert_eq!(failed_profile.tier, HostTier::T3DegradedObserve);
    }
}
