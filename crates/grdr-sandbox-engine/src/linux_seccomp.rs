// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

use crate::SandboxError;

pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
pub const BPF_LD_W_ABS: u16 = 0x20;
pub const BPF_JMP_JEQ_K: u16 = 0x15;
pub const BPF_JMP_JGE_K: u16 = 0x35;
pub const BPF_JMP_JSET_K: u16 = 0x45;
pub const BPF_RET_K: u16 = 0x06;
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;
pub const CLONE_NEW_FLAGS_MASK: u32 = 0x7E02_0080;
pub const SECCOMP_RET_KILL_PROCESS_VAL: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001;
pub const SECCOMP_RET_ERRNO_ENOSYS: u32 = 0x0005_0026;
pub const SECCOMP_RET_ALLOW_VAL: u32 = 0x7FFF_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompTargetArch {
    X86_64,
    Aarch64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfFilterInsn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl SeccompTargetArch {
    pub const fn current() -> Option<Self> {
        if cfg!(target_arch = "x86_64") {
            Some(Self::X86_64)
        } else if cfg!(target_arch = "aarch64") {
            Some(Self::Aarch64)
        } else {
            None
        }
    }

    pub const fn audit_arch(self) -> u32 {
        match self {
            Self::X86_64 => AUDIT_ARCH_X86_64,
            Self::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }

    pub const fn clone_nr(self) -> u32 {
        match self {
            Self::X86_64 => 56,
            Self::Aarch64 => 220,
        }
    }
}

pub fn lookup_seccomp_syscall_nr(name: &str, arch: SeccompTargetArch) -> Option<u32> {
    let trimmed = name.trim();
    match (arch, trimmed) {
        (SeccompTargetArch::X86_64, "ptrace") => Some(101),
        (SeccompTargetArch::X86_64, "pivot_root") => Some(155),
        (SeccompTargetArch::X86_64, "mount") => Some(165),
        (SeccompTargetArch::X86_64, "umount2") => Some(166),
        (SeccompTargetArch::X86_64, "init_module") => Some(175),
        (SeccompTargetArch::X86_64, "kexec_load") => Some(246),
        (SeccompTargetArch::X86_64, "keyctl") => Some(250),
        (SeccompTargetArch::X86_64, "unshare") => Some(272),
        (SeccompTargetArch::X86_64, "setns") => Some(308),
        (SeccompTargetArch::X86_64, "process_vm_readv") => Some(310),
        (SeccompTargetArch::X86_64, "process_vm_writev") => Some(311),
        (SeccompTargetArch::X86_64, "finit_module") => Some(313),
        (SeccompTargetArch::X86_64, "bpf") => Some(321),
        (SeccompTargetArch::X86_64, "io_uring_setup") => Some(425),
        (SeccompTargetArch::X86_64, "io_uring_enter") => Some(426),
        (SeccompTargetArch::X86_64, "io_uring_register") => Some(427),
        (SeccompTargetArch::X86_64, "clone3") => Some(435),
        (SeccompTargetArch::Aarch64, "umount2") => Some(39),
        (SeccompTargetArch::Aarch64, "mount") => Some(40),
        (SeccompTargetArch::Aarch64, "pivot_root") => Some(41),
        (SeccompTargetArch::Aarch64, "unshare") => Some(97),
        (SeccompTargetArch::Aarch64, "kexec_load") => Some(104),
        (SeccompTargetArch::Aarch64, "init_module") => Some(105),
        (SeccompTargetArch::Aarch64, "ptrace") => Some(117),
        (SeccompTargetArch::Aarch64, "keyctl") => Some(219),
        (SeccompTargetArch::Aarch64, "setns") => Some(268),
        (SeccompTargetArch::Aarch64, "process_vm_readv") => Some(270),
        (SeccompTargetArch::Aarch64, "process_vm_writev") => Some(271),
        (SeccompTargetArch::Aarch64, "finit_module") => Some(273),
        (SeccompTargetArch::Aarch64, "bpf") => Some(280),
        (SeccompTargetArch::Aarch64, "io_uring_setup") => Some(425),
        (SeccompTargetArch::Aarch64, "io_uring_enter") => Some(426),
        (SeccompTargetArch::Aarch64, "io_uring_register") => Some(427),
        (SeccompTargetArch::Aarch64, "clone3") => Some(435),
        _ => None,
    }
}

pub fn build_seccomp_denylist_bpf(
    denied_syscalls: &[String],
    arch: SeccompTargetArch,
    max_rules: usize,
) -> Result<Vec<BpfFilterInsn>, SandboxError> {
    if max_rules == 0 {
        return Err(SandboxError::InvalidPolicy(
            "seccomp max_rules limit must be > 0".into(),
        ));
    }
    if denied_syscalls.len() > max_rules {
        return Err(SandboxError::InvalidPolicy(format!(
            "seccomp denied syscall count exceeds {max_rules}"
        )));
    }
    let mut eperm_nrs: Vec<u32> = Vec::new();
    let mut enosys_nrs: Vec<u32> = Vec::new();
    for name in denied_syscalls {
        let trimmed = name.trim();
        let Some(nr) = lookup_seccomp_syscall_nr(trimmed, arch) else {
            return Err(SandboxError::InvalidPolicy(format!(
                "unknown seccomp syscall `{name}` for {arch:?}"
            )));
        };
        let bucket = if trimmed == "clone3" {
            &mut enosys_nrs
        } else {
            &mut eperm_nrs
        };
        if !bucket.contains(&nr) {
            bucket.push(nr);
        }
    }
    if eperm_nrs.is_empty() && enosys_nrs.is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "seccomp denied syscall list cannot be empty when filter is required".into(),
        ));
    }

    let mut insns = Vec::with_capacity(
        eperm_nrs
            .len()
            .saturating_add(enosys_nrs.len())
            .saturating_add(11),
    );
    insns.push(BpfFilterInsn {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    });
    insns.push(BpfFilterInsn {
        code: BPF_JMP_JEQ_K,
        jt: 1,
        jf: 0,
        k: arch.audit_arch(),
    });
    insns.push(BpfFilterInsn {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS_VAL,
    });
    insns.push(BpfFilterInsn {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });

    let eperm_len = eperm_nrs.len();
    let enosys_len = enosys_nrs.len();
    const CLONE_GUARD_INSNS: usize = 3;
    if arch == SeccompTargetArch::X86_64 {
        let jt = u8::try_from(
            eperm_len
                .saturating_add(enosys_len)
                .saturating_add(CLONE_GUARD_INSNS)
                .saturating_add(1),
        )
        .map_err(|_| SandboxError::InvalidPolicy("seccomp x32 jump offset overflow".into()))?;
        insns.push(BpfFilterInsn {
            code: BPF_JMP_JGE_K,
            jt,
            jf: 0,
            k: X32_SYSCALL_BIT,
        });
    }
    for (idx, nr) in eperm_nrs.into_iter().enumerate() {
        let rem = eperm_len.saturating_sub(idx).saturating_sub(1);
        let jt = u8::try_from(
            rem.saturating_add(enosys_len)
                .saturating_add(CLONE_GUARD_INSNS)
                .saturating_add(1),
        )
        .map_err(|_| SandboxError::InvalidPolicy("seccomp jump offset overflow".into()))?;
        insns.push(BpfFilterInsn {
            code: BPF_JMP_JEQ_K,
            jt,
            jf: 0,
            k: nr,
        });
    }
    for (idx, nr) in enosys_nrs.into_iter().enumerate() {
        let rem = enosys_len.saturating_sub(idx).saturating_sub(1);
        let jt = u8::try_from(rem.saturating_add(CLONE_GUARD_INSNS).saturating_add(2))
            .map_err(|_| SandboxError::InvalidPolicy("seccomp jump offset overflow".into()))?;
        insns.push(BpfFilterInsn {
            code: BPF_JMP_JEQ_K,
            jt,
            jf: 0,
            k: nr,
        });
    }
    // Block namespace-creating CLONE_NEW* flags passed to SYS_clone(args[0]).
    insns.push(BpfFilterInsn {
        code: BPF_JMP_JEQ_K,
        jt: 0,
        jf: 2,
        k: arch.clone_nr(),
    });
    insns.push(BpfFilterInsn {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 16,
    });
    insns.push(BpfFilterInsn {
        code: BPF_JMP_JSET_K,
        jt: 1,
        jf: 0,
        k: CLONE_NEW_FLAGS_MASK,
    });
    insns.push(BpfFilterInsn {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW_VAL,
    });
    insns.push(BpfFilterInsn {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_EPERM,
    });
    if enosys_len > 0 {
        insns.push(BpfFilterInsn {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_ENOSYS,
        });
    }
    Ok(insns)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_seccomp_bpf(insns: &[BpfFilterInsn], arch: u32, nr: u32, arg0: u32) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        while let Some(insn) = insns.get(pc) {
            match insn.code {
                BPF_LD_W_ABS => {
                    acc = match insn.k {
                        4 => arch,
                        16 => arg0,
                        _ => nr,
                    };
                    pc = pc.saturating_add(1);
                }
                BPF_JMP_JEQ_K => {
                    let jump = if acc == insn.k { insn.jt } else { insn.jf };
                    pc = pc.saturating_add(1).saturating_add(usize::from(jump));
                }
                BPF_JMP_JGE_K => {
                    let jump = if acc >= insn.k { insn.jt } else { insn.jf };
                    pc = pc.saturating_add(1).saturating_add(usize::from(jump));
                }
                BPF_JMP_JSET_K => {
                    let jump = if (acc & insn.k) != 0 {
                        insn.jt
                    } else {
                        insn.jf
                    };
                    pc = pc.saturating_add(1).saturating_add(usize::from(jump));
                }
                BPF_RET_K => return insn.k,
                _ => return 0,
            }
        }
        0
    }

    #[test]
    fn builds_valid_seccomp_bpf_filter_rejects_unknown_and_includes_hardening_syscalls() {
        let denied = vec![
            "ptrace".into(),
            "mount".into(),
            "kexec_load".into(),
            "bpf".into(),
            "io_uring_setup".into(),
            "io_uring_enter".into(),
            "io_uring_register".into(),
            "unshare".into(),
            "setns".into(),
            "pivot_root".into(),
            "clone3".into(),
            "keyctl".into(),
        ];
        let x86_prog = build_seccomp_denylist_bpf(&denied, SeccompTargetArch::X86_64, 64).unwrap();
        assert_eq!(x86_prog.len(), 23);
        assert_eq!(
            eval_seccomp_bpf(&x86_prog, AUDIT_ARCH_X86_64, 435, 0),
            SECCOMP_RET_ERRNO_ENOSYS
        );
        assert_eq!(
            eval_seccomp_bpf(&x86_prog, AUDIT_ARCH_X86_64, 101, 0),
            SECCOMP_RET_ERRNO_EPERM
        );
        assert_eq!(
            eval_seccomp_bpf(&x86_prog, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | 0x3b, 0),
            SECCOMP_RET_ERRNO_EPERM
        );
        assert_eq!(
            eval_seccomp_bpf(&x86_prog, AUDIT_ARCH_X86_64, 56, 0x1000_0000),
            SECCOMP_RET_ERRNO_EPERM
        );
        assert_eq!(
            eval_seccomp_bpf(&x86_prog, AUDIT_ARCH_X86_64, 56, 0x003d_0f00),
            SECCOMP_RET_ALLOW_VAL
        );
        assert_eq!(
            eval_seccomp_bpf(&x86_prog, AUDIT_ARCH_X86_64, 0, 0),
            SECCOMP_RET_ALLOW_VAL
        );
        assert_eq!(
            eval_seccomp_bpf(&x86_prog, AUDIT_ARCH_AARCH64, 0, 0),
            SECCOMP_RET_KILL_PROCESS_VAL
        );

        let arm_prog = build_seccomp_denylist_bpf(&denied, SeccompTargetArch::Aarch64, 64).unwrap();
        assert_eq!(arm_prog.len(), 22);
        assert_eq!(
            eval_seccomp_bpf(&arm_prog, AUDIT_ARCH_AARCH64, 435, 0),
            SECCOMP_RET_ERRNO_ENOSYS
        );
        assert_eq!(
            eval_seccomp_bpf(&arm_prog, AUDIT_ARCH_AARCH64, 220, 0x4000_0000),
            SECCOMP_RET_ERRNO_EPERM
        );
        assert_eq!(
            eval_seccomp_bpf(&arm_prog, AUDIT_ARCH_AARCH64, 220, 0x0000_4100),
            SECCOMP_RET_ALLOW_VAL
        );
        assert!(matches!(
            build_seccomp_denylist_bpf(&["unknown_sys".into()], SeccompTargetArch::X86_64, 64),
            Err(SandboxError::InvalidPolicy(_))
        ));
    }
}
