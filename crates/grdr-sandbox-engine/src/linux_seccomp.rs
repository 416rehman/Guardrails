// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

use crate::SandboxError;
use crate::seccomp_catalogue::{SeccompAction, SeccompCatalogue};
use crate::seccomp_sockets::SocketCatalogue;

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
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7FC0_0000;
pub(crate) const BPF_ALU_AND_K: u16 = 0x54;
const MSG_FASTOPEN: u32 = 0x2000_0000;
const DATA_ARG0: u32 = 16;
const DATA_ARG_STRIDE: u32 = 8;
const DATA_HIGH_WORD: u32 = 4;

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
    SeccompCatalogue::embedded()
        .ok()?
        .lookup(name)
        .and_then(|syscall| syscall.number(arch))
}

pub fn build_seccomp_denylist_bpf(
    denied_syscalls: &[String],
    arch: SeccompTargetArch,
    max_rules: usize,
) -> Result<Vec<BpfFilterInsn>, SandboxError> {
    build_seccomp_filter(denied_syscalls, &[], arch, max_rules)
}

/// Denied syscalls fail with the errno their catalogue entry names; a notify or argument syscall
/// in the denied list fails with EPERM on every call, and `clone` (`namespace_flags`) fails only
/// when it carries a `CLONE_NEW*` flag. `notify_syscalls` return `SECCOMP_RET_USER_NOTIF`, which
/// only works when the launch installs the filter with a listener descriptor; installed any other
/// way the kernel answers those calls with ENOSYS.
pub fn build_seccomp_filter(
    denied_syscalls: &[String],
    notify_syscalls: &[String],
    arch: SeccompTargetArch,
    max_rules: usize,
) -> Result<Vec<BpfFilterInsn>, SandboxError> {
    if max_rules == 0 {
        return Err(SandboxError::InvalidPolicy(
            "seccomp max_rules limit must be > 0".into(),
        ));
    }
    if denied_syscalls.len().saturating_add(notify_syscalls.len()) > max_rules {
        return Err(SandboxError::InvalidPolicy(format!(
            "seccomp syscall count exceeds {max_rules}"
        )));
    }
    let catalogue = SeccompCatalogue::embedded()?;
    let mut rules: Vec<(u32, SeccompAction)> = Vec::new();
    let mut clone_guard = false;
    for (names, notify) in [(denied_syscalls, false), (notify_syscalls, true)] {
        for name in names {
            let Some(syscall) = catalogue.lookup(name) else {
                return Err(SandboxError::InvalidPolicy(format!(
                    "unknown seccomp syscall `{name}` for {arch:?}"
                )));
            };
            let action = match (syscall.action, notify) {
                (SeccompAction::NamespaceFlags, false) => {
                    clone_guard = true;
                    continue;
                }
                (SeccompAction::Notify, true) => SeccompAction::Notify,
                (SeccompAction::Notify | SeccompAction::Argument, false) => SeccompAction::Eperm,
                (action @ (SeccompAction::Eperm | SeccompAction::Enosys), false) => action,
                (action, true) => {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "seccomp syscall `{name}` is {action:?}, which cannot go to the supervisor"
                    )));
                }
            };
            let Some(nr) = syscall.number(arch) else {
                return Err(SandboxError::InvalidPolicy(format!(
                    "unknown seccomp syscall `{name}` for {arch:?}"
                )));
            };
            if !rules.iter().any(|(known, _)| *known == nr) {
                rules.push((nr, action));
            }
        }
    }
    if rules.is_empty() && !clone_guard {
        return Err(SandboxError::InvalidPolicy(
            "seccomp syscall list cannot be empty when filter is required".into(),
        ));
    }
    emit_filter(&rules, clone_guard, arch)
}

/// Offset in `seccomp_data` of the low word of argument `index`.
pub(crate) const fn arg_word(index: u32) -> u32 {
    DATA_ARG0.saturating_add(index.saturating_mul(DATA_ARG_STRIDE))
}

/// The syscalls the notify filter decides by argument, with their numbers on one architecture.
struct ArgumentCalls {
    socket: u32,
    sendto: u32,
    sendmsg: u32,
    sendmmsg: u32,
}

impl ArgumentCalls {
    fn lookup(catalogue: &SeccompCatalogue, arch: SeccompTargetArch) -> Result<Self, SandboxError> {
        let number = |name: &str| {
            catalogue
                .lookup(name)
                .filter(|syscall| syscall.action == SeccompAction::Argument)
                .and_then(|syscall| syscall.number(arch))
                .ok_or_else(|| {
                    SandboxError::InvalidPolicy(format!(
                        "`{name}` is not an argument syscall on {arch:?}"
                    ))
                })
        };
        Ok(Self {
            socket: number("socket")?,
            sendto: number("sendto")?,
            sendmsg: number("sendmsg")?,
            sendmmsg: number("sendmmsg")?,
        })
    }
}

/// The filter of a launch that owns a listener. It hands the named calls to the supervisor and
/// decides four more by argument. `socket` is an allowlist (`packs/lists/seccomp-sockets.yaml`):
/// anything it does not name, datagram, raw, SCTP, RDS, TIPC and VSOCK sockets included, fails
/// with `EPERM`, so the stream sockets that remain can only reach what `connect` is allowed to.
/// `sendto` goes to the supervisor when it names an address, and `MSG_FASTOPEN`, which connects
/// without a `connect` call, is refused on `sendto`, `sendmsg` and `sendmmsg`. Everything else is
/// allowed. The filter sits above the launcher's own filters and runs before the exec of the
/// namespace wrapper, so it carries no `clone` guard that would stop the wrapper building its
/// namespaces; the denylist the wrapper installs later keeps it.
pub fn build_seccomp_notify_filter(
    notify_syscalls: &[String],
    arch: SeccompTargetArch,
    max_rules: usize,
) -> Result<Vec<BpfFilterInsn>, SandboxError> {
    if notify_syscalls.is_empty() || notify_syscalls.len() > max_rules {
        return Err(SandboxError::InvalidPolicy(format!(
            "seccomp notify list must hold between 1 and {max_rules} syscalls"
        )));
    }
    let catalogue = SeccompCatalogue::embedded()?;
    let mut numbers: Vec<u32> = Vec::with_capacity(notify_syscalls.len());
    for name in notify_syscalls {
        let nr = catalogue
            .lookup(name)
            .filter(|syscall| syscall.action == SeccompAction::Notify)
            .and_then(|syscall| syscall.number(arch))
            .ok_or_else(|| {
                SandboxError::InvalidPolicy(format!("`{name}` is not a notify syscall on {arch:?}"))
            })?;
        if !numbers.contains(&nr) {
            numbers.push(nr);
        }
    }
    let calls = ArgumentCalls::lookup(catalogue, arch)?;
    let socket_block = SocketCatalogue::embedded()?.assemble()?;
    let layout = NotifyLayout::new(arch, numbers.len(), socket_block.len());
    let mut insns = Vec::with_capacity(layout.notify_at.saturating_add(1));
    insns.push(insn(BPF_LD_W_ABS, 0, 0, 4));
    insns.push(insn(BPF_JMP_JEQ_K, 1, 0, arch.audit_arch()));
    insns.push(insn(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS_VAL));
    insns.push(insn(BPF_LD_W_ABS, 0, 0, 0));
    if layout.x32_guard == 1 {
        insns.push(insn(
            BPF_JMP_JGE_K,
            jump_to(insns.len(), layout.kill_at)?,
            0,
            X32_SYSCALL_BIT,
        ));
    }
    for nr in &numbers {
        insns.push(insn(
            BPF_JMP_JEQ_K,
            jump_to(insns.len(), layout.notify_at)?,
            0,
            *nr,
        ));
    }
    for (nr, block_at) in [
        (calls.sendto, layout.sendto_at),
        (calls.sendmsg, layout.fastopen_arg2_at),
        (calls.sendmmsg, layout.fastopen_arg3_at),
        (calls.socket, layout.socket_at),
    ] {
        insns.push(insn(BPF_JMP_JEQ_K, jump_to(insns.len(), block_at)?, 0, nr));
    }
    insns.push(insn(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW_VAL));
    layout.emit_blocks(&mut insns, &socket_block)?;
    insns.push(insn(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW_VAL));
    insns.push(insn(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM));
    insns.push(insn(BPF_RET_K, 0, 0, SECCOMP_RET_USER_NOTIF));
    if layout.x32_guard == 1 {
        insns.push(insn(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS_VAL));
    }
    Ok(insns)
}

/// Where each block of the notify filter starts. Jumps only go forward, so the returns the blocks
/// end in come last and every block jumps to them. An x32 call kills the process, as it does in
/// the denylist filter.
struct NotifyLayout {
    x32_guard: usize,
    sendto_at: usize,
    fastopen_arg2_at: usize,
    fastopen_arg3_at: usize,
    socket_at: usize,
    allow_at: usize,
    eperm_at: usize,
    notify_at: usize,
    kill_at: usize,
}

impl NotifyLayout {
    const SENDTO_LEN: usize = 6;
    const FASTOPEN_LEN: usize = 2;
    const ARGUMENT_CALLS: usize = 4;

    fn new(arch: SeccompTargetArch, notify_calls: usize, socket_len: usize) -> Self {
        let x32_guard = usize::from(arch == SeccompTargetArch::X86_64);
        let dispatch_end = 4usize
            .saturating_add(x32_guard)
            .saturating_add(notify_calls)
            .saturating_add(Self::ARGUMENT_CALLS);
        let sendto_at = dispatch_end.saturating_add(1);
        let fastopen_arg2_at = sendto_at.saturating_add(Self::SENDTO_LEN);
        let fastopen_arg3_at = fastopen_arg2_at.saturating_add(Self::FASTOPEN_LEN);
        let socket_at = fastopen_arg3_at.saturating_add(Self::FASTOPEN_LEN);
        let allow_at = socket_at.saturating_add(socket_len);
        Self {
            x32_guard,
            sendto_at,
            fastopen_arg2_at,
            fastopen_arg3_at,
            socket_at,
            allow_at,
            eperm_at: allow_at.saturating_add(1),
            notify_at: allow_at.saturating_add(2),
            kill_at: allow_at.saturating_add(3),
        }
    }

    fn emit_blocks(
        &self,
        insns: &mut Vec<BpfFilterInsn>,
        socket_block: &[BpfFilterInsn],
    ) -> Result<(), SandboxError> {
        let to = |insns: &Vec<BpfFilterInsn>, target: usize| jump_to(insns.len(), target);
        // sendto: refuse the fast-open flag, then notify when the address word is not zero.
        insns.push(insn(BPF_LD_W_ABS, 0, 0, arg_word(3)));
        insns.push(insn(
            BPF_JMP_JSET_K,
            to(insns, self.eperm_at)?,
            0,
            MSG_FASTOPEN,
        ));
        insns.push(insn(BPF_LD_W_ABS, 0, 0, arg_word(4)));
        insns.push(insn(BPF_JMP_JEQ_K, 0, to(insns, self.notify_at)?, 0));
        insns.push(insn(
            BPF_LD_W_ABS,
            0,
            0,
            arg_word(4).saturating_add(DATA_HIGH_WORD),
        ));
        insns.push(insn(
            BPF_JMP_JEQ_K,
            to(insns, self.allow_at)?,
            to(insns, self.notify_at)?,
            0,
        ));
        // sendmsg and sendmmsg: the flags are argument 2 and argument 3.
        for flags_arg in [2, 3] {
            insns.push(insn(BPF_LD_W_ABS, 0, 0, arg_word(flags_arg)));
            insns.push(insn(
                BPF_JMP_JSET_K,
                to(insns, self.eperm_at)?,
                to(insns, self.allow_at)?,
                MSG_FASTOPEN,
            ));
        }
        // socket: the allowlist, which returns on every path.
        insns.extend_from_slice(socket_block);
        Ok(())
    }
}

fn insn(code: u16, jt: u8, jf: u8, k: u32) -> BpfFilterInsn {
    BpfFilterInsn { code, jt, jf, k }
}

pub(crate) fn jump_to(from: usize, to: usize) -> Result<u8, SandboxError> {
    to.checked_sub(from.saturating_add(1))
        .and_then(|distance| u8::try_from(distance).ok())
        .ok_or_else(|| SandboxError::InvalidPolicy("seccomp jump offset overflow".into()))
}

/// Layout: arch check, syscall number, x32 refusal (x86_64), one compare per rule, the
/// `CLONE_NEW*` guard when the list names `clone`, then the return instructions each jump lands
/// on. An x32 call kills the process: an x86_64 program has no reason to make one, and its numbers
/// would slip past every compare that follows.
fn emit_filter(
    rules: &[(u32, SeccompAction)],
    clone_guard: bool,
    arch: SeccompTargetArch,
) -> Result<Vec<BpfFilterInsn>, SandboxError> {
    const CLONE_GUARD_LEN: usize = 3;
    let has = |wanted: SeccompAction| rules.iter().any(|(_, action)| *action == wanted);
    let x32_guard = usize::from(arch == SeccompTargetArch::X86_64);
    let rules_start = 4usize.saturating_add(x32_guard);
    let guard_start = rules_start.saturating_add(rules.len());
    let allow_at = guard_start.saturating_add(if clone_guard { CLONE_GUARD_LEN } else { 0 });
    let eperm_at = allow_at.saturating_add(1);
    let enosys_at = eperm_at.saturating_add(1);
    let notify_at = enosys_at.saturating_add(usize::from(has(SeccompAction::Enosys)));
    let kill_at = notify_at.saturating_add(usize::from(has(SeccompAction::Notify)));
    let target = |action: SeccompAction| match action {
        SeccompAction::Eperm => eperm_at,
        SeccompAction::Enosys => enosys_at,
        SeccompAction::Notify | SeccompAction::Argument | SeccompAction::NamespaceFlags => {
            notify_at
        }
    };

    let mut insns = Vec::with_capacity(kill_at.saturating_add(1));
    insns.push(insn(BPF_LD_W_ABS, 0, 0, 4));
    insns.push(insn(BPF_JMP_JEQ_K, 1, 0, arch.audit_arch()));
    insns.push(insn(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS_VAL));
    insns.push(insn(BPF_LD_W_ABS, 0, 0, 0));
    if x32_guard == 1 {
        insns.push(insn(
            BPF_JMP_JGE_K,
            jump_to(insns.len(), kill_at)?,
            0,
            X32_SYSCALL_BIT,
        ));
    }
    for (nr, action) in rules {
        insns.push(insn(
            BPF_JMP_JEQ_K,
            jump_to(insns.len(), target(*action))?,
            0,
            *nr,
        ));
    }
    if clone_guard {
        // A clone with any CLONE_NEW* flag creates a namespace, so it fails like the denied calls.
        insns.push(insn(BPF_JMP_JEQ_K, 0, 2, arch.clone_nr()));
        insns.push(insn(BPF_LD_W_ABS, 0, 0, arg_word(0)));
        insns.push(insn(BPF_JMP_JSET_K, 1, 0, CLONE_NEW_FLAGS_MASK));
    }
    insns.push(insn(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW_VAL));
    insns.push(insn(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM));
    if has(SeccompAction::Enosys) {
        insns.push(insn(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_ENOSYS));
    }
    if has(SeccompAction::Notify) {
        insns.push(insn(BPF_RET_K, 0, 0, SECCOMP_RET_USER_NOTIF));
    }
    if x32_guard == 1 {
        insns.push(insn(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS_VAL));
    }
    Ok(insns)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_seccomp_bpf(insns: &[BpfFilterInsn], arch: u32, nr: u32, arg0: u32) -> u32 {
        eval_with_args(insns, arch, nr, [u64::from(arg0), 0, 0, 0, 0, 0])
    }

    /// Runs the program the way the kernel does over a `seccomp_data` of this call.
    fn eval_with_args(insns: &[BpfFilterInsn], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        let word = |offset: u32| -> u32 {
            match offset {
                0 => nr,
                4 => arch,
                8..=15 => 0,
                _ => {
                    let into_args = offset.saturating_sub(16);
                    let index = usize::try_from(into_args / 8).unwrap();
                    let value = args[index];
                    if into_args % 8 == 4 {
                        u32::try_from(value >> 32).unwrap()
                    } else {
                        u32::try_from(value & 0xffff_ffff).unwrap()
                    }
                }
            }
        };
        let mut pc = 0usize;
        let mut acc = 0u32;
        while let Some(insn) = insns.get(pc) {
            match insn.code {
                BPF_LD_W_ABS => {
                    acc = word(insn.k);
                    pc = pc.saturating_add(1);
                }
                BPF_ALU_AND_K => {
                    acc &= insn.k;
                    pc = pc.saturating_add(1);
                }
                BPF_JMP_JEQ_K | BPF_JMP_JGE_K | BPF_JMP_JSET_K => {
                    let taken = match insn.code {
                        BPF_JMP_JEQ_K => acc == insn.k,
                        BPF_JMP_JGE_K => acc >= insn.k,
                        _ => acc & insn.k != 0,
                    };
                    let jump = if taken { insn.jt } else { insn.jf };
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
            "clone".into(),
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
        assert_eq!(x86_prog.len(), 24);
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
            SECCOMP_RET_KILL_PROCESS_VAL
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

    #[test]
    fn the_default_denylist_refuses_x32_calls_the_new_mount_api_and_namespace_clones() {
        let catalogue = SeccompCatalogue::embedded().unwrap();
        let denied: Vec<String> = catalogue.default_denied().map(str::to_string).collect();
        let mut guarded = denied.clone();
        guarded.push("clone".into());
        for arch in [SeccompTargetArch::X86_64, SeccompTargetArch::Aarch64] {
            let prog = build_seccomp_denylist_bpf(&denied, arch, 64).unwrap();
            let guarded_prog = build_seccomp_denylist_bpf(&guarded, arch, 64).unwrap();
            let audit = arch.audit_arch();
            for name in [
                "open_tree",
                "move_mount",
                "fsopen",
                "fsconfig",
                "fsmount",
                "fspick",
                "mount_setattr",
                "userfaultfd",
                "mount",
                "unshare",
                "setns",
            ] {
                let nr = lookup_seccomp_syscall_nr(name, arch).unwrap();
                assert_eq!(
                    eval_seccomp_bpf(&prog, audit, nr, 0),
                    SECCOMP_RET_ERRNO_EPERM,
                    "{name} on {arch:?}"
                );
            }
            let memfd = lookup_seccomp_syscall_nr("memfd_create", arch).unwrap();
            assert_eq!(
                eval_seccomp_bpf(&prog, audit, memfd, 0),
                SECCOMP_RET_ALLOW_VAL,
                "runtimes of agent launches use memfd_create; the engine profile denies it"
            );
            for flag in [
                0x0002_0000,
                0x1000_0000,
                0x2000_0000,
                0x4000_0000,
                0x0800_0000,
            ] {
                assert_eq!(
                    eval_seccomp_bpf(&guarded_prog, audit, arch.clone_nr(), flag),
                    SECCOMP_RET_ERRNO_EPERM,
                    "clone flag {flag:#x} on {arch:?}"
                );
                assert_eq!(
                    eval_seccomp_bpf(&prog, audit, arch.clone_nr(), flag),
                    SECCOMP_RET_ALLOW_VAL,
                    "agent launches carry no clone guard"
                );
            }
            assert_eq!(
                eval_seccomp_bpf(&guarded_prog, audit, arch.clone_nr(), 0x003d_0f00),
                SECCOMP_RET_ALLOW_VAL
            );
        }
        let x86 = build_seccomp_denylist_bpf(&denied, SeccompTargetArch::X86_64, 64).unwrap();
        for nr in [0x3b, 428, 430, 56, 0] {
            assert_eq!(
                eval_seccomp_bpf(&x86, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | nr, 0),
                SECCOMP_RET_KILL_PROCESS_VAL,
                "x32 call {nr}"
            );
        }
    }

    #[test]
    fn notify_syscalls_return_user_notif_and_the_rest_keep_their_errno() {
        let denied = vec!["ptrace".into(), "clone3".into()];
        let notify = vec!["connect".into(), "bind".into()];
        for (arch, audit, connect, bind, ptrace) in [
            (SeccompTargetArch::X86_64, AUDIT_ARCH_X86_64, 42, 49, 101),
            (
                SeccompTargetArch::Aarch64,
                AUDIT_ARCH_AARCH64,
                203,
                200,
                117,
            ),
        ] {
            let prog = build_seccomp_filter(&denied, &notify, arch, 64).unwrap();
            assert_eq!(
                eval_seccomp_bpf(&prog, audit, connect, 0),
                SECCOMP_RET_USER_NOTIF
            );
            assert_eq!(
                eval_seccomp_bpf(&prog, audit, bind, 0),
                SECCOMP_RET_USER_NOTIF
            );
            assert_eq!(
                eval_seccomp_bpf(&prog, audit, ptrace, 0),
                SECCOMP_RET_ERRNO_EPERM
            );
            assert_eq!(
                eval_seccomp_bpf(&prog, audit, 435, 0),
                SECCOMP_RET_ERRNO_ENOSYS
            );
            assert_eq!(eval_seccomp_bpf(&prog, audit, 0, 0), SECCOMP_RET_ALLOW_VAL);
        }
    }

    #[test]
    fn the_notify_filter_hands_over_only_the_named_calls_and_has_no_clone_guard() {
        for (arch, audit, connect, bind, clone) in [
            (SeccompTargetArch::X86_64, AUDIT_ARCH_X86_64, 42, 49, 56),
            (
                SeccompTargetArch::Aarch64,
                AUDIT_ARCH_AARCH64,
                203,
                200,
                220,
            ),
        ] {
            let prog = build_seccomp_notify_filter(&["connect".into()], arch, 8).unwrap();
            assert_eq!(
                eval_seccomp_bpf(&prog, audit, connect, 0),
                SECCOMP_RET_USER_NOTIF
            );
            assert_eq!(
                eval_seccomp_bpf(&prog, audit, bind, 0),
                SECCOMP_RET_ALLOW_VAL
            );
            assert_eq!(
                eval_seccomp_bpf(&prog, audit, clone, 0x1000_0000),
                SECCOMP_RET_ALLOW_VAL
            );
        }
        let x86 =
            build_seccomp_notify_filter(&["connect".into()], SeccompTargetArch::X86_64, 8).unwrap();
        assert_eq!(
            eval_seccomp_bpf(&x86, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | 42, 0),
            SECCOMP_RET_KILL_PROCESS_VAL
        );
        assert_eq!(
            eval_seccomp_bpf(&x86, AUDIT_ARCH_AARCH64, 42, 0),
            SECCOMP_RET_KILL_PROCESS_VAL
        );
    }

    const FASTOPEN: u64 = 0x2000_0000;

    fn notify_filter(arch: SeccompTargetArch) -> Vec<BpfFilterInsn> {
        build_seccomp_notify_filter(&["connect".into()], arch, 8).unwrap()
    }

    /// (arch, audit value, socket, sendto, sendmsg, sendmmsg)
    const ARGUMENT_CALLS: [(SeccompTargetArch, u32, u32, u32, u32, u32); 2] = [
        (
            SeccompTargetArch::X86_64,
            AUDIT_ARCH_X86_64,
            41,
            44,
            46,
            307,
        ),
        (
            SeccompTargetArch::Aarch64,
            AUDIT_ARCH_AARCH64,
            198,
            206,
            211,
            269,
        ),
    ];

    #[test]
    fn sendto_goes_to_the_supervisor_only_when_it_names_an_address() {
        for (arch, audit, _, sendto, _, _) in ARGUMENT_CALLS {
            let prog = notify_filter(arch);
            let call = |args: [u64; 6]| eval_with_args(&prog, audit, sendto, args);
            assert_eq!(call([3, 0, 0, 0, 0, 0]), SECCOMP_RET_ALLOW_VAL);
            assert_eq!(call([3, 0, 0, 0, 0xdead_beef, 16]), SECCOMP_RET_USER_NOTIF);
            assert_eq!(
                call([3, 0, 0, 0, 0x7f00_0000_0000, 16]),
                SECCOMP_RET_USER_NOTIF,
                "an address above 32 bits is still an address"
            );
            assert_eq!(
                call([3, 0, 0, FASTOPEN, 0, 0]),
                SECCOMP_RET_ERRNO_EPERM,
                "fast open connects without a connect call"
            );
        }
    }

    #[test]
    fn sendmsg_and_sendmmsg_refuse_fast_open_and_nothing_else() {
        for (arch, audit, _, _, sendmsg, sendmmsg) in ARGUMENT_CALLS {
            let prog = notify_filter(arch);
            assert_eq!(
                eval_with_args(&prog, audit, sendmsg, [3, 0, FASTOPEN, 0, 0, 0]),
                SECCOMP_RET_ERRNO_EPERM
            );
            assert_eq!(
                eval_with_args(&prog, audit, sendmsg, [3, 0, 0x4000, 0, 0, 0]),
                SECCOMP_RET_ALLOW_VAL
            );
            assert_eq!(
                eval_with_args(&prog, audit, sendmmsg, [3, 0, 4, FASTOPEN, 0, 0]),
                SECCOMP_RET_ERRNO_EPERM
            );
            assert_eq!(
                eval_with_args(&prog, audit, sendmmsg, [3, 0, 4, 0, 0, 0]),
                SECCOMP_RET_ALLOW_VAL
            );
        }
    }

    #[test]
    fn only_the_listed_sockets_can_be_made() {
        const NONBLOCK_CLOEXEC: u64 = 0x80800;
        const UNIX: u64 = 1;
        const INET: u64 = 2;
        const INET6: u64 = 10;
        const NETLINK: u64 = 16;
        const STREAM: u64 = 1;
        const DGRAM: u64 = 2;
        const RAW: u64 = 3;
        const SEQPACKET: u64 = 5;
        for (arch, audit, socket, _, _, _) in ARGUMENT_CALLS {
            let prog = notify_filter(arch);
            let call = |domain: u64, kind: u64, protocol: u64| {
                eval_with_args(&prog, audit, socket, [domain, kind, protocol, 0, 0, 0])
            };
            let allowed = [
                (UNIX, STREAM, 0),
                (UNIX, SEQPACKET, 0),
                (UNIX, STREAM | NONBLOCK_CLOEXEC, 0),
                (INET, STREAM, 0),
                (INET, STREAM, 6),
                (INET, STREAM, 262),
                (INET6, STREAM | NONBLOCK_CLOEXEC, 6),
                (NETLINK, RAW, 0),
                (NETLINK, DGRAM, 15),
            ];
            for (domain, kind, protocol) in allowed {
                assert_eq!(
                    call(domain, kind, protocol),
                    SECCOMP_RET_ALLOW_VAL,
                    "domain {domain} type {kind} protocol {protocol}"
                );
            }
            let refused = [
                (UNIX, DGRAM, 0),
                (INET, DGRAM, 0),
                (INET6, DGRAM, 17),
                (INET, RAW, 0),
                (INET, SEQPACKET, 132),
                (INET, STREAM, 132),
                (INET6, SEQPACKET, 132),
                (INET, STREAM, 17),
                (21, SEQPACKET, 0),
                (30, STREAM, 0),
                (40, STREAM, 0),
                (17, RAW, 0),
                (38, SEQPACKET, 0),
            ];
            for (domain, kind, protocol) in refused {
                assert_eq!(
                    call(domain, kind, protocol),
                    SECCOMP_RET_ERRNO_EPERM,
                    "domain {domain} type {kind} protocol {protocol}"
                );
            }
        }
    }

    #[test]
    fn the_notify_filter_refuses_an_empty_list_a_denied_call_and_too_many_rules() {
        let arch = SeccompTargetArch::X86_64;
        assert!(build_seccomp_notify_filter(&[], arch, 8).is_err());
        assert!(build_seccomp_notify_filter(&["ptrace".into()], arch, 8).is_err());
        assert!(build_seccomp_notify_filter(&["nonesuch".into()], arch, 8).is_err());
        assert!(build_seccomp_notify_filter(&["connect".into(), "bind".into()], arch, 1).is_err());
    }

    #[test]
    fn a_syscall_is_refused_in_the_list_its_action_does_not_fit() {
        let arch = SeccompTargetArch::X86_64;
        assert!(build_seccomp_filter(&["ptrace".into()], &["ptrace".into()], arch, 64).is_err());
        assert!(build_seccomp_filter(&[], &["socket".into()], arch, 64).is_err());
        assert!(build_seccomp_filter(&[], &["clone".into()], arch, 64).is_err());
        assert!(build_seccomp_filter(&["ptrace".into()], &["connect".into()], arch, 1).is_err());
    }

    #[test]
    fn a_denylist_refuses_socket_calls_outright_and_guards_clone_only_when_named() {
        for (arch, audit, socket, connect, clone) in [
            (SeccompTargetArch::X86_64, AUDIT_ARCH_X86_64, 41, 42, 56),
            (
                SeccompTargetArch::Aarch64,
                AUDIT_ARCH_AARCH64,
                198,
                203,
                220,
            ),
        ] {
            let denied = vec!["socket".into(), "connect".into(), "ptrace".into()];
            let prog = build_seccomp_denylist_bpf(&denied, arch, 64).unwrap();
            for nr in [socket, connect] {
                assert_eq!(
                    eval_seccomp_bpf(&prog, audit, nr, 1),
                    SECCOMP_RET_ERRNO_EPERM
                );
            }
            assert_eq!(
                eval_seccomp_bpf(&prog, audit, clone, 0x1000_0000),
                SECCOMP_RET_ALLOW_VAL,
                "no clone guard unless the list names clone"
            );
            let guard_only = build_seccomp_denylist_bpf(&["clone".into()], arch, 64).unwrap();
            assert_eq!(
                eval_seccomp_bpf(&guard_only, audit, clone, 0x1000_0000),
                SECCOMP_RET_ERRNO_EPERM
            );
            assert_eq!(
                eval_seccomp_bpf(&guard_only, audit, clone, 0x003d_0f00),
                SECCOMP_RET_ALLOW_VAL
            );
        }
    }
}
