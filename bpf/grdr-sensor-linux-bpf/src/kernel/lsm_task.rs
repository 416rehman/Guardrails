// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use aya_ebpf::{macros::lsm, programs::LsmContext};
use grdr_sensor_linux_bpf::{
    BpfProgramFamily, HookEvalOutcome, IpcEdgeKind, LayoutField, PolicyView, RingEventKind,
    RingEventVerdict,
    abi::{LSM_BPF_HOOK_PARAMS, LSM_BPF_HOOK_PARAMS_WITH_KERNEL_FLAG, wire::IpcOpKind},
    evaluate::{evaluate_bpf_or_module_op, evaluate_ptrace},
    frame_writer::IpcFixed,
    net_maps::evaluate_ipc_edge,
};

use crate::emit::{self, IpcEvent};
use crate::kmem::layout;
use crate::policy::{MapPolicy, Subject, current_lineage, is_reportable, session_overflowed};

#[lsm(hook = "ptrace_access_check")]
#[inline(always)]
pub fn lsm_ptrace_access_check(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(2) != 0 {
        return ctx.arg::<i32>(2);
    }
    let child: usize = ctx.arg(0);
    let Some(target) = layout().and_then(|layout| layout.task_tgid(child)) else {
        return 0;
    };
    let policy = MapPolicy::for_family(BpfProgramFamily::LsmTask);
    let subject = Subject::current();
    let lineage = current_lineage(&subject);
    let outcome = evaluate_ptrace(
        &policy,
        lineage.as_ref(),
        subject.cgroup_id,
        target,
        subject.now_ns,
    );
    finish(
        &subject,
        lineage.is_present(),
        &outcome,
        IpcEvent {
            kind: RingEventKind::TaskPtrace,
            fixed: ipc_fixed(IpcOpKind::Ptrace, target),
            detail_src: 0,
        },
    )
}

#[lsm(hook = "task_kill")]
#[inline(always)]
pub fn lsm_task_kill(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(4) != 0 {
        return ctx.arg::<i32>(4);
    }
    let victim: usize = ctx.arg(0);
    let Some(target) = layout().and_then(|layout| layout.task_tgid(victim)) else {
        return 0;
    };
    let policy = MapPolicy::for_family(BpfProgramFamily::LsmTask);
    let subject = Subject::current();
    let lineage = current_lineage(&subject);
    let protected = if policy.is_protected_tgid(target) {
        target
    } else {
        0
    };
    let outcome = evaluate_ipc_edge(
        policy.mode(),
        lineage.as_ref(),
        IpcEdgeKind::TaskKill,
        target,
        protected,
        false,
        session_overflowed(subject.cgroup_id),
    );
    finish(
        &subject,
        lineage.is_present(),
        &outcome,
        IpcEvent {
            kind: RingEventKind::TaskPtrace,
            fixed: ipc_fixed(IpcOpKind::Kill, target),
            detail_src: 0,
        },
    )
}

#[lsm(hook = "task_fix_setuid")]
#[inline(always)]
pub fn lsm_task_fix_setuid(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(3) != 0 {
        return ctx.arg::<i32>(3);
    }
    let (new_cred, old_cred): (usize, usize) = (ctx.arg(0), ctx.arg(1));
    let Some(layout) = layout() else { return 0 };
    let subject = Subject::current();
    if !current_lineage(&subject).is_present() {
        return 0;
    }
    let next_uid: u32 = layout.read(new_cred, LayoutField::CredUid).unwrap_or(0);
    let prev_uid: u32 = layout.read(old_cred, LayoutField::CredUid).unwrap_or(0);
    emit::ipc(
        &subject,
        RingEventVerdict::Observed,
        &IpcEvent {
            kind: RingEventKind::CredSetuid,
            fixed: IpcFixed {
                prev_uid,
                next_uid,
                ..ipc_fixed(IpcOpKind::Setuid, subject.task.tgid)
            },
            detail_src: 0,
        },
    );
    0
}

#[lsm(hook = "bpf")]
#[inline(always)]
pub fn lsm_bpf(ctx: LsmContext) -> i32 {
    bpf_operation(&ctx, ctx.arg::<i32>(LSM_BPF_HOOK_PARAMS))
}

#[lsm(hook = "bpf")]
#[inline(always)]
pub fn lsm_bpf_kernel_flag(ctx: LsmContext) -> i32 {
    bpf_operation(&ctx, ctx.arg::<i32>(LSM_BPF_HOOK_PARAMS_WITH_KERNEL_FLAG))
}

#[inline(always)]
fn bpf_operation(ctx: &LsmContext, earlier_result: i32) -> i32 {
    if earlier_result != 0 {
        return earlier_result;
    }
    let command: i32 = ctx.arg(0);
    let policy = MapPolicy::for_family(BpfProgramFamily::LsmTask);
    let subject = Subject::current();
    let lineage = current_lineage(&subject);
    let outcome = evaluate_bpf_or_module_op(&policy, lineage.as_ref(), subject.cgroup_id, false);
    finish(
        &subject,
        lineage.is_present(),
        &outcome,
        IpcEvent {
            kind: RingEventKind::ModuleOrBpfTamper,
            fixed: IpcFixed {
                capability_bits: u64::try_from(command).unwrap_or(0),
                ..ipc_fixed(IpcOpKind::BpfLoad, 0)
            },
            detail_src: 0,
        },
    )
}

#[lsm(hook = "kernel_module_request")]
#[inline(always)]
pub fn lsm_kernel_module_request(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(1) != 0 {
        return ctx.arg::<i32>(1);
    }
    let name_src: usize = ctx.arg(0);
    let policy = MapPolicy::for_family(BpfProgramFamily::LsmTask);
    let subject = Subject::current();
    let lineage = current_lineage(&subject);
    let outcome = evaluate_bpf_or_module_op(&policy, lineage.as_ref(), subject.cgroup_id, true);
    finish(
        &subject,
        lineage.is_present(),
        &outcome,
        IpcEvent {
            kind: RingEventKind::ModuleOrBpfTamper,
            fixed: ipc_fixed(IpcOpKind::KernelModule, 0),
            detail_src: name_src,
        },
    )
}

#[inline(always)]
fn ipc_fixed(op: IpcOpKind, target_pid: u32) -> IpcFixed {
    IpcFixed {
        op,
        target_pid,
        prev_uid: 0,
        next_uid: 0,
        cgroup_id: 0,
        capability_bits: 0,
        detail_len: 0,
    }
}

#[inline(always)]
fn finish(subject: &Subject, managed: bool, outcome: &HookEvalOutcome, event: IpcEvent) -> i32 {
    if is_reportable(managed, outcome) {
        emit::ipc(subject, outcome.verdict, &event);
    }
    MapPolicy::lsm_return(outcome)
}
