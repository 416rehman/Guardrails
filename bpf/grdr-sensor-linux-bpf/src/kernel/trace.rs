// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use aya_ebpf::{macros::raw_tracepoint, programs::RawTracePointContext};
use grdr_sensor_linux_bpf::{
    LayoutField, LineageSlot, LineageState, RingEventVerdict,
    lineage::{derive_child, detect_namespace_escape},
};

use crate::emit::{self, ExecEvent};
use crate::kmem::{Layout, layout};
use crate::maps::PROC_LINEAGE;
use crate::policy::{Subject, flag_session_overflow, lineage_of};

#[raw_tracepoint(tracepoint = "sched_process_exec")]
#[inline(always)]
pub fn tp_sched_process_exec(ctx: RawTracePointContext) -> i32 {
    on_exec(&ctx);
    0
}

#[raw_tracepoint(tracepoint = "sched_process_fork")]
#[inline(always)]
pub fn tp_sched_process_fork(ctx: RawTracePointContext) -> i32 {
    on_fork(&ctx);
    0
}

#[raw_tracepoint(tracepoint = "sched_process_exit")]
#[inline(always)]
pub fn tp_sched_process_exit(ctx: RawTracePointContext) -> i32 {
    on_exit(&ctx);
    0
}

#[inline(always)]
fn on_exec(ctx: &RawTracePointContext) -> Option<()> {
    let layout = layout()?;
    let task: usize = ctx.arg(0);
    let bprm: usize = ctx.arg(2);
    let filename_src: usize = layout.read(bprm, LayoutField::BinprmFilename)?;
    let subject = Subject::current();
    let ns = layout.task_ns_ids(task)?;
    mark_escape_after_exec(&subject, ns);
    let (argv_src, argv_end) = layout.task_argv_range(task).unwrap_or((0, 0));
    emit::exec(
        &subject,
        RingEventVerdict::Observed,
        &ExecEvent {
            ppid: layout.parent_tgid(task).unwrap_or(0),
            filename_src,
            ns,
            argv_src,
            argv_len: argv_end.saturating_sub(argv_src),
        },
    )
}

#[inline(always)]
fn mark_escape_after_exec(subject: &Subject, ns: grdr_sensor_linux_bpf::TaskNsIds) {
    let mut lineage = lineage_of(subject.task.tgid);
    if !lineage.is_present() {
        return;
    }
    if detect_namespace_escape(&lineage.entry, subject.cgroup_id, ns) {
        lineage.entry.state = LineageState::EscapedSuspect;
        let _ = PROC_LINEAGE.insert(
            &lineage.entry.tgid,
            &LineageSlot::from_entry(&lineage.entry),
            0,
        );
    }
}

#[inline(always)]
fn on_fork(ctx: &RawTracePointContext) -> Option<()> {
    let layout = layout()?;
    let parent: usize = ctx.arg(0);
    let child: usize = ctx.arg(1);
    let parent_tgid = layout.task_tgid(parent)?;
    let child_tgid = layout.task_tgid(child)?;
    if parent_tgid == child_tgid {
        return Some(());
    }
    let parent_lookup = lineage_of(parent_tgid);
    let parent_entry = parent_lookup.as_ref().filter(|entry| entry.is_managed())?;
    let entry = child_entry(layout, parent_entry, child, child_tgid);
    let recorded = PROC_LINEAGE
        .insert(&child_tgid, &LineageSlot::from_entry(&entry), 0)
        .is_ok();
    if !recorded {
        flag_session_overflow(parent_entry.cgroup_id, Subject::current().now_ns);
    }
    Some(())
}

#[inline(always)]
/// The child cgroup and namespaces come from the child task, so `CLONE_INTO_CGROUP` and
/// `CLONE_NEW*` are seen at once. A child that cannot be read is recorded as an escape.
fn child_entry(
    layout: Layout,
    parent: &grdr_sensor_linux_bpf::ProcLineageEntry,
    child: usize,
    child_tgid: u32,
) -> grdr_sensor_linux_bpf::ProcLineageEntry {
    match layout.task_cgroup_id(child).zip(layout.task_ns_ids(child)) {
        Some((cgroup_id, ns)) => derive_child(parent, child_tgid, cgroup_id, ns),
        None => {
            let mut entry = derive_child(parent, child_tgid, parent.cgroup_id, parent.ns);
            entry.state = LineageState::EscapedSuspect;
            entry
        }
    }
}

#[inline(always)]
fn on_exit(ctx: &RawTracePointContext) -> Option<()> {
    let layout = layout()?;
    let task: usize = ctx.arg(0);
    if !layout.task_group_dead(task)? {
        return Some(());
    }
    let tgid = layout.task_tgid(task)?;
    let lookup = lineage_of(tgid);
    lookup.as_ref().filter(|entry| entry.is_managed())?;
    PROC_LINEAGE.remove(&tgid).ok()?;
    emit::proc_exit(&Subject::current())
}
