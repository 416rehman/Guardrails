// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use aya_ebpf::{macros::lsm, programs::LsmContext};
use grdr_sensor_linux_bpf::{
    BpfProgramFamily, LayoutField, TaskNsIds, evaluate::evaluate_execve, inode_expectation_hash,
};

use crate::emit::{self, ExecEvent};
use crate::kmem::layout;
use crate::policy::{MapPolicy, Subject, current_lineage, is_reportable};

#[lsm(hook = "bprm_check_security")]
#[inline(always)]
pub fn lsm_bprm_check_security(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(1) != 0 {
        return ctx.arg::<i32>(1);
    }
    let bprm: usize = ctx.arg(0);
    let Some(layout) = layout() else { return 0 };
    let Some(id) = layout
        .follow(bprm, LayoutField::BinprmFile)
        .and_then(|file| layout.file_inode(file))
        .and_then(|inode| layout.inode_id(inode))
    else {
        return 0;
    };
    let policy = MapPolicy::for_family(BpfProgramFamily::LsmExec);
    let subject = Subject::current();
    let lineage = current_lineage(&subject);
    let outcome = evaluate_execve(
        &policy,
        lineage.as_ref(),
        subject.cgroup_id,
        inode_expectation_hash(id.dev, id.ino),
        subject.now_ns,
    );
    if is_reportable(lineage.is_present(), &outcome)
        && let Some(filename_src) = layout.read::<usize>(bprm, LayoutField::BinprmFilename)
    {
        emit::exec(
            &subject,
            outcome.verdict,
            &ExecEvent {
                ppid: 0,
                filename_src,
                ns: TaskNsIds::default(),
                argv_src: 0,
                argv_len: 0,
            },
        );
    }
    MapPolicy::lsm_return(&outcome)
}
