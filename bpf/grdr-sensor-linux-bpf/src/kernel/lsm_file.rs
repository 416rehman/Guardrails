// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use aya_ebpf::{macros::lsm, programs::LsmContext};
use grdr_sensor_linux_bpf::{
    BpfProgramFamily, LayoutField, OPEN_ACCESS_MODE_MASK, OPEN_FLAG_RDONLY, OPEN_FLAG_RDWR,
    OPEN_FLAG_WRONLY, PolicyView, RingEventKind,
    abi::wire::FileOpKind,
    evaluate::{FileTarget as PolicyTarget, evaluate_file_open},
};

use crate::emit::{self, FileEvent};
use crate::kmem::{InodeId, Layout, layout};
use crate::policy::{MapPolicy, Subject, current_lineage, is_reportable};

const FMODE_READ: u32 = 0x1;
const FMODE_WRITE: u32 = 0x2;

struct FileTarget {
    id: InodeId,
    name_src: usize,
}

struct FileAccess {
    kind: RingEventKind,
    op: FileOpKind,
    write_intent: bool,
    flags: u32,
    mode: u32,
}

#[inline(always)]
const fn open_flags_from_fmode(f_mode: u32) -> u32 {
    if (f_mode & FMODE_WRITE) != 0 {
        if (f_mode & FMODE_READ) != 0 {
            OPEN_FLAG_RDWR
        } else {
            OPEN_FLAG_WRONLY
        }
    } else {
        OPEN_FLAG_RDONLY
    }
}

#[lsm(hook = "file_open")]
#[inline(always)]
pub fn lsm_file_open(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(1) != 0 {
        return ctx.arg::<i32>(1);
    }
    let file: usize = ctx.arg(0);
    let Some(layout) = layout() else { return 0 };
    let mode: u32 = layout.read(file, LayoutField::FileMode).unwrap_or(0);
    let target = layout.file_inode(file).and_then(|inode| {
        Some(FileTarget {
            id: layout.inode_id(inode)?,
            name_src: layout
                .file_dentry(file)
                .and_then(|dentry| layout.dentry_name(dentry))
                .unwrap_or(0),
        })
    });
    decide(
        target,
        &FileAccess {
            kind: RingEventKind::FileOpen,
            op: FileOpKind::Open,
            write_intent: mode & FMODE_WRITE != 0,
            flags: open_flags_from_fmode(mode),
            mode,
        },
    )
}

#[lsm(hook = "inode_create")]
#[inline(always)]
pub fn lsm_inode_create(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(3) != 0 {
        return ctx.arg::<i32>(3);
    }
    let dir: usize = ctx.arg(0);
    let dentry: usize = ctx.arg(1);
    let mode: u32 = ctx.arg(2);
    let Some(layout) = layout() else { return 0 };
    decide(
        target_of_inode(layout, dir, layout.dentry_name(dentry).unwrap_or(0)),
        &FileAccess {
            kind: RingEventKind::FileOpen,
            op: FileOpKind::Open,
            write_intent: true,
            flags: OPEN_FLAG_WRONLY,
            mode,
        },
    )
}

#[lsm(hook = "inode_unlink")]
#[inline(always)]
pub fn lsm_inode_unlink(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(2) != 0 {
        return ctx.arg::<i32>(2);
    }
    decide_dir_entry_remove(ctx.arg(0), ctx.arg(1))
}

#[lsm(hook = "inode_rename")]
#[inline(always)]
pub fn lsm_inode_rename(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(4) != 0 {
        return ctx.arg::<i32>(4);
    }
    let Some(layout) = layout() else { return 0 };
    let access = FileAccess {
        kind: RingEventKind::FileRename,
        op: FileOpKind::Rename,
        write_intent: true,
        flags: OPEN_FLAG_WRONLY,
        mode: 0,
    };
    // The entry a rename replaces and both parent directories are judged first, because renaming
    // over a protected inode or moving a protected directory defeats the protection of the moved
    // entry. Each candidate is checked against the protected set before the one full decision,
    // so a single decision path is explored per run.
    let policy = MapPolicy::for_family(BpfProgramFamily::LsmFile);
    let replaced = target_of_dentry(layout, ctx.arg(3));
    if let Some(target) = &replaced
        && policy.is_protected_target(target.id.dev, target.id.ino, 0)
    {
        return decide(replaced, &access);
    }
    let old_parent = target_of_inode(layout, ctx.arg(0), 0);
    if let Some(target) = &old_parent
        && policy.is_protected_target(target.id.dev, target.id.ino, 0)
    {
        return decide(old_parent, &access);
    }
    let new_parent = target_of_inode(layout, ctx.arg(2), 0);
    if let Some(target) = &new_parent
        && policy.is_protected_target(target.id.dev, target.id.ino, 0)
    {
        return decide(new_parent, &access);
    }
    decide(target_of_dentry(layout, ctx.arg(1)), &access)
}

#[lsm(hook = "inode_rmdir")]
#[inline(always)]
pub fn lsm_inode_rmdir(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(2) != 0 {
        return ctx.arg::<i32>(2);
    }
    decide_dir_entry_remove(ctx.arg(0), ctx.arg(1))
}

#[inline(always)]
fn decide_dir_entry_remove(dir: usize, dentry: usize) -> i32 {
    let Some(layout) = layout() else { return 0 };
    let access = FileAccess {
        kind: RingEventKind::FileUnlink,
        op: FileOpKind::Unlink,
        write_intent: true,
        flags: OPEN_FLAG_WRONLY,
        mode: 0,
    };
    let policy = MapPolicy::for_family(BpfProgramFamily::LsmFile);
    let parent = target_of_inode(layout, dir, 0);
    if let Some(target) = &parent
        && policy.is_protected_target(target.id.dev, target.id.ino, 0)
    {
        return decide(parent, &access);
    }
    decide(target_of_dentry(layout, dentry), &access)
}

#[lsm(hook = "path_truncate")]
#[inline(always)]
pub fn lsm_path_truncate(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(1) != 0 {
        return ctx.arg::<i32>(1);
    }
    let path: usize = ctx.arg(0);
    let Some(layout) = layout() else { return 0 };
    let target = layout
        .path_dentry(path)
        .and_then(|dentry| target_of_dentry(layout, dentry));
    decide(
        target,
        &FileAccess {
            kind: RingEventKind::FileOpen,
            op: FileOpKind::Open,
            write_intent: true,
            flags: OPEN_FLAG_WRONLY,
            mode: 0,
        },
    )
}

#[inline(always)]
fn target_of_inode(layout: Layout, inode: usize, name_src: usize) -> Option<FileTarget> {
    Some(FileTarget {
        id: layout.inode_id(inode)?,
        name_src,
    })
}

#[inline(always)]
fn target_of_dentry(layout: Layout, dentry: usize) -> Option<FileTarget> {
    let inode = layout.dentry_inode(dentry)?;
    target_of_inode(layout, inode, layout.dentry_name(dentry).unwrap_or(0))
}

#[inline(always)]
fn decide(target: Option<FileTarget>, access: &FileAccess) -> i32 {
    let Some(target) = target else { return 0 };
    let policy = MapPolicy::for_family(BpfProgramFamily::LsmFile);
    let subject = Subject::current();
    let lineage = current_lineage(&subject);
    let outcome = evaluate_file_open(
        &policy,
        lineage.as_ref(),
        subject.cgroup_id,
        PolicyTarget {
            dev: target.id.dev,
            ino: target.id.ino,
            path_hash: 0,
        },
        access.write_intent,
        subject.now_ns,
    );
    let watch_read = access.op == FileOpKind::Open
        && (access.flags & OPEN_ACCESS_MODE_MASK) != OPEN_FLAG_WRONLY
        && policy.is_read_watched_inode(target.id.dev, target.id.ino);
    if is_reportable(lineage.is_present(), &outcome) || watch_read {
        emit::file(
            &subject,
            outcome.verdict,
            &FileEvent {
                kind: access.kind,
                op: access.op,
                id: target.id,
                name_src: target.name_src,
                flags: access.flags,
                mode: access.mode,
            },
        );
    }
    MapPolicy::lsm_return(&outcome)
}
