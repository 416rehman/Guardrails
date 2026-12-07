// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use aya_ebpf::helpers::bpf_probe_read_kernel;
use grdr_sensor_linux_bpf::{KernelLayout, LayoutField, TaskNsIds};

use crate::maps::KERNEL_LAYOUT;

#[derive(Clone, Copy)]
pub struct Layout(&'static KernelLayout);

#[derive(Clone, Copy)]
pub struct InodeId {
    pub dev: u64,
    pub ino: u64,
}

#[inline(always)]
pub fn layout() -> Option<Layout> {
    KERNEL_LAYOUT
        .get(0)
        .filter(|layout| layout.is_ready())
        .map(Layout)
}

#[inline(always)]
pub fn read_at<T>(addr: usize) -> Option<T> {
    // SAFETY: bpf_probe_read_kernel faults safely on an invalid address and returns an error.
    unsafe { bpf_probe_read_kernel(addr as *const T) }.ok()
}

impl Layout {
    #[inline(always)]
    fn offset(self, field: LayoutField) -> Option<usize> {
        self.0
            .offset(field)
            .and_then(|offset| usize::try_from(offset).ok())
    }

    #[inline(always)]
    pub fn field_addr(self, base: usize, field: LayoutField) -> Option<usize> {
        base.checked_add(self.offset(field)?)
    }

    #[inline(always)]
    pub fn read<T>(self, base: usize, field: LayoutField) -> Option<T> {
        read_at(self.field_addr(base, field)?)
    }

    #[inline(always)]
    pub fn follow(self, base: usize, field: LayoutField) -> Option<usize> {
        let target: usize = self.read(base, field)?;
        (target != 0).then_some(target)
    }

    #[inline(always)]
    pub fn inode_id(self, inode: usize) -> Option<InodeId> {
        let ino: u64 = self.read(inode, LayoutField::InodeIno)?;
        let superblock = self.follow(inode, LayoutField::InodeSb)?;
        let dev: u32 = self.read(superblock, LayoutField::SuperBlockDev)?;
        Some(InodeId {
            dev: u64::from(dev),
            ino,
        })
    }

    #[inline(always)]
    pub fn file_inode(self, file: usize) -> Option<usize> {
        self.follow(file, LayoutField::FileInode)
    }

    #[inline(always)]
    pub fn file_dentry(self, file: usize) -> Option<usize> {
        let path = self.field_addr(file, LayoutField::FilePath)?;
        self.follow(path, LayoutField::PathDentry)
    }

    #[inline(always)]
    pub fn unix_sock_dentry(self, sock: usize) -> Option<usize> {
        let path = self.field_addr(sock, LayoutField::UnixSockPath)?;
        self.follow(path, LayoutField::PathDentry)
    }

    #[inline(always)]
    pub fn dentry_inode(self, dentry: usize) -> Option<usize> {
        self.follow(dentry, LayoutField::DentryInode)
    }

    #[inline(always)]
    pub fn path_dentry(self, path: usize) -> Option<usize> {
        self.follow(path, LayoutField::PathDentry)
    }

    #[inline(always)]
    pub fn dentry_name(self, dentry: usize) -> Option<usize> {
        let qstr = self.field_addr(dentry, LayoutField::DentryName)?;
        self.follow(qstr, LayoutField::QstrName)
    }

    #[inline(always)]
    pub fn task_tgid(self, task: usize) -> Option<u32> {
        self.read(task, LayoutField::TaskTgid)
    }

    #[inline(always)]
    pub fn parent_tgid(self, task: usize) -> Option<u32> {
        let parent = self.follow(task, LayoutField::TaskRealParent)?;
        self.task_tgid(parent)
    }

    #[inline(always)]
    /// True once the last thread of the task's group is exiting, not when only the leader is.
    pub fn task_group_dead(self, task: usize) -> Option<bool> {
        let signal = self.follow(task, LayoutField::TaskSignal)?;
        let live: i32 = self.read(signal, LayoutField::SignalLive)?;
        Some(live <= 0)
    }

    #[inline(always)]
    pub fn task_cgroup_id(self, task: usize) -> Option<u64> {
        let css_set = self.follow(task, LayoutField::TaskCgroups)?;
        let cgroup = self.follow(css_set, LayoutField::CssSetDflCgrp)?;
        let node = self.follow(cgroup, LayoutField::CgroupKn)?;
        self.read(node, LayoutField::KernfsNodeId)
    }

    #[inline(always)]
    pub fn task_ns_ids(self, task: usize) -> Option<TaskNsIds> {
        let nsproxy = self.follow(task, LayoutField::TaskNsproxy)?;
        let cred = self.follow(task, LayoutField::TaskCred)?;
        Some(TaskNsIds::new(
            self.ns_inum(
                nsproxy,
                LayoutField::NsproxyMntNs,
                LayoutField::MntNamespaceNs,
            )?,
            self.ns_inum(
                nsproxy,
                LayoutField::NsproxyPidNsForChildren,
                LayoutField::PidNamespaceNs,
            )?,
            self.ns_inum(nsproxy, LayoutField::NsproxyNetNs, LayoutField::NetNs)?,
            self.ns_inum(cred, LayoutField::CredUserNs, LayoutField::UserNamespaceNs)?,
        ))
    }

    #[inline(always)]
    fn ns_inum(self, holder: usize, pointer: LayoutField, ns_member: LayoutField) -> Option<u32> {
        let namespace = self.follow(holder, pointer)?;
        let common = self.field_addr(namespace, ns_member)?;
        self.read(common, LayoutField::NsCommonInum)
    }

    #[inline(always)]
    /// Start and end of the argument block in the task user memory.
    pub fn task_argv_range(self, task: usize) -> Option<(usize, usize)> {
        let mm = self.follow(task, LayoutField::TaskMm)?;
        let start: usize = self.read(mm, LayoutField::MmArgStart)?;
        let end: usize = self.read(mm, LayoutField::MmArgEnd)?;
        Some((start, end))
    }

    #[inline(always)]
    pub fn socket_type(self, socket: usize) -> Option<u16> {
        self.read(socket, LayoutField::SocketType)
    }
}
