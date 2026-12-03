// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use core::intrinsics::{AtomicOrdering, atomic_xadd};

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_smp_processor_id, bpf_probe_read_kernel_str_bytes,
        bpf_probe_read_user_buf,
    },
    maps::RingBuf,
};
use grdr_sensor_linux_bpf::{
    MAX_ARGV_PREVIEW_LEN, MAX_COMM_LEN, MAX_DETAIL_LEN, MAX_PATH_LEN, RING_EVENT_HEADER_LEN,
    RingEventKind, RingEventVerdict, RingbufChannel, TaskNsIds,
    abi::wire::{
        EXEC_FRAME_LEN, FILE_FRAME_LEN, FileOpKind, IPC_FRAME_LEN, NET_FRAME_LEN, NetOpKind,
        compose_seq,
    },
    frame_writer::{
        EXEC_STRINGS_OFFSET, ExecFixed, FILE_STRINGS_OFFSET, FileFixed, FrameStamp,
        IPC_STRINGS_OFFSET, IpcFixed, NET_PAYLOAD_LEN, NetFrame, write_exec_fixed,
        write_file_fixed, write_header, write_ipc_fixed, write_net_payload,
    },
};

use crate::kmem::InodeId;
use crate::maps::{
    EXEC_EVENTS, FILE_EVENTS, HEALTH_EVENTS, IPC_EVENTS, NET_EVENTS, RING_DROPS, RING_SEQ,
};
use crate::policy::Subject;

pub struct ExecEvent {
    pub ppid: u32,
    pub filename_src: usize,
    pub ns: TaskNsIds,
    pub argv_src: usize,
    pub argv_len: usize,
}

pub struct FileEvent {
    pub kind: RingEventKind,
    pub op: FileOpKind,
    pub id: InodeId,
    pub name_src: usize,
    pub flags: u32,
    pub mode: u32,
}

pub struct NetEvent {
    pub kind: RingEventKind,
    pub op: NetOpKind,
    pub family: u16,
    pub protocol: u16,
    pub port: u16,
    pub addr: [u8; 16],
}

pub struct IpcEvent {
    pub kind: RingEventKind,
    pub fixed: IpcFixed,
    pub detail_src: usize,
}

#[inline(always)]
fn ring(channel: RingbufChannel) -> &'static RingBuf {
    match channel {
        RingbufChannel::Exec => &EXEC_EVENTS,
        RingbufChannel::File => &FILE_EVENTS,
        RingbufChannel::Net => &NET_EVENTS,
        RingbufChannel::Ipc => &IPC_EVENTS,
        RingbufChannel::Health => &HEALTH_EVENTS,
    }
}

#[inline(always)]
fn next_seq(channel: RingbufChannel) -> u64 {
    let Some(slot) = RING_SEQ.get_ptr_mut(u32::from(channel as u8)) else {
        return 0;
    };
    // SAFETY: the slot is a valid per-CPU u32 and every update goes through this atomic add. A
    // program runs with migration disabled but can be preempted by another run of itself on the
    // same CPU, which a plain read and write would let repeat a number. The target has no 64-bit
    // atomics and no `core::sync::atomic` types, so this uses the compiler intrinsic, and the
    // counter is 32 bits with wrapping arithmetic on the reader.
    let counter = unsafe { atomic_xadd::<u32, u32, { AtomicOrdering::Relaxed }>(slot, 1) };
    // SAFETY: the helper takes no arguments.
    compose_seq(unsafe { bpf_get_smp_processor_id() }, u64::from(counter))
}

#[inline(always)]
fn count_drop(channel: RingbufChannel) {
    if let Some(slot) = RING_DROPS.get_ptr_mut(u32::from(channel as u8)) {
        // SAFETY: the slot is a valid per-CPU u32, updated only through this atomic add.
        unsafe { atomic_xadd::<u32, u32, { AtomicOrdering::Relaxed }>(slot, 1) };
    }
}

#[inline(always)]
fn stamp(subject: &Subject, verdict: RingEventVerdict, channel: RingbufChannel) -> FrameStamp {
    FrameStamp {
        verdict,
        seq: next_seq(channel),
        timestamp_ns: subject.now_ns,
        task: subject.task,
    }
}

#[inline(always)]
/// Reserves one frame of `N` bytes in the ring and fills it in place, so no buffer is shared
/// between runs. The frame is zero padded after its declared payload.
fn publish<const N: usize>(
    channel: RingbufChannel,
    fill: impl FnOnce(&mut [u8; N]) -> Option<()>,
) -> Option<()> {
    let Some(mut entry) = ring(channel).reserve::<[u8; N]>(0) else {
        count_drop(channel);
        return None;
    };
    let filled = fill(entry.write([0_u8; N])).is_some();
    if filled {
        entry.submit(0);
        Some(())
    } else {
        entry.discard(0);
        None
    }
}

#[inline(always)]
fn read_string(buf: &mut [u8], offset: usize, src: usize, capacity: usize) -> usize {
    let Some(dest) = offset
        .checked_add(capacity)
        .and_then(|end| buf.get_mut(offset..end))
    else {
        return 0;
    };
    // SAFETY: the helper copies at most dest.len() bytes and faults safely on a bad source address.
    unsafe { bpf_probe_read_kernel_str_bytes(src as *const u8, dest) }.map_or(0, <[u8]>::len)
}

#[inline(always)]
/// A zero source means no string: `Option` payloads are undefined when `None`, and the verifier
/// rejects the copy of an undefined register.
fn read_optional_string(buf: &mut [u8], offset: usize, src: usize, capacity: usize) -> usize {
    if src == 0 {
        0
    } else {
        read_string(buf, offset, src, capacity)
    }
}

#[inline(always)]
/// Copies up to `MAX_ARGV_PREVIEW_LEN` bytes of the argument block from user memory.
fn read_argv(buf: &mut [u8], offset: usize, src: usize, available: usize) -> usize {
    let len = available.min(MAX_ARGV_PREVIEW_LEN);
    if src == 0 || len == 0 {
        return 0;
    }
    let Some(dest) = offset
        .checked_add(len)
        .and_then(|end| buf.get_mut(offset..end))
    else {
        return 0;
    };
    // SAFETY: the helper copies at most dest.len() bytes and faults safely on a bad user address.
    unsafe { bpf_probe_read_user_buf(src as *const u8, dest) }.map_or(0, |()| len)
}

#[inline(always)]
pub fn exec(subject: &Subject, verdict: RingEventVerdict, event: &ExecEvent) -> Option<()> {
    let comm = bpf_get_current_comm().ok()?;
    let comm_len = comm
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(MAX_COMM_LEN);
    publish::<EXEC_FRAME_LEN>(RingbufChannel::Exec, |buf| {
        buf.get_mut(EXEC_STRINGS_OFFSET..EXEC_STRINGS_OFFSET + MAX_COMM_LEN)?
            .copy_from_slice(&comm);
        let name_offset = EXEC_STRINGS_OFFSET.checked_add(comm_len)?;
        let filename_len = read_string(buf, name_offset, event.filename_src, MAX_PATH_LEN);
        let argv_offset = name_offset.checked_add(filename_len)?;
        let argv_len = read_argv(buf, argv_offset, event.argv_src, event.argv_len);
        let total = argv_offset.checked_add(argv_len)?;
        write_header(
            buf,
            RingEventKind::Execve,
            total.checked_sub(RING_EVENT_HEADER_LEN)?,
            &stamp(subject, verdict, RingbufChannel::Exec),
        )
        .ok()?;
        write_exec_fixed(
            buf,
            &ExecFixed {
                ppid: event.ppid,
                ns: event.ns,
                cgroup_id: subject.cgroup_id,
                comm_len: u8::try_from(comm_len).ok()?,
                filename_len: u16::try_from(filename_len).ok()?,
                argv_len: u16::try_from(argv_len).ok()?,
            },
        )
        .ok()
    })
}

#[inline(always)]
pub fn proc_exit(subject: &Subject) -> Option<()> {
    publish::<EXEC_FRAME_LEN>(RingbufChannel::Exec, |buf| {
        write_header(
            buf,
            RingEventKind::ProcExit,
            0,
            &stamp(subject, RingEventVerdict::Observed, RingbufChannel::Exec),
        )
        .ok()
    })
}

#[inline(always)]
pub fn file(subject: &Subject, verdict: RingEventVerdict, event: &FileEvent) -> Option<()> {
    publish::<FILE_FRAME_LEN>(RingbufChannel::File, |buf| {
        let name_len = read_optional_string(buf, FILE_STRINGS_OFFSET, event.name_src, MAX_PATH_LEN);
        let total = FILE_STRINGS_OFFSET.checked_add(name_len)?;
        write_header(
            buf,
            event.kind,
            total.checked_sub(RING_EVENT_HEADER_LEN)?,
            &stamp(subject, verdict, RingbufChannel::File),
        )
        .ok()?;
        write_file_fixed(
            buf,
            &FileFixed {
                op: event.op,
                flags: event.flags,
                mode: event.mode,
                cgroup_id: subject.cgroup_id,
                dev: event.id.dev,
                ino: event.id.ino,
                path_len: u16::try_from(name_len).ok()?,
                target_path_len: 0,
            },
        )
        .ok()
    })
}

#[inline(always)]
pub fn net(subject: &Subject, verdict: RingEventVerdict, event: &NetEvent) -> Option<()> {
    publish::<NET_FRAME_LEN>(RingbufChannel::Net, |buf| {
        write_header(
            buf,
            event.kind,
            NET_PAYLOAD_LEN,
            &stamp(subject, verdict, RingbufChannel::Net),
        )
        .ok()?;
        write_net_payload(
            buf,
            &NetFrame {
                op: event.op,
                family: event.family,
                protocol: event.protocol,
                port: event.port,
                cgroup_id: subject.cgroup_id,
                egress_ifindex: 0,
                addr: event.addr,
            },
        )
        .ok()
    })
}

#[inline(always)]
pub fn ipc(subject: &Subject, verdict: RingEventVerdict, event: &IpcEvent) -> Option<()> {
    publish::<IPC_FRAME_LEN>(RingbufChannel::Ipc, |buf| {
        let detail_len =
            read_optional_string(buf, IPC_STRINGS_OFFSET, event.detail_src, MAX_DETAIL_LEN);
        let total = IPC_STRINGS_OFFSET.checked_add(detail_len)?;
        write_header(
            buf,
            event.kind,
            total.checked_sub(RING_EVENT_HEADER_LEN)?,
            &stamp(subject, verdict, RingbufChannel::Ipc),
        )
        .ok()?;
        write_ipc_fixed(
            buf,
            &IpcFixed {
                cgroup_id: subject.cgroup_id,
                detail_len: u16::try_from(detail_len).ok()?,
                ..event.fixed
            },
        )
        .ok()
    })
}
