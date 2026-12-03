// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use aya_ebpf::{macros::lsm, programs::LsmContext};
use grdr_sensor_linux_bpf::{
    BpfProgramFamily, DNS_FAMILY_V4, DnsMapKey, RingEventKind,
    abi::wire::{IpcOpKind, NetOpKind},
    canonicalize_v6_ip,
    frame_writer::IpcFixed,
    net_maps::evaluate_escaped_suspect,
};

use crate::cgroup_net::{
    Destination, IPPROTO_TCP, IPPROTO_UDP, evaluate_connect, observe_bind, report_connect,
};
use crate::emit::{self, IpcEvent};
use crate::kmem::{layout, read_at};
use crate::policy::{MapPolicy, Subject, current_lineage};

const SOCK_STREAM: u16 = 1;
const SOCK_DGRAM: u16 = 2;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const SOCKADDR_FAMILY_LEN: usize = 2;
const SOCKADDR_IN_LEN: usize = 16;
const SOCKADDR_IN6_LEN: usize = 28;
const PORT_OFFSET: usize = 2;
const PORT_END: usize = 4;
const V4_ADDR_OFFSET: usize = 4;
const V4_ADDR_END: usize = 8;
const V6_ADDR_OFFSET: usize = 8;
const V6_ADDR_END: usize = 24;

#[lsm(hook = "socket_connect")]
#[inline(always)]
pub fn lsm_socket_connect(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(3) != 0 {
        return ctx.arg::<i32>(3);
    }
    let subject = Subject::current();
    let lineage = current_lineage(&subject);
    let address: usize = ctx.arg(1);
    let addrlen: i32 = ctx.arg(2);
    let family = sockaddr_family(address, addrlen);
    let Some(mut dest) = family.and_then(|fam| destination_for_family(address, addrlen, fam))
    else {
        let policy = MapPolicy::for_family(BpfProgramFamily::LsmSocket);
        let Some(outcome) = evaluate_escaped_suspect(policy.mode(), lineage.as_ref()) else {
            return 0;
        };
        emit::ipc(
            &subject,
            outcome.verdict,
            &IpcEvent {
                kind: RingEventKind::TaskPtrace,
                fixed: IpcFixed {
                    op: IpcOpKind::UnixEdge,
                    target_pid: 0,
                    prev_uid: 0,
                    next_uid: 0,
                    cgroup_id: 0,
                    capability_bits: u64::from(family.unwrap_or(0)),
                    detail_len: 0,
                },
                detail_src: 0,
            },
        );
        return MapPolicy::lsm_return(&outcome);
    };
    dest.protocol = socket_protocol(ctx.arg(0));
    let decision = evaluate_connect(BpfProgramFamily::LsmSocket, subject, lineage, &dest);
    report_connect(
        &decision,
        &dest,
        NetOpKind::Connect,
        RingEventKind::NetConnect,
    );
    MapPolicy::lsm_return(&decision.outcome)
}

#[lsm(hook = "socket_bind")]
#[inline(always)]
pub fn lsm_socket_bind(ctx: LsmContext) -> i32 {
    if ctx.arg::<i32>(3) != 0 {
        return ctx.arg::<i32>(3);
    }
    let address: usize = ctx.arg(1);
    let addrlen: i32 = ctx.arg(2);
    if let Some(dest) = sockaddr_family(address, addrlen)
        .and_then(|fam| destination_for_family(address, addrlen, fam))
    {
        observe_bind(&dest);
    }
    0
}

#[inline(always)]
/// A stream socket is judged as TCP and a datagram socket as UDP, so a UDP-only allow cannot let a
/// TCP connection through. Any other type, or an unreadable one, matches no rule.
fn socket_protocol(socket: usize) -> u8 {
    match layout().and_then(|layout| layout.socket_type(socket)) {
        Some(SOCK_STREAM) => IPPROTO_TCP,
        Some(SOCK_DGRAM) => IPPROTO_UDP,
        _ => 0,
    }
}

#[inline(always)]
fn sockaddr_family(address: usize, addrlen: i32) -> Option<u16> {
    let len = usize::try_from(addrlen).ok()?;
    if len < SOCKADDR_FAMILY_LEN {
        return None;
    }
    let raw: [u8; SOCKADDR_FAMILY_LEN] = read_at(address)?;
    Some(u16::from_ne_bytes(raw))
}

#[inline(always)]
fn destination_for_family(address: usize, addrlen: i32, family: u16) -> Option<Destination> {
    let len = usize::try_from(addrlen).ok()?;
    match family {
        AF_INET => {
            if len < SOCKADDR_IN_LEN {
                return None;
            }
            let raw: [u8; SOCKADDR_IN_LEN] = read_at(address)?;
            let port_be = u16::from_ne_bytes(raw.get(PORT_OFFSET..PORT_END)?.try_into().ok()?);
            let v4: [u8; 4] = raw.get(V4_ADDR_OFFSET..V4_ADDR_END)?.try_into().ok()?;
            Some(Destination {
                family: DNS_FAMILY_V4,
                protocol: 0,
                port_be,
                ip: DnsMapKey::from_v4(0, v4).ip,
            })
        }
        AF_INET6 => {
            if len < SOCKADDR_IN6_LEN {
                return None;
            }
            let raw: [u8; SOCKADDR_IN6_LEN] = read_at(address)?;
            let port_be = u16::from_ne_bytes(raw.get(PORT_OFFSET..PORT_END)?.try_into().ok()?);
            let v6: [u8; 16] = raw.get(V6_ADDR_OFFSET..V6_ADDR_END)?.try_into().ok()?;
            let (family, ip) = canonicalize_v6_ip(v6);
            Some(Destination {
                family,
                protocol: 0,
                port_be,
                ip,
            })
        }
        _ => None,
    }
}
