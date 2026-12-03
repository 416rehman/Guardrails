// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use aya_ebpf::{macros::lsm, programs::LsmContext};
use grdr_sensor_linux_bpf::{
    DNS_FAMILY_V4, DNS_FAMILY_V6, DnsMapKey, RingEventKind, abi::wire::NetOpKind,
};

use crate::cgroup_net::{
    ConnectDecision, Destination, IPPROTO_TCP, IPPROTO_UDP, evaluate_connect, observe_bind,
    report_connect,
};
use crate::kmem::{layout, read_at};
use crate::policy::MapPolicy;

const SOCK_STREAM: u16 = 1;
const SOCK_DGRAM: u16 = 2;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const SOCKADDR_READ_LEN: usize = 28;
const PORT_OFFSET: usize = 2;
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
    let Some(dest) = destination_at(ctx.arg(1)) else {
        return 0;
    };
    let decision = decide_for_socket(ctx.arg(0), &dest);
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
    if let Some(dest) = destination_at(ctx.arg(1)) {
        observe_bind(&dest);
    }
    0
}

#[inline(always)]
/// A stream socket is judged as TCP and a datagram socket as UDP, so a UDP-only allow cannot let a
/// TCP connection through. Any other type, or an unreadable one, matches no rule.
fn decide_for_socket(socket: usize, dest: &Destination) -> ConnectDecision {
    let protocol = match layout().and_then(|layout| layout.socket_type(socket)) {
        Some(SOCK_STREAM) => IPPROTO_TCP,
        Some(SOCK_DGRAM) => IPPROTO_UDP,
        _ => 0,
    };
    evaluate_connect(&Destination { protocol, ..*dest })
}

#[inline(always)]
fn destination_at(address: usize) -> Option<Destination> {
    let raw: [u8; SOCKADDR_READ_LEN] = read_at(address)?;
    let family = u16::from_ne_bytes(raw.get(..2)?.try_into().ok()?);
    let port_be = u16::from_ne_bytes(raw.get(PORT_OFFSET..PORT_OFFSET + 2)?.try_into().ok()?);
    match family {
        AF_INET => {
            let v4: [u8; 4] = raw.get(V4_ADDR_OFFSET..V4_ADDR_END)?.try_into().ok()?;
            Some(Destination {
                family: DNS_FAMILY_V4,
                protocol: 0,
                port_be,
                ip: DnsMapKey::from_v4(0, v4).ip,
            })
        }
        AF_INET6 => {
            let v6: [u8; 16] = raw.get(V6_ADDR_OFFSET..V6_ADDR_END)?.try_into().ok()?;
            Some(Destination {
                family: DNS_FAMILY_V6,
                protocol: 0,
                port_be,
                ip: v6,
            })
        }
        _ => None,
    }
}
