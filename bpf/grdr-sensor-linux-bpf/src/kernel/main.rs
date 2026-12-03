// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![deny(clippy::arithmetic_side_effects)]
#![allow(
    internal_features,
    reason = "the bpf target has no atomic types; the intrinsic is the one way to an atomic add"
)]
#![allow(
    unsafe_code,
    reason = "BPF programs call kernel helpers and carry the linker attributes the aya macros emit"
)]

mod cgroup_net;
mod emit;
mod kmem;
mod lsm_exec;
mod lsm_file;
mod lsm_ipc;
mod lsm_socket;
mod lsm_task;
mod maps;
mod policy;
mod trace;

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // SAFETY: bpf-linker removes every panic path, and the verifier rejects a program that keeps one.
    unsafe { core::hint::unreachable_unchecked() }
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual BSD/GPL\0";
