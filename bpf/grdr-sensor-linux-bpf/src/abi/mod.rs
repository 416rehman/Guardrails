// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What crosses the kernel and user-space boundary: map layouts and ring frames.
//!
//! The kernel object and the back end (`grdr-sensor-linux`) both compile this one tree, so a map
//! layout or a frame format cannot differ between them. Files here name their siblings with
//! `super::` and use only `core`, so the back end can include the tree with `#[path]`.

pub mod maps;
pub mod payload_codec;
pub mod wire;
pub mod wire_bytes;
pub mod wire_codec;

/// Parameters of the `bpf` LSM hook before and after the kernel added its `kernel` flag. An LSM
/// program reads the result of earlier programs from the slot after the last parameter, so the
/// object holds one program for each count and the loader attaches the one the kernel matches.
pub const LSM_BPF_HOOK_PARAMS: usize = 3;
pub const LSM_BPF_HOOK_PARAMS_WITH_KERNEL_FLAG: usize = 4;
