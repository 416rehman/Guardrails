// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Guardrails ADR Layer 4 privileged update verifier and atomic A/B slot manager (`grdr-updater`).

pub mod cohort_fips;
pub mod compat_config;
mod compat_toml;
pub mod confine;
mod dsse_guard;
pub mod error;
pub mod fs_safe;
pub mod handover;
pub mod journal_key;
pub mod journal_signer;
mod legacy_key;
mod limits;
pub mod p7_delta;
pub mod pack_stage;
mod signed_state;
mod slot_journal;
pub(crate) mod slot_store;
pub mod slots;
mod slots_ops;
pub mod state_lock;
mod state_path;
mod tuf_freshness;
mod tuf_journal;
pub mod verify;
mod verify_recovery;
pub mod worker;
mod worker_apply;
mod worker_directives;
mod worker_handlers;
mod worker_ipc;
