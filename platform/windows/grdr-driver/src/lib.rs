// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![cfg_attr(feature = "wdk", no_std)]
#![deny(clippy::arithmetic_side_effects)]

//! Optional Guardrails ADR Windows kernel filter driver (W2 tier).
//!
//! Shares the `GRDRWM01` wire protocol and bounded `no_std` enforcement state machines from
//! `grdr-windows-wire`. Under `--features wdk`, exports `DriverEntry` and registers the
//! FltMgr minifilter (`IRP_MJ_CREATE`, `IRP_MJ_SET_INFORMATION`), the
//! `PsSetCreateProcessNotifyRoutineEx2` callback, the WFP connect-v4 callout, the
//! SYSTEM-only communication port and the clean-uptime boot-loop guard work item.

pub mod config;
pub mod core_state;
#[cfg(feature = "wdk")]
pub mod kernel;

pub use config::{
    BRAND_DATA_DIR, BRAND_NAMESPACE, BRAND_PROGRAM_DIR, CLEAN_UPTIME_RESET_S, DRIVER_ALTITUDE,
    DRIVER_ALTITUDE_STR, FLOOR_SEED_PATTERNS, MAX_EARLY_BUGCHECKS, PORT_NAME, PORT_NAME_UTF16,
    RENDERED_INF, REPLY_DEADLINE_MAX_MS, REPLY_DEADLINE_MS, SERVICE_NAME,
};
pub use core_state::{
    ClientSessionState, ConnectReject, DriverCoreState, DriverLifecycleState, WfpActionDecision,
};
