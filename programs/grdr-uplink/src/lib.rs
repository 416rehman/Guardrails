// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Guardrails ADR Layer 4 unprivileged fleet uplink transport library and S-23 simulator.

pub mod allowlist;
pub mod auth;
pub mod auth_certs;
mod auth_signer;
pub mod backoff;
pub mod control;
pub mod deployment_root;
pub mod dialer;
mod dialer_ladder;
mod dialer_policy;
pub mod error;
pub mod herd_sim;
pub mod herd_wheel;
pub mod lanes;
pub mod private_origin;
mod proxy_os;
mod proxy_pac;
mod proxy_pac_script;
pub mod proxy_resolver;
pub mod rfc9421;
pub mod schedule;
mod staging_fs;
pub mod tls_pin;
mod tls_verifier;
pub mod update_lane;
pub mod watermark;
pub mod worker;
mod worker_backoff;
mod worker_checkin;
mod worker_connect;
mod worker_http;
mod worker_ipc;
mod worker_pool;
mod worker_stage;
mod worker_updates;
mod worker_verify;
mod worker_wire;
pub mod zstd_codec;
