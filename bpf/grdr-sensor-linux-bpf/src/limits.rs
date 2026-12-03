// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Capacities from `[endpoint.linux_sensor]` of `contracts/limits.toml`, written by `build.rs`.

include!(concat!(env!("OUT_DIR"), "/limits.rs"));
