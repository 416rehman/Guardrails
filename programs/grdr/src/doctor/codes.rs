// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Registered diagnostic reason and status codes for `grdr doctor` (`contracts/codes/registry.toml`).

pub const CODE_DOC_SERIALIZE: &str = "GRDR-DOC-0002";
pub const CODE_DOC_UNKNOWN_SECTION: &str = "GRDR-DOC-0003";

pub const CODE_DOC_SERVICE_RUNNING: &str = "GRDR-DOC-0010";
pub const CODE_DOC_SERVICE_NOT_INSTALLED: &str = "GRDR-DOC-0011";
pub const CODE_DOC_SERVICE_STOPPED: &str = "GRDR-DOC-0012";
pub const CODE_DOC_SERVICE_UNAVAILABLE: &str = "GRDR-DOC-0013";

pub const CODE_DOC_DAEMON_REACHABLE: &str = "GRDR-DOC-0020";
pub const CODE_DOC_DAEMON_UNREACHABLE: &str = "GRDR-DOC-0021";
pub const CODE_DOC_DAEMON_VERIFY_FAILED: &str = "GRDR-DOC-0022";
pub const CODE_DOC_DAEMON_DEGRADED: &str = "GRDR-DOC-0023";
pub const CODE_DOC_DAEMON_HOST_REFUSED: &str = "GRDR-DOC-0024";

pub const CODE_DOC_PROFILE_VERIFIED: &str = "GRDR-DOC-0030";
pub const CODE_DOC_PROFILE_MISMATCH: &str = "GRDR-DOC-0031";

pub const CODE_DOC_ENROL_STANDALONE: &str = "GRDR-DOC-0040";
pub const CODE_DOC_ENROL_CONNECTED: &str = "GRDR-DOC-0041";
pub const CODE_DOC_ENROL_UNREACHABLE: &str = "GRDR-DOC-0042";
pub const CODE_DOC_ENROL_STATE_INVALID: &str = "GRDR-DOC-0043";
pub const CODE_DOC_ENROL_ISOLATED_BLOCKED: &str = "GRDR-DOC-0044";
pub const CODE_DOC_ENROL_CHECKIN_DEGRADED: &str = "GRDR-DOC-0045";

pub const CODE_DOC_HOOKS_HEALTHY: &str = "GRDR-DOC-0050";
pub const CODE_DOC_HOOKS_NO_AGENTS: &str = "GRDR-DOC-0051";
pub const CODE_DOC_HOOKS_UNPROTECTED: &str = "GRDR-DOC-0052";

pub const CODE_DOC_UPDATES_OK: &str = "GRDR-DOC-0060";
pub const CODE_DOC_UPDATES_ADVISORY: &str = "GRDR-DOC-0061";

pub const CODE_DOC_NET_OK: &str = "GRDR-DOC-0070";
pub const CODE_DOC_NET_PROXY_ADVISORY: &str = "GRDR-DOC-0071";
pub const CODE_DOC_NET_EGRESS_VIOLATION: &str = "GRDR-DOC-0072";

pub const CODE_DOC_TELEMETRY_OK: &str = "GRDR-DOC-0080";
pub const CODE_DOC_TELEMETRY_EXPOSED: &str = "GRDR-DOC-0081";

pub const CODE_DOC_INSTALL_OK: &str = "GRDR-DOC-0110";
pub const CODE_DOC_INSTALL_ATTENTION: &str = "GRDR-DOC-0111";

pub const CODE_DOC_CRYPTO_OK: &str = "GRDR-DOC-0100";
pub const CODE_DOC_CRYPTO_UNVALIDATED: &str = "GRDR-DOC-0101";
pub const CODE_DOC_CRYPTO_FAILED: &str = "GRDR-DOC-0102";

pub const CODE_DOC_HOOKS_NO_FORMAT: &str = "GRDR-DOC-0053";
pub const CODE_DOC_HOOKS_FORMATS_UNAVAILABLE: &str = "GRDR-DOC-0054";

pub const CODE_DOC_PROCESSES_OK: &str = "GRDR-DOC-0090";
pub const CODE_DOC_PROCESSES_UNAVAILABLE: &str = "GRDR-DOC-0091";
