// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared TCG TPM 2.0 response-code classification for permanent host preconditions.

const TPM2_RC_FMT1: u32 = 0x0080;
const TPM2_RC_FMT1_BASE_MASK: u32 = TPM2_RC_FMT1 | 0x003F;
const TPM2_RC_UPPER_MODIFIER_MASK: u32 = 0xFFFF_F000;
const TPM2_RC_HIERARCHY_BASE: u32 = 0x0085;
const TPM2_RC_AUTH_FAIL_BASE: u32 = 0x008E;
const TPM2_RC_BAD_AUTH_BASE: u32 = 0x00A2;
const TPM2_RC_FAILURE: u32 = 0x0101;
const TPM2_RC_DISABLED: u32 = 0x0120;
const TPM2_RC_AUTH_MISSING: u32 = 0x0125;
const TPM2_RC_AUTH_UNAVAILABLE: u32 = 0x012F;

/// Returns a precondition key when a raw TPM 2.0 response code is a permanent host condition
/// (owner authorization set, hierarchy disabled, or failure mode).
///
/// Warning-class codes (`TPM2_RC_WARN`, 0x900 to 0x97F: out of object or session memory, handle
/// limits, lockout, retry) are transient by the TCG spec, so they return `None` and callers
/// treat them as a TPM that did not answer.
pub(crate) fn classify_tpm2_precondition(rc: u32) -> Option<&'static str> {
    if rc & TPM2_RC_UPPER_MODIFIER_MASK == 0 && (rc & TPM2_RC_FMT1) != 0 {
        return match rc & TPM2_RC_FMT1_BASE_MASK {
            TPM2_RC_HIERARCHY_BASE => Some("tpm_2_0_owner_hierarchy"),
            TPM2_RC_AUTH_FAIL_BASE | TPM2_RC_BAD_AUTH_BASE => Some("tpm_2_0_empty_owner_auth"),
            _ => None,
        };
    }
    match rc {
        TPM2_RC_FAILURE => Some("tpm_2_0_healthy"),
        TPM2_RC_DISABLED => Some("tpm_2_0_enabled"),
        TPM2_RC_AUTH_MISSING | TPM2_RC_AUTH_UNAVAILABLE => Some("tpm_2_0_empty_owner_auth"),
        _ => None,
    }
}
