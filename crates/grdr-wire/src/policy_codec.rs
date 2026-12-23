// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Thin payload encode/decode helpers for policy local IPC frames so callers
//! without a direct `prost` dependency can parse and emit typed payloads.

use prost::Message as _;

use crate::messages::{
    ApplyPolicyDraftFrame, RuleModeAppliedFrame, SetRuleModeFrame, UndoPolicyFrame,
};

pub fn decode_set_rule_mode(payload: &[u8]) -> Result<SetRuleModeFrame, String> {
    SetRuleModeFrame::decode(payload).map_err(|e| format!("invalid SetRuleModeFrame: {e}"))
}

#[must_use]
pub fn encode_rule_mode_applied(frame: &RuleModeAppliedFrame) -> Vec<u8> {
    frame.encode_to_vec()
}

pub fn decode_undo_policy(payload: &[u8]) -> Result<UndoPolicyFrame, String> {
    if payload.is_empty() {
        return Ok(UndoPolicyFrame { to_revision: 0 });
    }
    UndoPolicyFrame::decode(payload).map_err(|e| format!("invalid UndoPolicyFrame: {e}"))
}

pub fn decode_apply_policy_draft(payload: &[u8]) -> Result<ApplyPolicyDraftFrame, String> {
    ApplyPolicyDraftFrame::decode(payload)
        .map_err(|e| format!("invalid ApplyPolicyDraftFrame: {e}"))
}
