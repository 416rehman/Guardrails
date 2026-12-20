// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Local IPC handlers for `grdr policy` revision queries, rollback, and draft application.

use grdr_store_local::policy_revisions::{
    LocalPolicyRevision, LocalPolicyRulesSnapshot, LocalPolicyStatusSnapshot,
    compute_local_packs_hash, decode_pack_list_json, encode_policy_mutation_json,
    encode_policy_rules_json, encode_policy_status_json,
};
use grdr_wire::messages::{
    ApplyPolicyDraftFrame, LocalRequestFrame, LocalResponseFrame, UndoPolicyFrame,
};
use prost::Message as _;

use crate::local_dispatch::{local_err, local_err_for_message, local_ok};
use crate::p8_scrub::scrub_p8_text;
use crate::policy_revisions::{effective_policy_packs, layer_name_for_profile};
use crate::state::{CallerPrincipal, DaemonData, DaemonState};

const MAX_DRAFT_PACK_JSON_BYTES: usize = 512 * 1024;

pub(crate) fn build_policy_status_snapshot(guard: &DaemonData) -> LocalPolicyStatusSnapshot {
    let layer = layer_name_for_profile(guard.install_profile).to_owned();
    let baseline_revision = guard.policy_revisions.first().map_or(1, |r| r.revision);
    let current_revision = guard.policy_revisions.last().map_or(1, |r| r.revision);
    let new_revisions = current_revision.saturating_sub(baseline_revision);
    let packs = effective_policy_packs(&guard.packs);
    let effective_hash = compute_local_packs_hash(&packs);
    let rule_count: usize = packs.iter().map(|p| p.rules.len()).sum();
    let revisions = guard
        .policy_revisions
        .iter()
        .map(LocalPolicyRevision::to_summary)
        .collect();
    LocalPolicyStatusSnapshot {
        layer,
        current_revision,
        baseline_revision,
        new_revisions,
        effective_hash,
        pack_count: packs.len(),
        rule_count,
        revisions,
    }
}

pub(crate) fn handle_policy_status(
    req: &LocalRequestFrame,
    state: &DaemonState,
) -> LocalResponseFrame {
    let snapshot = {
        let Ok(guard) = state.inner.lock() else {
            return local_err(req, "GRDR-DAEM-0002", "state lock poisoned");
        };
        build_policy_status_snapshot(&guard)
    };
    match encode_policy_status_json(&snapshot) {
        Ok(bytes) => local_ok(
            req,
            &format!("policy-revision:{}", snapshot.current_revision),
            bytes,
            Some(state.health_summary()),
        ),
        Err(err) => local_err(req, "GRDR-DAEM-0002", &scrub_p8_text(&err.to_string())),
    }
}

pub(crate) fn handle_list_policy_rules(
    req: &LocalRequestFrame,
    state: &DaemonState,
    privileged_caller: bool,
) -> LocalResponseFrame {
    if !privileged_caller {
        return local_err(
            req,
            "GRDR-DAEM-0004",
            "listing full policy definitions requires a privileged caller",
        );
    }
    let snapshot = {
        let Ok(guard) = state.inner.lock() else {
            return local_err(req, "GRDR-DAEM-0002", "state lock poisoned");
        };
        let revision = guard.policy_revisions.last().map_or(1, |r| r.revision);
        let packs = effective_policy_packs(&guard.packs).into_owned();
        let effective_hash = compute_local_packs_hash(&packs);
        LocalPolicyRulesSnapshot {
            layer: layer_name_for_profile(guard.install_profile).to_owned(),
            revision,
            effective_hash,
            packs,
            locked_rule_ids: guard.forced_deny_rule_ids.iter().cloned().collect(),
        }
    };
    match encode_policy_rules_json(&snapshot) {
        Ok(bytes) => local_ok(
            req,
            &format!("policy-packs:{}", snapshot.packs.len()),
            bytes,
            Some(state.health_summary()),
        ),
        Err(err) => local_err(req, "GRDR-DAEM-0002", &scrub_p8_text(&err.to_string())),
    }
}

pub(crate) fn handle_undo_policy(
    req: &LocalRequestFrame,
    state: &DaemonState,
    privileged_caller: bool,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    if !privileged_caller {
        return local_err(
            req,
            "GRDR-DAEM-0004",
            "policy undo requires a privileged caller",
        );
    }
    let to_revision = if req.payload.is_empty() {
        0
    } else {
        match UndoPolicyFrame::decode(req.payload.as_slice()) {
            Ok(frame) => frame.to_revision,
            Err(_) => {
                return local_err(req, "GRDR-DAEM-0004", "invalid UndoPolicyFrame payload");
            }
        }
    };
    match state.undo_policy(to_revision, Some(caller)) {
        Ok(result) => match encode_policy_mutation_json(&result) {
            Ok(bytes) => local_ok(
                req,
                &format!("policy-undone:rev-{}", result.revision),
                bytes,
                Some(state.health_summary()),
            ),
            Err(err) => local_err(req, "GRDR-DAEM-0002", &scrub_p8_text(&err.to_string())),
        },
        Err(err) => local_err_for_message(req, "GRDR-DAEM-0002", &err),
    }
}

pub(crate) fn handle_apply_policy_draft(
    req: &LocalRequestFrame,
    state: &DaemonState,
    privileged_caller: bool,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    if !privileged_caller {
        return local_err(
            req,
            "GRDR-DAEM-0004",
            "applying a policy draft requires a privileged caller",
        );
    }
    let Ok(frame) = ApplyPolicyDraftFrame::decode(req.payload.as_slice()) else {
        return local_err(
            req,
            "GRDR-DAEM-0004",
            "invalid ApplyPolicyDraftFrame payload",
        );
    };
    if frame.packs_json.is_empty() || frame.packs_json.len() > MAX_DRAFT_PACK_JSON_BYTES {
        return local_err(
            req,
            "GRDR-DAEM-0004",
            "policy draft payload is empty or exceeds size cap",
        );
    }
    if let Err(err) = crate::policy_revisions::validate_draft_reason(&frame.reason) {
        return local_err_for_message(req, "GRDR-DAEM-0004", &err);
    }
    let Ok(draft_packs) = decode_pack_list_json(&frame.packs_json) else {
        return local_err(
            req,
            "GRDR-DAEM-0004",
            "invalid PolicyPack JSON list in policy draft",
        );
    };
    if let Err(err) =
        grdr_store_local::policy_revisions::validate_policy_pack_structure(&draft_packs)
    {
        return local_err(req, "GRDR-DAEM-0004", &scrub_p8_text(&err));
    }
    match state.apply_policy_draft(draft_packs, &frame.reason, Some(caller)) {
        Ok(result) => match encode_policy_mutation_json(&result) {
            Ok(bytes) => local_ok(
                req,
                &format!("policy-applied:rev-{}", result.revision),
                bytes,
                Some(state.health_summary()),
            ),
            Err(err) => local_err(req, "GRDR-DAEM-0002", &scrub_p8_text(&err.to_string())),
        },
        Err(err) => local_err_for_message(req, "GRDR-DAEM-0002", &err),
    }
}
