// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{ApprovalState, Grant, LocalClickApproval, receipt_target_fingerprint};
use grdr_store_local::StoredLocalApproval;
use grdr_wire::approval::{ApprovalStatement, StepUpNote};
use grdr_wire::approval_frames::{
    QueuedApprovalChallenge, QueuedApprovalProof, is_local_approval_id,
};
use grdr_wire::messages::{
    AnswerApprovalFrame, ApprovalAnswer, GetApprovalFrame, LocalCommandKind, LocalRequestFrame,
};
use jiff::Timestamp;
use prost::Message;

use crate::approval_ops::{INVALID_APPROVAL, accept_queued_proof, prepare_challenge};
use crate::approvals::grant_for_request;
use crate::state::{CallerPrincipal, DaemonData};

pub(crate) enum ParsedApprovalCommand {
    List,
    Lookup {
        id: String,
        prepare: bool,
    },
    Answer {
        id: String,
        decision: ApprovalAnswer,
        proof: Option<QueuedApprovalProof>,
    },
}

pub(crate) fn parse_command(
    kind: LocalCommandKind,
    frame: &LocalRequestFrame,
) -> Result<ParsedApprovalCommand, String> {
    if !frame.argument.is_empty() || frame.limit != 0 {
        return Err("Approval commands take a request id and decision only.".to_owned());
    }
    if kind == LocalCommandKind::ListApprovals {
        if !frame.payload.is_empty() {
            return Err("Listing approvals takes no payload.".to_owned());
        }
        return Ok(ParsedApprovalCommand::List);
    }
    if matches!(
        kind,
        LocalCommandKind::GetApproval | LocalCommandKind::PrepareQueuedApproval
    ) {
        let id = GetApprovalFrame::decode(frame.payload.as_slice())
            .map_err(|_| "Invalid approval lookup.")?
            .request_id;
        if !is_local_approval_id(&id) {
            return Err("Approval request not found.".to_owned());
        }
        return Ok(ParsedApprovalCommand::Lookup {
            id,
            prepare: kind == LocalCommandKind::PrepareQueuedApproval,
        });
    }
    let decision = AnswerApprovalFrame::decode(frame.payload.as_slice())
        .map_err(|_| "Invalid approval answer.")?;
    // Re-encoding exposes fields Prost silently discarded.
    if decision.encode_to_vec() != frame.payload {
        return Err("Approval answers take a request id and decision only.".to_owned());
    }
    let proof = if decision.proof.is_empty() {
        None
    } else if decision.proof.len() <= crate::approval_ops::MAX_APPROVAL_BYTES {
        Some(serde_json::from_slice(&decision.proof).map_err(|_| "Invalid approval proof.")?)
    } else {
        return Err("Invalid approval proof.".to_owned());
    };
    let answer =
        ApprovalAnswer::try_from(decision.answer).map_err(|_| "Invalid approval decision.")?;
    if !is_local_approval_id(&decision.request_id) {
        return Err("Approval request not found.".to_owned());
    }
    Ok(ParsedApprovalCommand::Answer {
        id: decision.request_id,
        decision: answer,
        proof,
    })
}

pub(crate) fn prepare(
    data: &mut DaemonData,
    entry: &StoredLocalApproval,
    caller: &CallerPrincipal,
    now: Timestamp,
) -> Result<Vec<u8>, String> {
    let request = &entry.approval.request;
    if entry.approval.click_approval != LocalClickApproval::RequiresUserPresence
        || !matches!(request.state, ApprovalState::Pending { expires_at } if now < expires_at)
        || now < request.requested_at
    {
        return Err(INVALID_APPROVAL.to_owned());
    }
    let target = approval_target(data, entry)
        .map(str::to_owned)
        .ok_or("GRDR-DAEM-0004: ask the agent to retry the action to refresh its target")?;
    let statement = statement_for(entry, now)?;
    let prepared = prepare_challenge(data, statement, caller, now, None)?;
    let statement = serde_json::from_slice(&prepared).map_err(|err| err.to_string())?;
    serde_json::to_vec(&QueuedApprovalChallenge { statement, target })
        .map_err(|err| err.to_string())
}

pub(crate) fn approval_target<'a>(
    data: &'a DaemonData,
    entry: &'a StoredLocalApproval,
) -> Option<&'a str> {
    let request = &entry.approval.request;
    // The fingerprint keeps a redacted or shortened preview from standing in for the target.
    let target = data
        .approval_targets
        .get(&request.id)
        .map_or(request.target.as_str(), String::as_str);
    (receipt_target_fingerprint(target) == entry.target_fingerprint).then_some(target)
}

pub(crate) fn verified_grant(
    data: &mut DaemonData,
    entry: &StoredLocalApproval,
    proof: QueuedApprovalProof,
    caller: &CallerPrincipal,
    now: Timestamp,
) -> Result<Grant, String> {
    let mut statement = accept_queued_proof(data, &entry.approval.request.id, proof, caller, now)?;
    let issued_ms = i64::try_from(statement.issued_at_unix_ms).map_err(|_| INVALID_APPROVAL)?;
    let issued_at = Timestamp::from_millisecond(issued_ms).map_err(|_| INVALID_APPROVAL)?;
    let expected = statement_for(entry, issued_at)?;
    statement.daemon_challenge.clear();
    if statement != expected || issued_at > now {
        return Err(INVALID_APPROVAL.to_owned());
    }
    let mut grant = grant_for_request(entry, now)?;
    grant.expires_at = statement.expires_at;
    Ok(grant)
}

fn statement_for(entry: &StoredLocalApproval, now: Timestamp) -> Result<ApprovalStatement, String> {
    let now = Timestamp::from_millisecond(now.as_millisecond()).map_err(|_| INVALID_APPROVAL)?;
    let grant = grant_for_request(entry, now)?;
    Ok(ApprovalStatement::for_grant(
        &grant,
        &StepUpNote {
            summary: entry.approval.request.reason.clone(),
            action_digest: grant.note.clone(),
            receipt_id: entry.approval.request.receipt_id.clone(),
            daemon_challenge: String::new(),
            statement: None,
            proof: None,
        },
    ))
}
