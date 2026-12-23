// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_proto::common as pb;

use super::bounds::{capped_collect, model_repeated_item_limits};
use super::enums::{kill_scope_to_proto, proto_to_kill_scope};
use super::resources::parse_ts;
use crate::{
    ContainmentAck, ContainmentAction, ContainmentDeviceAck, ContainmentOrigin, ContainmentRecord,
    ContainmentState,
};

#[must_use]
pub fn containment_action_to_proto(action: ContainmentAction) -> i32 {
    match action {
        ContainmentAction::Freeze => pb::ContainmentAction::Freeze as i32,
        ContainmentAction::Kill => pb::ContainmentAction::Kill as i32,
    }
}

#[must_use]
pub fn proto_to_containment_action(val: i32) -> Option<ContainmentAction> {
    match pb::ContainmentAction::try_from(val).ok()? {
        pb::ContainmentAction::Freeze => Some(ContainmentAction::Freeze),
        pb::ContainmentAction::Kill => Some(ContainmentAction::Kill),
        pb::ContainmentAction::Unspecified => None,
    }
}

fn origin_to_proto(origin: ContainmentOrigin) -> i32 {
    match origin {
        ContainmentOrigin::Server => pb::ContainmentOrigin::Server as i32,
        ContainmentOrigin::Local => pb::ContainmentOrigin::Local as i32,
    }
}

fn proto_to_origin(val: i32) -> Option<ContainmentOrigin> {
    match pb::ContainmentOrigin::try_from(val).ok()? {
        pb::ContainmentOrigin::Server => Some(ContainmentOrigin::Server),
        pb::ContainmentOrigin::Local => Some(ContainmentOrigin::Local),
        pb::ContainmentOrigin::Unspecified => None,
    }
}

#[must_use]
pub fn containment_to_proto(record: &ContainmentRecord) -> pb::ContainmentRecord {
    let mut out = pb::ContainmentRecord {
        id: record.id.clone(),
        scope: kill_scope_to_proto(record.scope),
        target_id: record.target_id.clone(),
        action: containment_action_to_proto(record.action),
        reason: record.reason.clone(),
        actor: record.actor.clone(),
        origin: origin_to_proto(record.origin),
        issued_at: record.issued_at.to_string(),
        expires_at: record.expires_at.map(|at| at.to_string()),
        status: 0,
        enforced_at: None,
        released_at: None,
        released_by: None,
        expired_at: None,
        device_acks: record
            .device_acks
            .iter()
            .map(|ack| pb::ContainmentDeviceAck {
                device_id: ack.device_id.clone(),
                enforced_at: ack.enforced_at.to_string(),
            })
            .collect(),
    };
    match &record.state {
        ContainmentState::Pending => out.status = pb::ContainmentStatus::Pending as i32,
        ContainmentState::InForce { enforced_at } => {
            out.status = pb::ContainmentStatus::InForce as i32;
            out.enforced_at = Some(enforced_at.to_string());
        }
        ContainmentState::Released {
            released_at,
            released_by,
        } => {
            out.status = pb::ContainmentStatus::Released as i32;
            out.released_at = Some(released_at.to_string());
            out.released_by = Some(released_by.clone());
        }
        ContainmentState::Expired { expired_at } => {
            out.status = pb::ContainmentStatus::Expired as i32;
            out.expired_at = Some(expired_at.to_string());
        }
    }
    out
}

fn required_ts(field: &str, value: Option<&str>) -> Result<jiff::Timestamp, String> {
    value
        .ok_or_else(|| format!("containment record is missing {field}"))
        .and_then(parse_ts)
}

pub fn proto_to_containment(record: pb::ContainmentRecord) -> Result<ContainmentRecord, String> {
    let state = match pb::ContainmentStatus::try_from(record.status)
        .map_err(|_| "containment record has an unknown status".to_owned())?
    {
        pb::ContainmentStatus::Pending => ContainmentState::Pending,
        pb::ContainmentStatus::InForce => ContainmentState::InForce {
            enforced_at: required_ts("enforced_at", record.enforced_at.as_deref())?,
        },
        pb::ContainmentStatus::Released => ContainmentState::Released {
            released_at: required_ts("released_at", record.released_at.as_deref())?,
            released_by: record.released_by.clone().unwrap_or_default(),
        },
        pb::ContainmentStatus::Expired => ContainmentState::Expired {
            expired_at: required_ts("expired_at", record.expired_at.as_deref())?,
        },
        pb::ContainmentStatus::Unspecified => {
            return Err("containment record has no status".to_owned());
        }
    };
    let limits = model_repeated_item_limits()?;
    let max_acks = limits.containment_record_acks;
    let max_acks_usize = usize::try_from(max_acks).unwrap_or(usize::MAX);
    let max_id_bytes = usize::try_from(limits.containment_id_bytes).unwrap_or(usize::MAX);
    let device_acks = capped_collect(
        record.device_acks,
        max_acks,
        "containment.device_acks",
        |ack| {
            Ok(ContainmentDeviceAck {
                device_id: ack.device_id,
                enforced_at: parse_ts(&ack.enforced_at)?,
            })
        },
    )?;
    let parsed = ContainmentRecord {
        scope: proto_to_kill_scope(record.scope)
            .ok_or_else(|| "containment record has no scope".to_owned())?,
        action: proto_to_containment_action(record.action)
            .ok_or_else(|| "containment record has no action".to_owned())?,
        origin: proto_to_origin(record.origin)
            .ok_or_else(|| "containment record has no origin".to_owned())?,
        issued_at: parse_ts(&record.issued_at)?,
        expires_at: record.expires_at.as_deref().map(parse_ts).transpose()?,
        id: record.id,
        target_id: record.target_id,
        reason: record.reason,
        actor: record.actor,
        state,
        device_acks,
    };
    parsed.validate_invariants(max_acks_usize, max_id_bytes)?;
    Ok(parsed)
}

#[must_use]
pub fn containment_ack_to_proto(ack: &ContainmentAck) -> pb::ContainmentAck {
    pb::ContainmentAck {
        record_id: ack.record_id.clone(),
        enforced_at: ack.enforced_at.to_string(),
    }
}

pub fn proto_to_containment_ack(ack: pb::ContainmentAck) -> Result<ContainmentAck, String> {
    let limits = model_repeated_item_limits()?;
    let max_id_bytes = usize::try_from(limits.containment_id_bytes).unwrap_or(usize::MAX);
    if ack.record_id.trim().is_empty() || ack.record_id.len() > max_id_bytes {
        return Err(format!(
            "containment ack record_id must be 1..={max_id_bytes} bytes"
        ));
    }
    Ok(ContainmentAck {
        enforced_at: parse_ts(&ack.enforced_at)?,
        record_id: ack.record_id,
    })
}
