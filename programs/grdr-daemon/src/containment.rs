// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The containment records the daemon holds: the ones the fleet server sent, replaced by each
//! check-in reply, and the ones the machine's owner set locally, which a reply never touches.

use grdr_model::{
    ContainmentAck, ContainmentOrigin, ContainmentRecord, ContainmentState, holds_equal,
};
use jiff::Timestamp;

use crate::state::DaemonData;

/// Replaces the fleet's records with those of a verified check-in reply. The daemon marks each
/// record in force from the moment it first held it, which is the time it confirms back.
/// Returns whether the targets held changed.
pub(crate) fn apply_server_records(
    data: &mut DaemonData,
    incoming: Vec<ContainmentRecord>,
    now: Timestamp,
) -> bool {
    let previous: Vec<ContainmentRecord> = data
        .containments
        .iter()
        .filter(|record| record.origin == ContainmentOrigin::Server)
        .cloned()
        .collect();
    let changed = !holds_equal(&previous, &incoming);
    data.containments
        .retain(|record| record.origin == ContainmentOrigin::Local && record.is_enforcing(now));
    for mut record in incoming {
        record.origin = ContainmentOrigin::Server;
        if record.is_enforcing(now) {
            let enforced_at = previous
                .iter()
                .find(|held| held.id == record.id)
                .and_then(|held| match held.state {
                    ContainmentState::InForce { enforced_at } => Some(enforced_at),
                    _ => None,
                })
                .unwrap_or(now);
            record.state = ContainmentState::InForce { enforced_at };
        }
        data.containments.push(record);
    }
    changed
}

/// The confirmations the server has not recorded for this device yet.
pub(crate) fn unconfirmed_acks(data: &DaemonData, now: Timestamp) -> Vec<ContainmentAck> {
    data.containments
        .iter()
        .filter(|record| {
            record.origin == ContainmentOrigin::Server
                && record.is_enforcing(now)
                && !record.is_acknowledged_by(&data.device_id)
        })
        .filter_map(|record| match record.state {
            ContainmentState::InForce { enforced_at } => Some(ContainmentAck {
                record_id: record.id.clone(),
                enforced_at,
            }),
            _ => None,
        })
        .collect()
}
