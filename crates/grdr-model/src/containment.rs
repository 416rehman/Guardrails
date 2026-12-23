// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Containment records: one freeze or kill per session, device or organisation.
//!
//! The server stores them, the check-in reply carries the ones that apply to a device, and the
//! daemon and the engine decide with `blocking_for`, the only place a record is matched against
//! an attempt (design/18, D-30).

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::domain::KillScope;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentAction {
    Freeze,
    Kill,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentOrigin {
    Server,
    Local,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ContainmentState {
    Pending,
    InForce {
        enforced_at: Timestamp,
    },
    Released {
        released_at: Timestamp,
        released_by: String,
    },
    Expired {
        expired_at: Timestamp,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentDeviceAck {
    pub device_id: String,
    pub enforced_at: Timestamp,
}

/// A device's report that it enforces a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentAck {
    pub record_id: String,
    pub enforced_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentRecord {
    pub id: String,
    pub scope: KillScope,
    pub target_id: String,
    pub action: ContainmentAction,
    pub reason: String,
    pub actor: String,
    pub origin: ContainmentOrigin,
    pub issued_at: Timestamp,
    /// Set for a freeze, absent for a kill.
    pub expires_at: Option<Timestamp>,
    pub state: ContainmentState,
    #[serde(default)]
    pub device_acks: Vec<ContainmentDeviceAck>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetContainmentInput {
    pub action: ContainmentAction,
    pub scope: KillScope,
    pub target_id: String,
    pub reason: String,
    pub duration_minutes: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseContainmentInput {
    pub id: String,
    pub reason: String,
}

impl ContainmentAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Freeze => "freeze",
            Self::Kill => "kill",
        }
    }
}

impl ContainmentOrigin {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Local => "local",
        }
    }
}

impl ContainmentState {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InForce { .. } => "in_force",
            Self::Released { .. } => "released",
            Self::Expired { .. } => "expired",
        }
    }

    #[must_use]
    pub const fn is_open(&self) -> bool {
        matches!(self, Self::Pending | Self::InForce { .. })
    }
}

impl ContainmentRecord {
    #[must_use]
    pub fn freeze(
        id: String,
        origin: ContainmentOrigin,
        target: (KillScope, String),
        reason: String,
        issued_at: Timestamp,
        expires_at: Timestamp,
    ) -> Self {
        Self::issued(
            id,
            origin,
            target,
            ContainmentAction::Freeze,
            reason,
            issued_at,
            Some(expires_at),
        )
    }

    #[must_use]
    pub fn kill(
        id: String,
        origin: ContainmentOrigin,
        target: (KillScope, String),
        reason: String,
        issued_at: Timestamp,
    ) -> Self {
        Self::issued(
            id,
            origin,
            target,
            ContainmentAction::Kill,
            reason,
            issued_at,
            None,
        )
    }

    fn issued(
        id: String,
        origin: ContainmentOrigin,
        (scope, target_id): (KillScope, String),
        action: ContainmentAction,
        reason: String,
        issued_at: Timestamp,
        expires_at: Option<Timestamp>,
    ) -> Self {
        Self {
            id,
            scope,
            target_id,
            action,
            reason,
            actor: String::new(),
            origin,
            issued_at,
            expires_at,
            state: ContainmentState::Pending,
            device_acks: Vec::new(),
        }
    }

    /// Whether the record still holds its target at `now`: not released, not expired, not past
    /// its expiry time. Time decides, so a stale `state` on a device never extends a freeze.
    #[must_use]
    pub fn is_enforcing(&self, now: Timestamp) -> bool {
        self.state.is_open() && self.expires_at.is_none_or(|expires_at| expires_at > now)
    }

    #[must_use]
    pub fn is_active_for(&self, session_id: &str, device_id: &str, now: Timestamp) -> bool {
        self.is_enforcing(now) && self.targets(session_id, device_id)
    }

    /// Whether a device must receive the record: it holds the device, one of its sessions, or the
    /// whole organisation.
    #[must_use]
    pub fn applies_to_device(
        &self,
        device_id: &str,
        device_session_ids: &[&str],
        now: Timestamp,
    ) -> bool {
        self.is_enforcing(now)
            && match self.scope {
                KillScope::Session => device_session_ids
                    .iter()
                    .any(|session_id| self.targets(session_id, device_id)),
                KillScope::Device | KillScope::Organisation => self.targets("", device_id),
            }
    }

    /// Validates record field bounds and `action`/`expires_at` consistency.
    pub fn validate_invariants(
        &self,
        max_device_acks: usize,
        max_id_bytes: usize,
    ) -> Result<(), String> {
        if self.id.trim().is_empty() || self.id.len() > max_id_bytes {
            return Err(format!(
                "containment record id must be 1..={max_id_bytes} bytes"
            ));
        }
        if self.target_id.trim().is_empty() || self.target_id.len() > max_id_bytes {
            return Err(format!(
                "containment record target_id must be 1..={max_id_bytes} bytes"
            ));
        }
        if self.scope != KillScope::Organisation && self.target_id == "*" {
            return Err("wildcard target_id `*` is only valid for organisation scope".to_owned());
        }
        match (self.action, self.expires_at) {
            (ContainmentAction::Freeze, None) => {
                return Err("freeze containment record requires expires_at".to_owned());
            }
            (ContainmentAction::Kill, Some(_)) => {
                return Err("kill containment record must not set expires_at".to_owned());
            }
            (ContainmentAction::Freeze, Some(_)) | (ContainmentAction::Kill, None) => {}
        }
        if self.device_acks.len() > max_device_acks {
            return Err(format!(
                "containment record has {} device_acks, exceeding limit {max_device_acks}",
                self.device_acks.len()
            ));
        }
        for ack in &self.device_acks {
            if ack.device_id.trim().is_empty() || ack.device_id.len() > max_id_bytes {
                return Err(format!(
                    "containment device_ack device_id must be 1..={max_id_bytes} bytes"
                ));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn is_acknowledged_by(&self, device_id: &str) -> bool {
        self.device_acks
            .iter()
            .any(|ack| ack.device_id == device_id)
    }

    #[must_use]
    pub fn is_expired_at(&self, now: Timestamp) -> bool {
        self.state.is_open() && self.expires_at.is_some_and(|expires_at| expires_at <= now)
    }

    fn targets(&self, session_id: &str, device_id: &str) -> bool {
        match self.scope {
            KillScope::Organisation => true,
            KillScope::Device => self.target_id == device_id,
            KillScope::Session => self.target_id == session_id,
        }
    }
}

/// The record that blocks an action in `session_id` on `device_id`, a kill before a freeze and a
/// newer record before an older one.
#[must_use]
pub fn blocking_for<'a>(
    records: &'a [ContainmentRecord],
    session_id: &str,
    device_id: &str,
    now: Timestamp,
) -> Option<&'a ContainmentRecord> {
    records
        .iter()
        .filter(|record| record.is_active_for(session_id, device_id, now))
        .max_by_key(|record| (record.action == ContainmentAction::Kill, record.issued_at))
}

/// Whether two sets hold the same targets in the same open/closed state, ignoring
/// pending-to-in-force bookkeeping.
#[must_use]
pub fn holds_equal(a: &[ContainmentRecord], b: &[ContainmentRecord]) -> bool {
    fn hold(
        record: &ContainmentRecord,
    ) -> (
        &str,
        KillScope,
        &str,
        ContainmentAction,
        Option<Timestamp>,
        bool,
    ) {
        (
            &record.id,
            record.scope,
            &record.target_id,
            record.action,
            record.expires_at,
            record.state.is_open(),
        )
    }
    let mut left: Vec<_> = a.iter().map(hold).collect();
    let mut right: Vec<_> = b.iter().map(hold).collect();
    left.sort_by(|x, y| x.0.cmp(y.0));
    right.sort_by(|x, y| x.0.cmp(y.0));
    left == right
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(second: i64) -> Timestamp {
        Timestamp::from_second(second).expect("timestamp")
    }

    fn freeze(id: &str, scope: KillScope, target: &str, expires: i64) -> ContainmentRecord {
        ContainmentRecord::freeze(
            id.into(),
            ContainmentOrigin::Server,
            (scope, target.into()),
            "freeze".into(),
            at(1_700_000_000),
            at(expires),
        )
    }

    #[test]
    fn freeze_holds_only_its_session_until_expiry() {
        let record = freeze("c1", KillScope::Session, "sess-1", 1_700_003_600);
        let now = at(1_700_000_000);
        assert!(record.is_active_for("sess-1", "dev-1", now));
        assert!(!record.is_active_for("sess-2", "dev-1", now));
        assert!(!record.is_active_for("sess-1", "dev-1", at(1_700_003_600)));
        assert!(record.is_expired_at(at(1_700_003_600)));
    }

    #[test]
    fn released_and_expired_records_hold_nothing() {
        let now = at(1_700_000_000);
        let mut record = freeze("c1", KillScope::Device, "dev-1", 1_700_003_600);
        record.state = ContainmentState::Released {
            released_at: now,
            released_by: "responder".into(),
        };
        assert!(!record.is_active_for("sess-1", "dev-1", now));
        record.state = ContainmentState::Expired { expired_at: now };
        assert!(!record.is_active_for("sess-1", "dev-1", now));
    }

    #[test]
    fn delivery_follows_device_session_and_organisation() {
        let now = at(1_700_000_000);
        let device = freeze("c1", KillScope::Device, "dev-1", 1_700_003_600);
        let session = freeze("c2", KillScope::Session, "sess-9", 1_700_003_600);
        let org = freeze("c3", KillScope::Organisation, "org-1", 1_700_003_600);
        assert!(device.applies_to_device("dev-1", &[], now));
        assert!(!device.applies_to_device("dev-2", &[], now));
        assert!(session.applies_to_device("dev-1", &["sess-9"], now));
        assert!(!session.applies_to_device("dev-1", &["sess-1"], now));
        assert!(org.applies_to_device("dev-2", &[], now));
    }

    #[test]
    fn a_kill_outranks_a_newer_freeze() {
        let now = at(1_700_000_100);
        let kill = ContainmentRecord::kill(
            "c1".into(),
            ContainmentOrigin::Server,
            (KillScope::Device, "dev-1".into()),
            "kill".into(),
            at(1_700_000_000),
        );
        let mut newer = freeze("c2", KillScope::Device, "dev-1", 1_700_003_600);
        newer.issued_at = at(1_700_000_050);
        let records = [newer, kill];
        let picked = blocking_for(&records, "sess-1", "dev-1", now).expect("a record blocks");
        assert_eq!(picked.id, "c1");
        assert!(blocking_for(&records, "sess-1", "dev-2", now).is_none());
    }

    #[test]
    fn wildcard_targets_are_rejected_for_device_and_session_scopes() {
        let now = at(1_700_000_000);
        let dev_wild = freeze("c-dev", KillScope::Device, "*", 1_700_003_600);
        let sess_wild = freeze("c-sess", KillScope::Session, "*", 1_700_003_600);
        assert!(!dev_wild.applies_to_device("dev-1", &["sess-1"], now));
        assert!(!dev_wild.is_active_for("sess-1", "dev-1", now));
        assert!(dev_wild.validate_invariants(16, 128).is_err());
        assert!(!sess_wild.applies_to_device("dev-1", &["sess-1"], now));
        assert!(!sess_wild.is_active_for("sess-1", "dev-1", now));
        assert!(sess_wild.validate_invariants(16, 128).is_err());
    }

    #[test]
    fn holds_equal_distinguishes_open_from_closed_records() {
        let now = at(1_700_000_000);
        let pending = freeze("c1", KillScope::Device, "dev-1", 1_700_003_600);
        let mut in_force = pending.clone();
        in_force.state = ContainmentState::InForce { enforced_at: now };
        assert!(holds_equal(
            std::slice::from_ref(&pending),
            std::slice::from_ref(&in_force),
        ));
        let mut released = pending.clone();
        released.state = ContainmentState::Released {
            released_at: now,
            released_by: "responder".into(),
        };
        assert!(!holds_equal(
            std::slice::from_ref(&pending),
            std::slice::from_ref(&released),
        ));
    }
}
