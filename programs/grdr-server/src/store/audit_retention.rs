// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! When an audit entry may leave the history: by age alone, never by how many entries there are.
//! An organisation's audit window is its retention setting (`audit_days`); an active legal hold
//! on the audit class keeps what it covers; support access records leave on their own,
//! operator-set window (`AppState::support_audit_cutoff`).

use std::collections::BTreeMap;

use grdr_comply::HoldLifecycle;
use grdr_model::AuditEntry;
use jiff::{SignedDuration, Timestamp};

use super::StoreData;
use super::device_audit::is_support_record;
use super::surfaces_comply_helpers::build_retention_summary;

const SECONDS_PER_DAY: i64 = 86_400;
const AUDIT_CLASS: &str = "audit";

/// What keeps one organisation's entries: the age before which they may leave, and the time
/// ranges its legal holds protect.
struct OrgExpiry {
    cutoff: Option<Timestamp>,
    holds: Vec<(Option<Timestamp>, Option<Timestamp>)>,
}

impl OrgExpiry {
    fn keeps(&self, at: Timestamp) -> bool {
        let held = self
            .holds
            .iter()
            .any(|(from, to)| from.is_none_or(|f| at >= f) && to.is_none_or(|t| at <= t));
        held || self.cutoff.is_none_or(|cutoff| at >= cutoff)
    }
}

/// The expiry rules for every organisation at one instant.
pub(crate) struct AuditExpiry {
    default: OrgExpiry,
    per_org: BTreeMap<String, OrgExpiry>,
    support_cutoff: Option<Timestamp>,
}

impl AuditExpiry {
    pub(crate) fn new(data: &StoreData, now: Timestamp, support_cutoff: Option<Timestamp>) -> Self {
        let defaults = &data.defaults.config.retention;
        let default = OrgExpiry {
            cutoff: cutoff_of(defaults.audit_days, now),
            holds: Vec::new(),
        };
        let per_org = data
            .surfaces
            .compliance_by_org
            .keys()
            .filter_map(|org| {
                let comp = data.effective_compliance_for(org)?;
                let days = build_retention_summary(&comp, org, defaults).audit_days;
                let holds = comp
                    .legal_holds
                    .iter()
                    .filter(|hold| hold.lifecycle != HoldLifecycle::Released)
                    .filter(|hold| {
                        hold.scope.classes.is_empty()
                            || hold
                                .scope
                                .classes
                                .iter()
                                .any(|class| class.eq_ignore_ascii_case(AUDIT_CLASS))
                    })
                    .map(|hold| (hold.scope.from, hold.scope.to))
                    .collect();
                Some((
                    org.clone(),
                    OrgExpiry {
                        cutoff: cutoff_of(days, now),
                        holds,
                    },
                ))
            })
            .collect();
        Self {
            default,
            per_org,
            support_cutoff,
        }
    }

    /// Whether `entry` is still inside its retention window.
    pub(crate) fn keeps(&self, entry: &AuditEntry) -> bool {
        if is_support_record(&entry.kind) {
            return self
                .support_cutoff
                .is_none_or(|cutoff| entry.timestamp >= cutoff);
        }
        entry
            .org_id
            .as_deref()
            .and_then(|org| self.per_org.get(org))
            .unwrap_or(&self.default)
            .keeps(entry.timestamp)
    }

    pub(crate) fn retain(&self, audit: &mut Vec<AuditEntry>) {
        audit.retain(|entry| self.keeps(entry));
    }
}

/// The instant before which an entry may leave; `None` when the window is unbounded.
fn cutoff_of(days: u32, now: Timestamp) -> Option<Timestamp> {
    if days == 0 {
        return None;
    }
    let seconds = i64::from(days).saturating_mul(SECONDS_PER_DAY);
    now.checked_sub(SignedDuration::from_secs(seconds)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::AuditActorKind;

    fn entry(kind: &str, at: Timestamp) -> AuditEntry {
        AuditEntry {
            id: format!("aud_{kind}_{at}"),
            timestamp: at,
            kind: kind.to_owned(),
            actor: "acc_test".to_owned(),
            actor_kind: AuditActorKind::Person,
            acting_as: None,
            repeat_count: None,
            summary: String::new(),
            target: String::new(),
            org_id: None,
            policy_change: None,
        }
    }

    #[test]
    fn age_alone_removes_entries_and_volume_never_does() {
        let data = StoreData::default();
        let now = Timestamp::now();
        let expiry = AuditExpiry::new(&data, now, None);
        let window_days = i64::from(data.defaults.config.retention.audit_days);
        let old = now
            .checked_sub(SignedDuration::from_secs(
                (window_days + 1).saturating_mul(SECONDS_PER_DAY),
            ))
            .expect("old");
        let mut audit: Vec<AuditEntry> = (0..10_000)
            .map(|_| entry("device.token_denied", now))
            .collect();
        audit.push(entry("policy.rule.updated", old));
        audit.push(entry("policy.rule.updated", now));
        expiry.retain(&mut audit);
        assert_eq!(audit.len(), 10_001);
    }

    #[test]
    fn support_records_follow_their_own_cutoff() {
        let data = StoreData::default();
        let now = Timestamp::now();
        let yesterday = now
            .checked_sub(SignedDuration::from_secs(SECONDS_PER_DAY))
            .expect("yesterday");
        let expiry = AuditExpiry::new(&data, now, Some(now));
        assert!(!expiry.keeps(&entry("support.access.approved", yesterday)));
        assert!(expiry.keeps(&entry("policy.rule.updated", yesterday)));
    }
}
