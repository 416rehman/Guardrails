// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! When an audit entry may leave the history: by age, and for routine kinds by an organisation's
//! volume bound. A security entry leaves by age alone. An organisation's audit window is its
//! retention setting (`audit_days`); an active legal hold on the audit class keeps what it
//! covers; support access records leave on their own, operator-set window
//! (`AppState::support_audit_cutoff`).

use std::collections::{BTreeMap, HashMap};

use grdr_comply::HoldLifecycle;
use grdr_model::AuditEntry;
use grdr_schema::audit_kinds::{AuditRetentionClass, audit_kind_spec};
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
    routine_per_org_max: usize,
}

impl AuditExpiry {
    pub(crate) fn new(
        data: &StoreData,
        now: Timestamp,
        support_cutoff: Option<Timestamp>,
        routine_per_org_max: usize,
    ) -> Self {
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
            routine_per_org_max,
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

    /// Drops entries past their window, then each organisation's oldest routine entries beyond
    /// its bound.
    pub(crate) fn retain(&self, audit: &mut Vec<AuditEntry>) {
        audit.retain(|entry| self.keeps(entry));
        self.cap_routine(audit);
    }

    fn cap_routine(&self, audit: &mut Vec<AuditEntry>) {
        let mut routine_per_org: HashMap<Option<&str>, usize> = HashMap::new();
        for entry in audit.iter().filter(|entry| is_routine(entry)) {
            let count = routine_per_org.entry(entry.org_id.as_deref()).or_default();
            *count = count.saturating_add(1);
        }
        let mut surplus: HashMap<Option<String>, usize> = routine_per_org
            .into_iter()
            .filter_map(|(org, count)| {
                let over = count.checked_sub(self.routine_per_org_max)?;
                (over > 0).then(|| (org.map(str::to_owned), over))
            })
            .collect();
        if surplus.is_empty() {
            return;
        }
        audit.sort_unstable_by(|a, b| (a.timestamp, &a.id).cmp(&(b.timestamp, &b.id)));
        audit.retain(|entry| {
            if !is_routine(entry) {
                return true;
            }
            match surplus.get_mut(&entry.org_id) {
                Some(over) if *over > 0 => {
                    *over = over.saturating_sub(1);
                    false
                }
                _ => true,
            }
        });
        audit.sort_unstable_by(|a, b| (b.timestamp, &b.id).cmp(&(a.timestamp, &a.id)));
    }
}

fn is_routine(entry: &AuditEntry) -> bool {
    audit_kind_spec(&entry.kind).class == AuditRetentionClass::Routine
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

    const ROUTINE_MAX: usize = 100;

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

    fn in_org(mut entry: AuditEntry, org: &str) -> AuditEntry {
        entry.org_id = Some(org.to_owned());
        entry
    }

    #[test]
    fn age_alone_removes_security_entries_and_volume_never_does() {
        let data = StoreData::default();
        let now = Timestamp::now();
        let expiry = AuditExpiry::new(&data, now, None, ROUTINE_MAX);
        let window_days = i64::from(data.defaults.config.retention.audit_days);
        let old = now
            .checked_sub(SignedDuration::from_secs(
                (window_days + 1).saturating_mul(SECONDS_PER_DAY),
            ))
            .expect("old");
        let mut audit: Vec<AuditEntry> = (0..10_000)
            .map(|n| {
                let mut e = entry("policy.rule.updated", now);
                e.id = format!("aud_{n}");
                e
            })
            .collect();
        audit.push(entry("policy.rule.updated", old));
        expiry.retain(&mut audit);
        assert_eq!(audit.len(), 10_000);
    }

    #[test]
    fn routine_entries_beyond_an_organisations_bound_leave_oldest_first_and_only_there() {
        let data = StoreData::default();
        let now = Timestamp::now();
        let expiry = AuditExpiry::new(&data, now, None, ROUTINE_MAX);
        let at = |n: usize| {
            now.checked_sub(SignedDuration::from_secs(i64::try_from(n).expect("small")))
                .expect("past instant")
        };
        let mut audit = Vec::new();
        for n in 0..(ROUTINE_MAX + 10) {
            let mut e = in_org(entry("audit.access", at(n)), "org_a");
            e.id = format!("a_{n}");
            audit.push(e);
        }
        audit.push(in_org(entry("audit.access", at(0)), "org_b"));
        audit.push(in_org(entry("policy.rule.updated", at(1_000_000)), "org_a"));
        expiry.retain(&mut audit);
        let org_a_routine = audit
            .iter()
            .filter(|e| e.org_id.as_deref() == Some("org_a") && e.kind == "audit.access")
            .count();
        assert_eq!(org_a_routine, ROUTINE_MAX);
        assert!(audit.iter().any(|e| e.id == "a_0"));
        assert!(
            !audit
                .iter()
                .any(|e| e.id == format!("a_{}", ROUTINE_MAX + 9))
        );
        assert!(audit.iter().any(|e| e.org_id.as_deref() == Some("org_b")));
        assert!(audit.iter().any(|e| e.kind == "policy.rule.updated"));
    }

    #[test]
    fn support_records_follow_their_own_cutoff() {
        let data = StoreData::default();
        let now = Timestamp::now();
        let yesterday = now
            .checked_sub(SignedDuration::from_secs(SECONDS_PER_DAY))
            .expect("yesterday");
        let expiry = AuditExpiry::new(&data, now, Some(now), ROUTINE_MAX);
        assert!(!expiry.keeps(&entry("support.access.approved", yesterday)));
        assert!(expiry.keeps(&entry("policy.rule.updated", yesterday)));
    }
}
