// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::{
    AuditActorKind, AuditEntry, PolicyAuditChange, PolicyAuditSource, PolicyPack, PolicyRule,
    pack_revision_digest, same_signed_rule_content,
};
use jiff::Timestamp;
use uuid::Uuid;

use crate::connect_error::ApiError;
use crate::store::policy_ops::pack_revision_error;

pub(crate) struct PolicyApplyAudit<'a> {
    pub org_id: Option<&'a str>,
    pub actor: &'a str,
    pub actor_kind: AuditActorKind,
    pub approver: Option<&'a str>,
    pub source: PolicyAuditSource,
    pub source_ref: Option<&'a str>,
    pub change_id: &'a str,
    pub summary: &'a str,
}

impl PolicyApplyAudit<'_> {
    pub fn entries(
        &self,
        before: &[PolicyPack],
        after: &[PolicyPack],
    ) -> Result<Vec<AuditEntry>, ApiError> {
        let previous = packs_by_id(before);
        let current = packs_by_id(after);
        let pack_ids: BTreeSet<_> = previous.keys().chain(current.keys()).copied().collect();
        let now = Timestamp::now();
        let mut entries = Vec::new();
        for pack_id in pack_ids {
            let old = previous.get(pack_id).copied();
            let new = current.get(pack_id).copied();
            let old_digest = revision_digest(old)?;
            let new_digest = revision_digest(new)?;
            if old_digest == new_digest {
                continue;
            }
            let old_rules = rules_by_id(old);
            let new_rules = rules_by_id(new);
            let rule_ids: BTreeSet<_> = old_rules.keys().chain(new_rules.keys()).copied().collect();
            let mut rules = rule_ids
                .into_iter()
                .filter_map(|id| {
                    let before = old_rules.get(id).copied();
                    let after = new_rules.get(id).copied();
                    let changed = match (before, after) {
                        (Some(before), Some(after)) => !same_signed_rule_content(before, after),
                        _ => true,
                    };
                    changed.then_some((id, before, after))
                })
                .peekable();
            if rules.peek().is_none() {
                entries.push(self.entry(
                    now,
                    pack_id,
                    new_digest.as_deref(),
                    (pack_id, None, None),
                ));
            }
            entries.extend(rules.map(|rule| self.entry(now, pack_id, new_digest.as_deref(), rule)));
        }
        Ok(entries)
    }

    pub fn fallback_entry(&self, target: &str) -> AuditEntry {
        AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: Timestamp::now(),
            kind: "policy.gitops.applied".into(),
            actor: self.actor.into(),
            actor_kind: self.actor_kind,
            acting_as: None,
            repeat_count: None,
            summary: self.summary.into(),
            target: target.into(),
            org_id: self.org_id.map(str::to_owned),
            policy_change: None,
        }
    }

    fn entry(
        &self,
        timestamp: Timestamp,
        pack_id: &str,
        revision_digest: Option<&str>,
        (target, before, after): (&str, Option<&PolicyRule>, Option<&PolicyRule>),
    ) -> AuditEntry {
        AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp,
            kind: "policy.gitops.applied".into(),
            actor: self.actor.into(),
            actor_kind: self.actor_kind,
            acting_as: None,
            repeat_count: None,
            summary: self.summary.into(),
            target: target.into(),
            org_id: self.org_id.map(str::to_owned),
            policy_change: Some(Box::new(PolicyAuditChange {
                change_id: self.change_id.into(),
                source: self.source,
                source_ref: self.source_ref.map(str::to_owned),
                approver: self.approver.map(str::to_owned),
                pack_id: pack_id.into(),
                revision_digest: revision_digest.map(str::to_owned),
                before: before.cloned(),
                after: after.cloned(),
            })),
        }
    }
}

fn revision_digest(pack: Option<&PolicyPack>) -> Result<Option<String>, ApiError> {
    pack.map(pack_revision_digest)
        .transpose()
        .map_err(|_| pack_revision_error().into())
}

fn packs_by_id(packs: &[PolicyPack]) -> BTreeMap<&str, &PolicyPack> {
    packs.iter().map(|pack| (pack.id.as_str(), pack)).collect()
}

fn rules_by_id(pack: Option<&PolicyPack>) -> BTreeMap<&str, &PolicyRule> {
    pack.into_iter()
        .flat_map(|pack| &pack.rules)
        .map(|rule| (rule.id.as_str(), rule))
        .collect()
}
