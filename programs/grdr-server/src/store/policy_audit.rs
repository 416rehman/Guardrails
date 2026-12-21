// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_crypto::SigningKeypair;
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_STORE_IO};
use grdr_model::{
    AuditEntry, CodedError, Finding, PolicyAuditChange, PolicyPack, PolicyRule, SignatureStatus,
    SigningKeypairExt as _, pack_revision_digest, verify_pack,
};
use grdr_proto::common::CollectionKind;
use grdr_review::{ReviewRequirement, diff_policy_packs};

use super::policy_ops::PolicyWriter;
use super::state_types::{RuleAuthor, RuleHitCounters};
use super::{AppState, StoreData};

pub(crate) struct PolicyAuditKv<'a> {
    pub(crate) packs_by_org: Option<&'a BTreeMap<String, Vec<PolicyPack>>>,
    pub(crate) rule_hits_by_org: Option<&'a BTreeMap<String, BTreeMap<String, RuleHitCounters>>>,
    pub(crate) rule_authors: Option<&'a BTreeMap<String, RuleAuthor>>,
}

pub(super) struct RuleChangeEvent<'a> {
    pub(super) writer: PolicyWriter<'a>,
    pub(super) kind: &'a str,
    pub(super) summary: String,
    pub(super) before: Option<PolicyRule>,
    pub(super) after: Option<PolicyRule>,
}

impl AppState {
    pub(crate) fn sign_published_pack(&self, pack: &mut PolicyPack) -> Result<(), CodedError> {
        if verify_pack(pack, &self.trusted_keys()) == SignatureStatus::Verified {
            return Ok(());
        }
        sign_policy_pack(&self.signing_key, pack)
    }

    pub(crate) fn persist_policy_audit(
        &self,
        packs: &[PolicyPack],
        removed_pack_ids: &[&str],
        kv: PolicyAuditKv<'_>,
        audit: &[AuditEntry],
        finding: Option<&Finding>,
    ) -> Result<(), CodedError> {
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        let packs_by_org_json = kv
            .packs_by_org
            .map(|by_org| {
                let signed_by_org = super::persistence::signed_packs_by_org(by_org);
                encode_policy_kv(
                    &signed_by_org,
                    "The server could not serialize per-organisation policy packs.",
                )
            })
            .transpose()?;
        let rule_hits_json = kv
            .rule_hits_by_org
            .map(|hits| {
                encode_policy_kv(
                    hits,
                    "The server could not serialize per-organisation rule hit counters.",
                )
            })
            .transpose()?;
        let rule_authors_json = kv
            .rule_authors
            .map(|authors| {
                encode_policy_kv(
                    authors,
                    "The server could not serialize the policy rule author map.",
                )
            })
            .transpose()?;
        let mut extra_kv = Vec::with_capacity(3);
        if let Some(raw) = packs_by_org_json.as_deref() {
            extra_kv.push((super::persistence::KV_KEY_PACKS_BY_ORG, raw));
        }
        if let Some(raw) = rule_hits_json.as_deref() {
            extra_kv.push((super::persistence::KV_KEY_RULE_HITS, raw));
        }
        if let Some(raw) = rule_authors_json.as_deref() {
            extra_kv.push((super::persistence::KV_KEY_RULE_AUTHORS, raw));
        }
        storage.persist_policy_audit(packs, removed_pack_ids, &extra_kv, audit, finding)
    }

    pub(crate) fn persist_org_policy_audit(
        &self,
        packs_by_org: &BTreeMap<String, Vec<PolicyPack>>,
        rule_hits_by_org: Option<&BTreeMap<String, BTreeMap<String, RuleHitCounters>>>,
        rule_authors: Option<&BTreeMap<String, RuleAuthor>>,
        audit: &[AuditEntry],
        finding: Option<&Finding>,
    ) -> Result<(), CodedError> {
        self.persist_policy_audit(
            &[],
            &[],
            PolicyAuditKv {
                packs_by_org: Some(packs_by_org),
                rule_hits_by_org,
                rule_authors,
            },
            audit,
            finding,
        )
    }

    pub(super) fn publish_rule_change(
        &self,
        data: &mut StoreData,
        slot: usize,
        mut pack: PolicyPack,
        event: RuleChangeEvent<'_>,
    ) -> Result<(), CodedError> {
        let org_id = event.writer.tenant_id.to_owned();
        let current = data
            .packs_for(&org_id)
            .get(slot)
            .ok_or_else(pack_revision_error)?;
        authorize_pack_edit(current, &pack)?;
        if current != &pack {
            sign_policy_pack(&self.signing_key, &mut pack)?;
        } else {
            self.sign_published_pack(&mut pack)?;
        }
        let digest = pack_revision_digest(&pack).map_err(|_| pack_revision_error())?;
        let target = event
            .after
            .as_ref()
            .or(event.before.as_ref())
            .ok_or_else(pack_revision_error)?
            .id
            .clone();
        let previous_author = match &event.after {
            Some(_) => data.rule_authors.insert(
                target.clone(),
                RuleAuthor {
                    author: event.writer.principal.to_owned(),
                    author_sponsor: None,
                },
            ),
            None => data.rule_authors.remove(&target),
        };
        let deleted_rule_id =
            (event.before.is_some() && event.after.is_none()).then(|| target.clone());
        let id = format!("aud_{}", Uuid::now_v7().simple());
        let summary = event.writer.with_confirm_note(event.summary);
        let entry = AuditEntry {
            organisation: Some(org_id.clone()),
            timestamp: Timestamp::now(),
            kind: event.kind.into(),
            actor: event.writer.principal.to_owned(),
            summary,
            target: target.clone(),
            policy_change: Some(Box::new(PolicyAuditChange {
                change_id: id.clone(),
                source: event.writer.source,
                source_ref: None,
                approver: None,
                pack_id: pack.id.clone(),
                revision_digest: Some(digest),
                before: event.before,
                after: event.after,
            })),
            id,
        };
        let prev_audit = data.audit.clone();
        let prev_packs_by_org = data.packs_by_org.clone();
        let prev_rule_hits = data.rule_hits_by_org.clone();
        data.audit.insert(0, entry);
        super::device_audit::keep_within_budgets(&mut data.audit);
        {
            let packs = data.org_packs_mut(&org_id);
            let slot_ref = packs.get_mut(slot).ok_or_else(pack_revision_error)?;
            *slot_ref = pack;
            let unsigned_essentials = grdr_core::policy::essentials_pack();
            for existing in packs.iter_mut() {
                if existing.signature.is_none() && *existing == unsigned_essentials {
                    sign_policy_pack(&self.signing_key, existing)?;
                }
            }
        }
        if let Some(deleted_id) = deleted_rule_id {
            data.prune_rule_hits_for(&org_id, &deleted_id);
        }
        let persisted = data.bind_organisation(self.org_id()).and_then(|()| {
            self.persist_org_policy_audit(
                &data.packs_by_org,
                Some(&data.rule_hits_by_org),
                Some(&data.rule_authors),
                &data.audit,
                None,
            )
        });
        if let Err(err) = persisted {
            data.audit = prev_audit;
            data.packs_by_org = prev_packs_by_org;
            data.rule_hits_by_org = prev_rule_hits;
            match previous_author {
                Some(prev) => {
                    data.rule_authors.insert(target, prev);
                }
                None => {
                    data.rule_authors.remove(&target);
                }
            }
            return Err(err);
        }
        self.observe_live_feed(data);
        self.bump_revision(CollectionKind::Packs);
        self.bump_revision(CollectionKind::AuditEvents);
        event.writer.mark_confirm_audit_recorded();
        Ok(())
    }
}

pub(crate) fn pack_revision_error() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "The server could not prepare the signed policy pack.",
        "Check the server signing key and retry.",
    )
}

pub(super) fn sign_policy_pack(
    key: &SigningKeypair,
    pack: &mut PolicyPack,
) -> Result<(), CodedError> {
    key.sign_pack(pack).map_err(|_| {
        CodedError::new(
            CODE_STORE_IO,
            "Could not sign the policy pack.",
            "Check the server signing key and retry.",
        )
    })
}

pub(super) fn authorize_pack_edit(
    before: &PolicyPack,
    after: &PolicyPack,
) -> Result<(), CodedError> {
    if before == after {
        return Ok(());
    }
    let review = diff_policy_packs(before, after).map_err(|_| {
        CodedError::new(
            CODE_INVALID_INPUT,
            "The policy pack could not be reviewed.",
            "Check the pack for duplicate rules.",
        )
    })?;
    match review.requirement {
        ReviewRequirement::AutoApply => Ok(()),
        ReviewRequirement::StepUpApproval { .. } => Err(CodedError::new(
            CODE_CONFLICT,
            "This policy edit requires approval.",
            "Submit a PolicyChange for review and approval.",
        )),
        ReviewRequirement::Denied => Err(CodedError::new(
            CODE_CONFLICT,
            "This policy edit changes a locked floor rule.",
            "Keep locked floor rules in place.",
        )),
    }
}

pub(super) fn rule_pack(
    data: &StoreData,
    tenant_id: &str,
    id: &str,
) -> Result<(usize, PolicyPack), CodedError> {
    data.packs_for(tenant_id)
        .iter()
        .enumerate()
        .find(|(_, pack)| pack.rules.iter().any(|rule| rule.id == id))
        .map(|(slot, pack)| (slot, pack.clone()))
        .ok_or_else(|| {
            CodedError::new(
                CODE_NOT_FOUND,
                format!("Policy rule `{id}` does not exist."),
                "Verify the rule id on Protect.",
            )
        })
}

fn encode_policy_kv(value: &impl serde::Serialize, message: &str) -> Result<String, CodedError> {
    serde_json::to_string(value)
        .map_err(|_| CodedError::new(CODE_STORE_IO, message, "Retry the policy change."))
}

#[cfg(test)]
mod tests {
    use grdr_model::{ActionClass, CreateRuleInput, DecideInput, Mode, RuleMatch};
    use uuid::Uuid;

    use super::*;
    use crate::store::StorageBackend;

    #[tokio::test]
    async fn publish_rule_change_persists_pruned_rule_hits_and_rolls_back_on_failure() {
        let dir = std::env::temp_dir().join(format!("grdr-publish-prune-{}", Uuid::now_v7()));
        let backend = StorageBackend::Disk(dir.clone());
        let state = AppState::init(backend.clone(), false).unwrap();

        let created = state
            .create_rule(
                PolicyWriter::for_test("alice"),
                CreateRuleInput {
                    pack_id: None,
                    title: "Prune target rule".into(),
                    description: "Hit before deletion".into(),
                    mode: Mode::Watch,
                    min_grade: None,
                    matcher: RuleMatch {
                        action_classes: vec![ActionClass::NetRequest],
                        target_prefixes: vec!["http://publish-prune.example/".into()],
                        target_contains: Vec::new(),
                        agents: Vec::new(),
                    },
                    reason_template: "Observed".into(),
                    cedar: None,
                },
            )
            .await
            .unwrap();

        let receipt = state
            .evaluate_and_record(
                DecideInput {
                    session_id: Some("sess-pub-prune".into()),
                    device_id: Some("dev-pub-prune".into()),
                    device_name: Some("pub-host".into()),
                    agent_name: "claude-code".into(),
                    action_class: ActionClass::NetRequest,
                    control_point: None,
                    target: "http://publish-prune.example/ping".into(),
                    summary: None,
                },
                "bob",
            )
            .await
            .unwrap();
        assert_eq!(receipt.rule_id.as_deref(), Some(created.id.as_str()));

        let db = rusqlite::Connection::open(dir.join("relational.sqlite3")).unwrap();
        db.execute_batch(
            "CREATE TRIGGER test_refuse_rule_hits_pub_ins BEFORE INSERT ON tenant_kv
              WHEN NEW.entry_key = 'rule_hits_by_org'
              BEGIN SELECT RAISE(ABORT, 'rule_hits_by_org insert failed'); END;
             CREATE TRIGGER test_refuse_rule_hits_pub_upd BEFORE UPDATE ON tenant_kv
              WHEN NEW.entry_key = 'rule_hits_by_org'
              BEGIN SELECT RAISE(ABORT, 'rule_hits_by_org update failed'); END;",
        )
        .unwrap();

        {
            let mut guard = state.inner.write().await;
            let (slot, mut pack) = rule_pack(
                &guard,
                super::super::organisation_tests::FIXTURE_ID,
                &created.id,
            )
            .unwrap();
            pack.rules.retain(|r| r.id != created.id);
            sign_policy_pack(&state.signing_key, &mut pack).unwrap();
            *guard
                .org_packs_mut(super::super::organisation_tests::FIXTURE_ID)
                .get_mut(slot)
                .unwrap() = pack.clone();

            let err = state
                .publish_rule_change(
                    &mut guard,
                    slot,
                    pack,
                    RuleChangeEvent {
                        writer: PolicyWriter::for_test("bob"),
                        kind: "policy.rule.deleted",
                        summary: format!("Deleted rule `{}`", created.title),
                        before: Some(created.clone()),
                        after: None,
                    },
                )
                .unwrap_err();
            assert_eq!(err.code, grdr_rel_sqlite::CODE_REL_IO);
            assert_eq!(
                guard
                    .rule_hits_by_org
                    .get(super::super::organisation_tests::FIXTURE_ID)
                    .and_then(|hits| hits.get(&created.id))
                    .map(|c| c.hits),
                Some(1),
                "publish_rule_change failure must roll back rule_hits_by_org in memory"
            );
        }

        db.execute_batch(
            "DROP TRIGGER test_refuse_rule_hits_pub_ins;
             DROP TRIGGER test_refuse_rule_hits_pub_upd;",
        )
        .unwrap();
        drop(db);

        {
            let mut guard = state.inner.write().await;
            let slot = 0;
            let pack = guard
                .packs_for(super::super::organisation_tests::FIXTURE_ID)
                .get(slot)
                .unwrap()
                .clone();
            state
                .publish_rule_change(
                    &mut guard,
                    slot,
                    pack,
                    RuleChangeEvent {
                        writer: PolicyWriter::for_test("bob"),
                        kind: "policy.rule.deleted",
                        summary: format!("Deleted rule `{}`", created.title),
                        before: Some(created.clone()),
                        after: None,
                    },
                )
                .unwrap();
            assert!(
                guard
                    .rule_hits_by_org
                    .get(super::super::organisation_tests::FIXTURE_ID)
                    .and_then(|hits| hits.get(&created.id))
                    .is_none(),
                "publish_rule_change must prune deleted rule hits in memory"
            );
        }
        drop(state);

        let reopened = AppState::init(backend, false).unwrap();
        let guard = reopened.inner.read().await;
        assert!(
            guard
                .rule_hits_by_org
                .get(super::super::organisation_tests::FIXTURE_ID)
                .and_then(|hits| hits.get(&created.id))
                .is_none(),
            "reloading from disk must not resurrect deleted rule hits"
        );
        drop(guard);
        drop(reopened);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
