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
use super::state_types::RuleAuthor;
use super::{AppState, MAX_RETAINED_EVENTS, StoreData};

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
        audit: &[AuditEntry],
        rule_authors: &BTreeMap<String, RuleAuthor>,
        finding: Option<&Finding>,
    ) -> Result<(), CodedError> {
        if let Some(storage) = &self.storage {
            storage.persist_policy_audit(packs, removed_pack_ids, audit, rule_authors, finding)?;
        }
        Ok(())
    }

    pub(super) fn publish_rule_change(
        &self,
        data: &mut StoreData,
        slot: usize,
        mut pack: PolicyPack,
        event: RuleChangeEvent<'_>,
    ) -> Result<(), CodedError> {
        let current = data.packs.get(slot).ok_or_else(pack_revision_error)?;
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
        let id = format!("aud_{}", Uuid::now_v7().simple());
        let entry = AuditEntry {
            timestamp: Timestamp::now(),
            kind: event.kind.into(),
            actor: event.writer.principal.to_owned(),
            summary: event.summary,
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
        data.audit.insert(0, entry);
        let overflow = (data.audit.len() > MAX_RETAINED_EVENTS)
            .then(|| data.audit.split_off(MAX_RETAINED_EVENTS));
        if let Err(err) = self.persist_policy_audit(
            std::slice::from_ref(&pack),
            &[],
            &data.audit,
            &data.rule_authors,
            None,
        ) {
            data.audit.remove(0);
            if let Some(tail) = overflow {
                data.audit.extend(tail);
            }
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
        if let Some(slot_ref) = data.packs.get_mut(slot) {
            *slot_ref = pack;
        }
        self.observe_live_feed(data);
        self.bump_revision(CollectionKind::Packs);
        self.bump_revision(CollectionKind::AuditEvents);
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

fn authorize_pack_edit(before: &PolicyPack, after: &PolicyPack) -> Result<(), CodedError> {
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

pub(super) fn rule_pack(data: &StoreData, id: &str) -> Result<(usize, PolicyPack), CodedError> {
    data.packs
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
