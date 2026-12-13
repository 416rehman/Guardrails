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
use super::{AppState, StoreData};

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
        packs_by_org: Option<&BTreeMap<String, Vec<PolicyPack>>>,
        audit: &[AuditEntry],
        finding: Option<&Finding>,
    ) -> Result<(), CodedError> {
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        let packs_by_org_json = packs_by_org
            .map(|by_org| {
                let signed_by_org: BTreeMap<&str, Vec<&PolicyPack>> = by_org
                    .iter()
                    .map(|(org, org_packs)| {
                        (
                            org.as_str(),
                            org_packs
                                .iter()
                                .filter(|pack| pack.signature.is_some())
                                .collect(),
                        )
                    })
                    .collect();
                serde_json::to_string(&signed_by_org).map_err(|_| {
                    CodedError::new(
                        CODE_STORE_IO,
                        "The server could not serialize per-organisation policy packs.",
                        "Retry the policy change.",
                    )
                })
            })
            .transpose()?;
        let extra_kv = packs_by_org_json
            .as_deref()
            .map(|raw| [(super::persistence::KV_KEY_PACKS_BY_ORG, raw)]);
        storage.persist_policy_audit(
            packs,
            removed_pack_ids,
            extra_kv.as_ref().map_or(&[][..], |entries| &entries[..]),
            audit,
            finding,
        )
    }

    pub(crate) fn persist_org_policy_audit(
        &self,
        packs_by_org: &BTreeMap<String, Vec<PolicyPack>>,
        audit: &[AuditEntry],
        finding: Option<&Finding>,
    ) -> Result<(), CodedError> {
        self.persist_policy_audit(&[], &[], Some(packs_by_org), audit, finding)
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
        let deleted_rule_id =
            (event.before.is_some() && event.after.is_none()).then(|| target.clone());
        let id = format!("aud_{}", Uuid::now_v7().simple());
        let entry = AuditEntry {
            timestamp: Timestamp::now(),
            kind: event.kind.into(),
            actor: event.writer.principal.to_owned(),
            summary: event.summary,
            target,
            org_id: Some(org_id.clone()),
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
        data.audit.insert(0, entry);
        super::device_audit::keep_within_budgets(&mut data.audit);
        {
            let packs = data.org_packs_mut(&org_id);
            let slot_ref = packs.get_mut(slot).ok_or_else(pack_revision_error)?;
            *slot_ref = pack;
        }
        let persisted = self.persist_org_policy_audit(&data.packs_by_org, &data.audit, None);
        if let Err(err) = persisted {
            data.audit = prev_audit;
            data.packs_by_org = prev_packs_by_org;
            return Err(err);
        }
        if let Some(deleted_id) = deleted_rule_id {
            data.prune_rule_hits_for(&org_id, &deleted_id);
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
