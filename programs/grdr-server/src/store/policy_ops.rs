// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use uuid::Uuid;

use grdr_core::policy;
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_STORE_IO};
use grdr_model::{
    ApprovalGrade, AuditEntry, CodedError, CreateRuleInput, Finding, Mode, PolicyAuditChange,
    PolicyAuditSource, PolicyPack, PolicyRule, ReplaySummary, SigningKeypairExt as _,
    UpdateRuleInput, UpdateRuleModeInput, pack_revision_digest, slugify_id,
};

use grdr_proto::common::CollectionKind;

use crate::auth::AuthContext;

use super::{AppState, StoreData};

pub(crate) const CODE_POLICY_SUBJECT_REQUIRED: &str = "GRDR-POL-0011";

pub(crate) struct PolicyWriter<'a> {
    principal: &'a str,
    source: PolicyAuditSource,
}

impl<'a> PolicyWriter<'a> {
    pub(crate) fn new(
        auth: &'a AuthContext,
        source: PolicyAuditSource,
    ) -> Result<Self, CodedError> {
        if auth.principal_id.trim().is_empty() {
            return Err(policy_subject_required());
        }
        Ok(Self {
            principal: &auth.principal_id,
            source,
        })
    }
}

pub(crate) fn policy_subject_required() -> CodedError {
    CodedError::new(
        CODE_POLICY_SUBJECT_REQUIRED,
        "Policy changes require an authenticated subject.",
        "Sign in with a principal authorized to change policy.",
    )
}

pub(crate) fn pack_revision_error() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "The server could not prepare the signed policy pack.",
        "Check the server signing key and retry.",
    )
}

impl AppState {
    pub(crate) async fn create_rule(
        &self,
        writer: PolicyWriter<'_>,
        input: CreateRuleInput,
    ) -> Result<PolicyRule, CodedError> {
        if input.title.trim().is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Rule title cannot be empty.",
                "Provide a concise sentence-case title for the rule.",
            ));
        }

        let pack_id = input
            .pack_id
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(|| "pack-essentials-slice0".into());

        let mut rule = PolicyRule {
            id: format!("custom.{}", slugify_id(&input.title, 48, "node")),
            title: input.title,
            description: input.description,
            mode: input.mode,
            min_grade: input.min_grade.unwrap_or(ApprovalGrade::G1),
            enabled: input.mode != Mode::Off,
            locked: false,
            matcher: input.matcher,
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: input.reason_template,
            cedar: None,
        };
        let cedar_source = match input.cedar.filter(|s| !s.trim().is_empty()) {
            Some(custom) => custom,
            None => policy::render_rule_cedar(&rule),
        };
        policy::validate_cedar_rule(&cedar_source).map_err(|err| {
            CodedError::new(
                CODE_INVALID_INPUT,
                format!("Invalid Cedar rule policy: {err}"),
                "Fix the Cedar policy syntax or schema types before saving.",
            )
        })?;
        rule.cedar = Some(cedar_source);

        {
            let mut guard = self.inner.write().await;
            let Some(slot) = guard.packs.iter().position(|p| p.id == pack_id) else {
                return Err(CodedError::new(
                    CODE_NOT_FOUND,
                    format!("Policy pack `{pack_id}` was not found."),
                    "Select an existing policy pack.",
                ));
            };
            let mut pack = guard
                .packs
                .get(slot)
                .cloned()
                .ok_or_else(pack_revision_error)?;
            if guard
                .packs
                .iter()
                .flat_map(|pack| &pack.rules)
                .any(|saved| saved.id == rule.id)
            {
                return Err(CodedError::new(
                    CODE_CONFLICT,
                    "A policy rule with this identifier already exists.",
                    "Choose a different rule title.",
                ));
            }
            pack.rules.push(rule.clone());
            let entry = self.rule_audit(
                writer,
                &mut pack,
                "policy.rule.created",
                format!(
                    "Created rule `{}` in mode {}",
                    rule.title,
                    rule.mode.label()
                ),
                None,
                Some(rule.clone()),
            )?;
            self.publish_rule_change(&mut guard, slot, pack, entry)?;
        }

        self.emit_live(
            "policy.changed",
            format!("Created rule {} in {} mode", rule.title, rule.mode.label()),
            None,
        );
        Ok(rule)
    }

    pub(crate) async fn update_rule_mode(
        &self,
        writer: PolicyWriter<'_>,
        rule_id: &str,
        input: UpdateRuleModeInput,
    ) -> Result<PolicyRule, CodedError> {
        let updated = {
            let mut guard = self.inner.write().await;
            let (slot, mut pack) = rule_pack(&guard, rule_id)?;
            let rule = pack
                .rules
                .iter_mut()
                .find(|rule| rule.id == rule_id)
                .ok_or_else(pack_revision_error)?;
            if rule.locked && input.mode < rule.mode {
                return Err(CodedError::new(
                    CODE_CONFLICT,
                    format!(
                        "Locked baseline rule `{}` cannot be weakened below {}.",
                        rule.title,
                        rule.mode.label()
                    ),
                    "Keep Essentials floor rules in Block mode or grant a scoped exception.",
                ));
            }
            let before = rule.clone();
            rule.mode = input.mode;
            rule.enabled = input.mode != Mode::Off;
            let rule = rule.clone();
            let summary = format!(
                "Changed `{}` mode from {} to {}{}",
                rule.id,
                before.mode.label(),
                rule.mode.label(),
                if input.replay_confirmed.unwrap_or(false) {
                    " (replay verified)"
                } else {
                    ""
                },
            );
            let entry = self.rule_audit(
                writer,
                &mut pack,
                "policy.rule.mode_updated",
                summary,
                Some(before),
                Some(rule.clone()),
            )?;
            self.publish_rule_change(&mut guard, slot, pack, entry)?;
            rule
        };

        self.emit_live(
            "policy.changed",
            format!("Rule {} set to {}", updated.title, updated.mode.label()),
            None,
        );
        Ok(updated)
    }

    pub(crate) async fn update_rule(
        &self,
        writer: PolicyWriter<'_>,
        rule_id: &str,
        input: UpdateRuleInput,
    ) -> Result<PolicyRule, CodedError> {
        if let Some(title) = &input.title
            && title.trim().is_empty()
        {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Rule title cannot be empty.",
                "Provide a concise sentence-case title for the rule.",
            ));
        }

        let updated = {
            let mut guard = self.inner.write().await;
            let (slot, mut pack) = rule_pack(&guard, rule_id)?;
            let rule = pack
                .rules
                .iter_mut()
                .find(|rule| rule.id == rule_id)
                .ok_or_else(pack_revision_error)?;
            if rule.locked {
                return Err(CodedError::new(
                    CODE_CONFLICT,
                    format!("Locked baseline rule `{}` cannot be edited.", rule.title),
                    "Clone or create a custom rule instead of modifying floor rules.",
                ));
            }
            let before = rule.clone();
            if let Some(title) = input.title {
                rule.title = title;
            }
            if let Some(description) = input.description {
                rule.description = description;
            }
            if let Some(mode) = input.mode {
                rule.mode = mode;
                rule.enabled = mode != Mode::Off;
            }
            if let Some(min_grade) = input.min_grade {
                rule.min_grade = min_grade;
            }
            let matcher_updated = input.matcher.is_some();
            if let Some(matcher) = input.matcher {
                rule.matcher = matcher;
            }
            if let Some(reason_template) = input.reason_template {
                rule.reason_template = reason_template;
            }
            if let Some(cedar_src) = input.cedar.filter(|s| !s.trim().is_empty()) {
                policy::validate_cedar_rule(&cedar_src).map_err(|err| {
                    CodedError::new(
                        CODE_INVALID_INPUT,
                        format!("Invalid Cedar rule policy: {err}"),
                        "Fix the Cedar policy syntax or schema types before saving.",
                    )
                })?;
                rule.cedar = Some(cedar_src);
            } else if rule.cedar.is_none() || matcher_updated {
                let rendered = policy::render_rule_cedar(rule);
                policy::validate_cedar_rule(&rendered).map_err(|err| {
                    CodedError::new(
                        CODE_INVALID_INPUT,
                        format!("Invalid Cedar rule policy: {err}"),
                        "Verify rule action classes and matcher targets.",
                    )
                })?;
                rule.cedar = Some(rendered);
            }
            let rule = rule.clone();
            let entry = self.rule_audit(
                writer,
                &mut pack,
                "policy.rule.updated",
                format!("Updated rule `{}`", rule.title),
                Some(before),
                Some(rule.clone()),
            )?;
            self.publish_rule_change(&mut guard, slot, pack, entry)?;
            rule
        };

        self.emit_live(
            "policy.changed",
            format!("Updated rule {}", updated.title),
            None,
        );
        Ok(updated)
    }

    pub(crate) async fn delete_rule(
        &self,
        writer: PolicyWriter<'_>,
        rule_id: &str,
    ) -> Result<PolicyRule, CodedError> {
        let removed = {
            let mut guard = self.inner.write().await;
            let (slot, mut pack) = rule_pack(&guard, rule_id)?;
            let position = pack
                .rules
                .iter()
                .position(|rule| rule.id == rule_id)
                .ok_or_else(pack_revision_error)?;
            if let Some(rule) = pack.rules.get(position)
                && rule.locked
            {
                return Err(CodedError::new(
                    CODE_CONFLICT,
                    format!("Locked baseline rule `{}` cannot be deleted.", rule.title),
                    "Baseline floor rules are locked; switch unlocked custom rules instead.",
                ));
            }
            let rule = pack.rules.remove(position);
            let entry = self.rule_audit(
                writer,
                &mut pack,
                "policy.rule.deleted",
                format!("Deleted rule `{}`", rule.title),
                Some(rule.clone()),
                None,
            )?;
            self.publish_rule_change(&mut guard, slot, pack, entry)?;
            rule
        };

        self.emit_live(
            "policy.changed",
            format!("Deleted rule {}", removed.title),
            None,
        );
        Ok(removed)
    }

    fn rule_audit(
        &self,
        writer: PolicyWriter<'_>,
        pack: &mut PolicyPack,
        kind: &str,
        summary: String,
        before: Option<PolicyRule>,
        after: Option<PolicyRule>,
    ) -> Result<AuditEntry, CodedError> {
        self.signing_key
            .sign_pack(pack)
            .map_err(|_| pack_revision_error())?;
        let digest = pack_revision_digest(pack).map_err(|_| pack_revision_error())?;
        let target = after
            .as_ref()
            .or(before.as_ref())
            .ok_or_else(pack_revision_error)?
            .id
            .clone();
        let id = format!("aud_{}", Uuid::now_v7().simple());
        Ok(AuditEntry {
            timestamp: Timestamp::now(),
            kind: kind.into(),
            actor: writer.principal.to_owned(),
            summary,
            target,
            policy_change: Some(Box::new(PolicyAuditChange {
                change_id: id.clone(),
                source: writer.source,
                source_ref: None,
                approver: None,
                pack_id: pack.id.clone(),
                revision_digest: Some(digest),
                before,
                after,
            })),
            id,
        })
    }

    pub(crate) fn persist_policy_audit(
        &self,
        packs: &[PolicyPack],
        removed_pack_ids: &[&str],
        audit: &[AuditEntry],
        finding: Option<&Finding>,
    ) -> Result<(), CodedError> {
        if let Some(storage) = &self.storage {
            storage.persist_policy_audit(packs, removed_pack_ids, audit, finding)?;
        }
        Ok(())
    }

    fn publish_rule_change(
        &self,
        data: &mut StoreData,
        slot: usize,
        pack: PolicyPack,
        entry: AuditEntry,
    ) -> Result<(), CodedError> {
        let current = data.packs.get_mut(slot).ok_or_else(pack_revision_error)?;
        data.audit.insert(0, entry);
        if let Err(err) =
            self.persist_policy_audit(std::slice::from_ref(&pack), &[], &data.audit, None)
        {
            data.audit.remove(0);
            return Err(err);
        }
        *current = pack;
        self.bump_revision(CollectionKind::Packs);
        self.bump_revision(CollectionKind::AuditEvents);
        Ok(())
    }

    pub async fn replay_rule(
        &self,
        rule_id: &str,
        candidate_mode: Mode,
    ) -> Result<ReplaySummary, CodedError> {
        let guard = self.inner.read().await;
        let rule = guard
            .packs
            .iter()
            .flat_map(|p| p.rules.iter())
            .find(|r| r.id == rule_id)
            .cloned()
            .ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    format!("Policy rule `{rule_id}` does not exist."),
                    "Refresh policy rules before replaying.",
                )
            })?;
        Ok(policy::replay_rule(&guard.attempts, &rule, candidate_mode))
    }
}

fn rule_pack(data: &StoreData, id: &str) -> Result<(usize, PolicyPack), CodedError> {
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
