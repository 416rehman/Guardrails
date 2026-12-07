// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use uuid::Uuid;

use grdr_core::policy;
use grdr_crypto::SigningKeypair;
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_STORE_IO};
use grdr_model::{
    ApprovalGrade, AuditEntry, CodedError, CreateRuleInput, Mode, PolicyPack, PolicyRule,
    ReplaySummary, SignatureStatus, SigningKeypairExt as _, UpdateRuleInput, UpdateRuleModeInput,
    slugify_id, verify_pack,
};
use grdr_review::{ReviewRequirement, diff_policy_packs};

use super::state_types::RuleAuthor;
use super::{AppState, StoreData};

enum RuleAuthorEdit<'a> {
    Set { rule_id: &'a str, actor: &'a str },
    Remove { rule_id: &'a str },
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

impl AppState {
    pub(crate) fn sign_published_pack(&self, pack: &mut PolicyPack) -> Result<(), CodedError> {
        if verify_pack(pack, &self.trusted_keys()) == SignatureStatus::Verified {
            return Ok(());
        }
        sign_policy_pack(&self.signing_key, pack)
    }

    fn publish_rule_edit(
        &self,
        data: &mut StoreData,
        mut candidate: Vec<PolicyPack>,
        audit: AuditEntry,
        author_edit: RuleAuthorEdit<'_>,
    ) -> Result<(), CodedError> {
        for (before, after) in data.packs.iter().zip(&mut candidate) {
            if before == after {
                continue;
            }
            let review = diff_policy_packs(before, after).map_err(|_| {
                CodedError::new(
                    CODE_INVALID_INPUT,
                    "The policy pack could not be reviewed.",
                    "Check the pack for duplicate rules.",
                )
            })?;
            match review.requirement {
                ReviewRequirement::AutoApply => self.sign_published_pack(after)?,
                ReviewRequirement::StepUpApproval { .. } => {
                    return Err(CodedError::new(
                        CODE_CONFLICT,
                        "This policy edit requires approval.",
                        "Submit a PolicyChange for review and approval.",
                    ));
                }
                ReviewRequirement::Denied => {
                    return Err(CodedError::new(
                        CODE_CONFLICT,
                        "This policy edit changes a locked floor rule.",
                        "Keep locked floor rules in place.",
                    ));
                }
            }
        }
        let previous_packs = std::mem::replace(&mut data.packs, candidate);
        let previous_authors = data.rule_authors.clone();
        match author_edit {
            RuleAuthorEdit::Set { rule_id, actor } => {
                data.rule_authors.insert(
                    rule_id.to_owned(),
                    RuleAuthor {
                        author: actor.to_owned(),
                        author_sponsor: None,
                    },
                );
            }
            RuleAuthorEdit::Remove { rule_id } => {
                data.rule_authors.remove(rule_id);
            }
        }
        data.audit.insert(0, audit);
        if let Err(err) = self.persist_store(data) {
            data.packs = previous_packs;
            data.rule_authors = previous_authors;
            data.audit.remove(0);
            return Err(err);
        }
        Ok(())
    }

    pub async fn create_rule(
        &self,
        input: CreateRuleInput,
        actor: Option<&str>,
    ) -> Result<PolicyRule, CodedError> {
        if input.title.trim().is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Rule title cannot be empty.",
                "Provide a concise sentence-case title for the rule.",
            ));
        }

        let now = Timestamp::now();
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

        let actor = resolve_rule_actor(actor);
        {
            let mut guard = self.inner.write().await;
            let mut candidate = guard.packs.clone();
            let Some(pack) = candidate.iter_mut().find(|p| p.id == pack_id) else {
                return Err(CodedError::new(
                    CODE_NOT_FOUND,
                    format!("Policy pack `{pack_id}` was not found."),
                    "Select an existing policy pack.",
                ));
            };
            pack.rules.push(rule.clone());
            self.publish_rule_edit(
                &mut guard,
                candidate,
                AuditEntry {
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "policy.rule.created".into(),
                    actor: actor.clone(),
                    summary: format!(
                        "Created rule `{}` in mode {}",
                        rule.title,
                        rule.mode.label()
                    ),
                    target: rule.id.clone(),
                },
                RuleAuthorEdit::Set {
                    rule_id: &rule.id,
                    actor: &actor,
                },
            )?;
        }

        self.emit_live(
            crate::auth::DEFAULT_TENANT,
            crate::access::perm::POLICY_READ,
            "policy.changed",
            format!("Created rule {} in {} mode", rule.title, rule.mode.label()),
            None,
        );
        Ok(rule)
    }

    pub async fn update_rule_mode(
        &self,
        rule_id: &str,
        input: UpdateRuleModeInput,
    ) -> Result<PolicyRule, CodedError> {
        let now = Timestamp::now();
        let updated = {
            let mut guard = self.inner.write().await;
            let mut candidate = guard.packs.clone();
            let mut found_rule = None;
            for pack in &mut candidate {
                if let Some(rule) = pack.rules.iter_mut().find(|r| r.id == rule_id) {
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
                    let old_mode = rule.mode;
                    rule.mode = input.mode;
                    rule.enabled = input.mode != Mode::Off;
                    found_rule = Some((rule.clone(), old_mode));
                    break;
                }
            }
            let Some((rule, old_mode)) = found_rule else {
                return Err(CodedError::new(
                    CODE_NOT_FOUND,
                    format!("Policy rule `{rule_id}` does not exist."),
                    "Verify the rule id on Protect.",
                ));
            };
            let actor = resolve_rule_actor(input.actor.as_deref());
            self.publish_rule_edit(
                &mut guard,
                candidate,
                AuditEntry {
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "policy.rule.mode_updated".into(),
                    actor: actor.clone(),
                    summary: format!(
                        "Changed `{}` mode from {} to {}{}",
                        rule.id,
                        old_mode.label(),
                        rule.mode.label(),
                        if input.replay_confirmed.unwrap_or(false) {
                            " (replay verified)"
                        } else {
                            ""
                        }
                    ),
                    target: rule.id.clone(),
                },
                RuleAuthorEdit::Set {
                    rule_id: &rule.id,
                    actor: &actor,
                },
            )?;
            rule
        };

        self.emit_live(
            crate::auth::DEFAULT_TENANT,
            crate::access::perm::POLICY_READ,
            "policy.changed",
            format!("Rule {} set to {}", updated.title, updated.mode.label()),
            None,
        );
        Ok(updated)
    }

    pub async fn update_rule(
        &self,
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

        let now = Timestamp::now();
        let updated = {
            let mut guard = self.inner.write().await;
            let mut candidate = guard.packs.clone();
            let mut found = None;
            for pack in &mut candidate {
                if let Some(rule) = pack.rules.iter_mut().find(|r| r.id == rule_id) {
                    if rule.locked {
                        return Err(CodedError::new(
                            CODE_CONFLICT,
                            format!("Locked baseline rule `{}` cannot be edited.", rule.title),
                            "Clone or create a custom rule instead of modifying floor rules.",
                        ));
                    }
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
                    let cloned = rule.clone();
                    found = Some(cloned);
                    break;
                }
            }
            let Some(rule) = found else {
                return Err(CodedError::new(
                    CODE_NOT_FOUND,
                    format!("Policy rule `{rule_id}` does not exist."),
                    "Verify the rule id on Protect.",
                ));
            };
            let actor = resolve_rule_actor(input.actor.as_deref());
            self.publish_rule_edit(
                &mut guard,
                candidate,
                AuditEntry {
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "policy.rule.updated".into(),
                    actor: actor.clone(),
                    summary: format!("Updated rule `{}`", rule.title),
                    target: rule.id.clone(),
                },
                RuleAuthorEdit::Set {
                    rule_id: &rule.id,
                    actor: &actor,
                },
            )?;
            rule
        };

        self.emit_live(
            crate::auth::DEFAULT_TENANT,
            crate::access::perm::POLICY_READ,
            "policy.changed",
            format!("Updated rule {}", updated.title),
            None,
        );
        Ok(updated)
    }

    pub async fn delete_rule(
        &self,
        rule_id: &str,
        actor: Option<&str>,
    ) -> Result<PolicyRule, CodedError> {
        let now = Timestamp::now();
        let actor = resolve_rule_actor(actor);
        let removed = {
            let mut guard = self.inner.write().await;
            let mut candidate = guard.packs.clone();
            let mut deleted = None;
            for pack in &mut candidate {
                if let Some(idx) = pack.rules.iter().position(|r| r.id == rule_id) {
                    if let Some(rule) = pack.rules.get(idx)
                        && rule.locked
                    {
                        return Err(CodedError::new(
                            CODE_CONFLICT,
                            format!("Locked baseline rule `{}` cannot be deleted.", rule.title),
                            "Baseline floor rules are locked; switch unlocked custom rules instead.",
                        ));
                    }
                    let rule = pack.rules.remove(idx);
                    deleted = Some(rule);
                    break;
                }
            }
            let Some(rule) = deleted else {
                return Err(CodedError::new(
                    CODE_NOT_FOUND,
                    format!("Policy rule `{rule_id}` does not exist."),
                    "Verify the rule id on Protect.",
                ));
            };
            self.publish_rule_edit(
                &mut guard,
                candidate,
                AuditEntry {
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "policy.rule.deleted".into(),
                    actor,
                    summary: format!("Deleted rule `{}`", rule.title),
                    target: rule.id.clone(),
                },
                RuleAuthorEdit::Remove { rule_id: &rule.id },
            )?;
            rule
        };

        self.emit_live(
            crate::auth::DEFAULT_TENANT,
            crate::access::perm::POLICY_READ,
            "policy.changed",
            format!("Deleted rule {}", removed.title),
            None,
        );
        Ok(removed)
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

fn resolve_rule_actor(actor: Option<&str>) -> String {
    actor
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .unwrap_or("console-operator")
        .to_owned()
}
