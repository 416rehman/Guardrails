// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_core::policy;
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_NOT_FOUND};
use grdr_model::{
    ApprovalGrade, CodedError, CreateRuleInput, LayerScope, Mode, PolicyAuditSource, PolicyRule,
    ReplaySummary, UpdateRuleInput, UpdateRuleModeInput, slugify_id,
};

use crate::auth::AuthContext;

use super::AppState;
use super::customer_packs::{
    customer_pack, ensure_customer_pack, managed_declared_reads, pack_read_only,
};
pub(crate) use super::policy_audit::pack_revision_error;
pub(super) use super::policy_audit::sign_policy_pack;
use super::policy_audit::{RuleChangeEvent, rule_pack};

pub(crate) const CODE_POLICY_SUBJECT_REQUIRED: &str = "GRDR-POL-0012";

pub(crate) struct PolicyWriter<'a> {
    pub(super) tenant_id: &'a str,
    pub(super) principal: &'a str,
    pub(super) source: PolicyAuditSource,
    pub(super) auth: Option<&'a AuthContext>,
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
            tenant_id: &auth.tenant_id,
            principal: &auth.principal_id,
            source,
            auth: Some(auth),
        })
    }

    pub(super) fn with_confirm_note(&self, summary: impl Into<String>) -> String {
        match self.auth {
            Some(auth) => auth.with_confirm_note(summary),
            None => summary.into(),
        }
    }

    pub(super) fn mark_confirm_audit_recorded(&self) {
        if let Some(auth) = self.auth {
            auth.mark_confirm_audit_recorded();
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(principal: &'a str) -> Self {
        Self {
            tenant_id: crate::auth::DEFAULT_TENANT,
            principal,
            source: PolicyAuditSource::Api,
            auth: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test_org(tenant_id: &'a str, principal: &'a str) -> Self {
        Self {
            tenant_id,
            principal,
            source: PolicyAuditSource::Api,
            auth: None,
        }
    }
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

        let pack_id = match input.pack_id.filter(|id| !id.trim().is_empty()) {
            Some(id) => id,
            None => LayerScope::organisation()
                .customer_pack_id()
                .ok_or_else(pack_revision_error)?,
        };
        let owner =
            LayerScope::owning_customer_pack(&pack_id).ok_or_else(|| pack_read_only(&pack_id))?;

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

        let tenant_id = writer.tenant_id.to_owned();
        {
            let mut guard = self.inner.write().await;
            if guard
                .packs_for(&tenant_id)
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
            let existing = guard
                .packs_for(&tenant_id)
                .iter()
                .position(|p| p.id == pack_id);
            let created = existing.is_none();
            let slot = match existing {
                Some(slot) => slot,
                None => {
                    if !guard.scope_is_known(&tenant_id, &owner) {
                        return Err(CodedError::new(
                            CODE_NOT_FOUND,
                            format!("Policy pack `{pack_id}` was not found."),
                            "Create rules in the organisation pack, or in a group that has devices.",
                        ));
                    }
                    let packs = guard.org_packs_mut(&tenant_id);
                    let reads = managed_declared_reads(packs);
                    packs.push(customer_pack(&pack_id, &owner, reads));
                    packs.len().saturating_sub(1)
                }
            };
            let packs = guard.packs_for(&tenant_id);
            let mut pack = packs.get(slot).cloned().ok_or_else(pack_revision_error)?;
            pack.rules.push(rule.clone());
            let published = self.publish_rule_change(
                &mut guard,
                slot,
                pack,
                RuleChangeEvent {
                    writer,
                    kind: "policy.rule.created",
                    summary: format!(
                        "Created rule `{}` in mode {}",
                        rule.title,
                        rule.mode.label()
                    ),
                    before: None,
                    after: Some(rule.clone()),
                },
            );
            if published.is_err() && created {
                guard.org_packs_mut(&tenant_id).retain(|p| p.id != pack_id);
            }
            published?;
        }

        self.emit_live(
            &tenant_id,
            crate::access::perm::POLICY_READ,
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
        let tenant_id = writer.tenant_id.to_owned();
        let managed = {
            let guard = self.inner.read().await;
            let (_, pack) = rule_pack(&guard, &tenant_id, rule_id)?;
            LayerScope::owning_customer_pack(&pack.id).is_none()
        };
        if managed {
            return self
                .set_managed_rule_mode(writer, rule_id, input.mode)
                .await;
        }
        let updated = {
            let mut guard = self.inner.write().await;
            let (slot, mut pack) = rule_pack(&guard, &tenant_id, rule_id)?;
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
            self.publish_rule_change(
                &mut guard,
                slot,
                pack,
                RuleChangeEvent {
                    writer,
                    kind: "policy.rule.mode_updated",
                    summary,
                    before: Some(before),
                    after: Some(rule.clone()),
                },
            )?;
            rule
        };

        self.emit_live(
            &tenant_id,
            crate::access::perm::POLICY_READ,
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

        let tenant_id = writer.tenant_id.to_owned();
        let updated = {
            let mut guard = self.inner.write().await;
            let (slot, mut pack) = rule_pack(&guard, &tenant_id, rule_id)?;
            ensure_customer_pack(&pack)?;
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
            self.publish_rule_change(
                &mut guard,
                slot,
                pack,
                RuleChangeEvent {
                    writer,
                    kind: "policy.rule.updated",
                    summary: format!("Updated rule `{}`", rule.title),
                    before: Some(before),
                    after: Some(rule.clone()),
                },
            )?;
            rule
        };

        self.emit_live(
            &tenant_id,
            crate::access::perm::POLICY_READ,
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
        let tenant_id = writer.tenant_id.to_owned();
        let removed = {
            let mut guard = self.inner.write().await;
            let (slot, mut pack) = rule_pack(&guard, &tenant_id, rule_id)?;
            ensure_customer_pack(&pack)?;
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
            self.publish_rule_change(
                &mut guard,
                slot,
                pack,
                RuleChangeEvent {
                    writer,
                    kind: "policy.rule.deleted",
                    summary: format!("Deleted rule `{}`", rule.title),
                    before: Some(rule.clone()),
                    after: None,
                },
            )?;
            rule
        };

        self.emit_live(
            &tenant_id,
            crate::access::perm::POLICY_READ,
            "policy.changed",
            format!("Deleted rule {}", removed.title),
            None,
        );
        Ok(removed)
    }

    pub async fn replay_rule(
        &self,
        tenant_id: &str,
        rule_id: &str,
        candidate_mode: Mode,
    ) -> Result<ReplaySummary, CodedError> {
        let local = self.outbox_mode() != super::surfaces_exports::OutboxMode::Shared;
        let guard = self.inner.read().await;
        let rule = guard
            .packs_for(tenant_id)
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
        let attempts: Vec<_> = guard
            .attempts
            .iter()
            .filter(|a| {
                super::surfaces_exports::org_owns_record(
                    &guard,
                    tenant_id,
                    &a.session_id,
                    &a.device_id,
                    local,
                )
            })
            .cloned()
            .collect();
        Ok(policy::replay_rule(&attempts, &rule, candidate_mode))
    }
}

pub(crate) fn policy_subject_required() -> CodedError {
    CodedError::new(
        CODE_POLICY_SUBJECT_REQUIRED,
        "Policy changes require an authenticated subject.",
        "Sign in with a principal authorized to change policy.",
    )
}
