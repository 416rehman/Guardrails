// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Layer settings documents per scope (provider, organisation, group, device) and the effective
//! policy each view of an organisation resolves to (design 12 section 7).

use std::collections::BTreeSet;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_core::policy::{LayerStack, compile_layer_stack};
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_UNAUTHORIZED};
use grdr_model::{
    AuditEntry, CodedError, EffectiveRuleSetting, LAYER_VIOLATION_KIND, LayerKind, LayerLock,
    LayerRuleSetting, LayerScope, LayerScopeError, LayerSettings, LayerViolation, Mode, PolicyPack,
    PolicyRule,
};

use super::policy_audit::{pack_revision_error, sign_policy_pack};
use super::policy_ops::PolicyWriter;
use super::rule_tunables::require_provider_layer_writer;
use super::{AppState, StoreData};
use crate::access::perm;
use crate::auth::AuthPlane;

pub(crate) const CODE_LAYER_SCOPE_UNKNOWN: &str = "GRDR-POL-0014";
pub(crate) const CODE_COMPILE_FAILED: &str = "GRDR-POL-0015";

/// The part of an organisation one effective policy is resolved for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PolicyView {
    groups: Vec<String>,
    device: Option<String>,
}

pub(crate) struct SetLayerRuleInput {
    pub scope: LayerScope,
    pub rule_id: String,
    /// The mode and lock to set; `None` removes the layer's setting for the rule.
    pub setting: Option<(Mode, LayerLock)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LayerRuleChange {
    Applied(EffectiveRuleSetting),
    /// The setting widens a locked one above it: nothing is stored, and the drop is audited.
    Dropped(LayerViolation),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EffectivePolicy {
    pub effective_hash: String,
    pub rules: Vec<EffectiveRuleSetting>,
    pub violations: Vec<LayerViolation>,
}

impl PolicyView {
    pub(crate) fn organisation() -> Self {
        Self::default()
    }

    pub(crate) fn group(group_id: &str) -> Self {
        Self {
            groups: vec![group_id.to_owned()],
            device: None,
        }
    }

    pub(crate) fn device(data: &StoreData, org_id: &str, device_id: &str) -> Self {
        Self {
            groups: data.device_groups_for(org_id, device_id),
            device: Some(device_id.to_owned()),
        }
    }

    fn for_scope(data: &StoreData, org_id: &str, scope: &LayerScope) -> Self {
        match (scope.kind, scope.id.as_deref()) {
            (LayerKind::Group, Some(id)) => Self::group(id),
            (LayerKind::Device, Some(id)) => Self::device(data, org_id, id),
            _ => Self::organisation(),
        }
    }

    fn applies(&self, scope: &LayerScope) -> bool {
        match (scope.kind, scope.id.as_deref()) {
            (LayerKind::Group, Some(id)) => self.groups.iter().any(|g| g == id),
            (LayerKind::Device, Some(id)) => self.device.as_deref() == Some(id),
            _ => true,
        }
    }
}

impl StoreData {
    fn view_packs(&self, org_id: &str, view: &PolicyView) -> Vec<PolicyPack> {
        self.packs_for(org_id)
            .iter()
            .filter(|pack| {
                LayerScope::owning_customer_pack(&pack.id).is_none_or(|s| view.applies(&s))
            })
            .cloned()
            .collect()
    }

    fn view_documents(&self, org_id: &str, view: &PolicyView) -> Vec<LayerSettings> {
        self.layers_in(org_id)
            .iter()
            .filter(|doc| view.applies(&doc.scope))
            .cloned()
            .collect()
    }

    pub(crate) fn layers_in(&self, org_id: &str) -> &[LayerSettings] {
        self.layers_by_org
            .get(org_id)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    pub(crate) fn effective_stack(
        &self,
        org_id: &str,
        view: &PolicyView,
    ) -> Result<LayerStack, CodedError> {
        compile_layer_stack(
            &self.view_packs(org_id, view),
            &self.view_documents(org_id, view),
        )
        .map_err(compile_failed)
    }

    /// Whether `org_id` has a group with at least one device, or an enrolled device `device_id`.
    pub(super) fn scope_is_known(&self, org_id: &str, scope: &LayerScope) -> bool {
        match (scope.kind, scope.id.as_deref()) {
            (LayerKind::Group, Some(id)) => self
                .all_device_groups_for_org(org_id)
                .values()
                .any(|groups| groups.iter().any(|g| g == id)),
            (LayerKind::Device, Some(id)) => self
                .respond
                .device_orgs
                .get(id)
                .is_some_and(|org| org == org_id),
            _ => true,
        }
    }

    /// Every entry that widens a locked setting above it, across the views the documents reach.
    fn violations_of(
        &self,
        org_id: &str,
        documents: &[LayerSettings],
    ) -> Result<Vec<LayerViolation>, CodedError> {
        let mut views = vec![PolicyView::organisation()];
        views.extend(
            documents
                .iter()
                .filter(|doc| matches!(doc.scope.kind, LayerKind::Group | LayerKind::Device))
                .map(|doc| PolicyView::for_scope(self, org_id, &doc.scope)),
        );
        let mut seen = BTreeSet::new();
        let mut violations = Vec::new();
        for view in views {
            let applicable: Vec<LayerSettings> = documents
                .iter()
                .filter(|doc| view.applies(&doc.scope))
                .cloned()
                .collect();
            let stack = compile_layer_stack(&self.view_packs(org_id, &view), &applicable)
                .map_err(compile_failed)?;
            for violation in stack.violations {
                if seen.insert((violation.scope.clone(), violation.rule_id.clone())) {
                    violations.push(violation);
                }
            }
        }
        Ok(violations)
    }
}

impl AppState {
    /// Sets, or with no setting removes, one layer's mode and lock for a rule.
    pub(crate) async fn set_layer_rule(
        &self,
        writer: PolicyWriter<'_>,
        input: SetLayerRuleInput,
    ) -> Result<LayerRuleChange, CodedError> {
        require_layer_writer(self, &writer, &input.scope)?;
        let org_id = writer.tenant_id.to_owned();
        let mut guard = self.inner.write().await;
        if !guard
            .packs_for(&org_id)
            .iter()
            .any(|pack| pack.rules.iter().any(|rule| rule.id == input.rule_id))
        {
            return Err(CodedError::new(
                CODE_NOT_FOUND,
                format!("Policy rule `{}` does not exist.", input.rule_id),
                "Pick a rule from the policy packs on Protect.",
            ));
        }
        if !guard.scope_is_known(&org_id, &input.scope) {
            return Err(CodedError::new(
                CODE_LAYER_SCOPE_UNKNOWN,
                format!("No {} is known by that id.", input.scope.kind.label()),
                "Use a group with devices in it, or a device enrolled in this organisation.",
            ));
        }

        let previous = guard.layers_in(&org_id).to_vec();
        let next = with_setting(&previous, &input);
        let before = guard.violations_of(&org_id, &previous)?;
        let after = guard.violations_of(&org_id, &next)?;
        let own = after
            .iter()
            .find(|v| v.scope == input.scope && v.rule_id == input.rule_id)
            .cloned();
        let now = Timestamp::now();
        if let Some(violation) = own {
            let audit = violation_audit(writer.principal, &org_id, &violation, now);
            self.commit_layers(&mut guard, &org_id, previous, vec![audit])?;
            return Ok(LayerRuleChange::Dropped(violation));
        }

        let mut audits = vec![AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: now,
            kind: "policy.layer.set".into(),
            actor: writer.principal.to_owned(),
            summary: writer.with_confirm_note(setting_summary(&input)),
            target: input.rule_id.clone(),
            org_id: Some(org_id.clone()),
            policy_change: None,
        }];
        audits.extend(
            after
                .iter()
                .filter(|v| !before.contains(v))
                .map(|v| violation_audit(writer.principal, &org_id, v, now)),
        );
        self.commit_layers(&mut guard, &org_id, next, audits)?;
        writer.mark_confirm_audit_recorded();

        let view = PolicyView::for_scope(&guard, &org_id, &input.scope);
        let effective = guard
            .effective_stack(&org_id, &view)?
            .rules
            .into_iter()
            .find(|rule| rule.rule_id == input.rule_id)
            .ok_or_else(|| compile_failed_message("the rule did not resolve"))?;
        drop(guard);
        self.emit_live(
            &org_id,
            perm::POLICY_READ,
            "policy.changed",
            format!("Layer setting for {} changed", input.rule_id),
            None,
        );
        Ok(LayerRuleChange::Applied(effective))
    }

    /// The effective policy of `org_id` as `view` sees it.
    pub(crate) async fn effective_policy(
        &self,
        org_id: &str,
        view: &PolicyView,
    ) -> Result<EffectivePolicy, CodedError> {
        let guard = self.inner.read().await;
        let stack = guard.effective_stack(org_id, view)?;
        Ok(EffectivePolicy {
            effective_hash: stack.effective_hash,
            rules: stack.rules,
            violations: stack.violations,
        })
    }

    /// The packs one device enforces: layer settings applied and re-signed where they changed a pack.
    pub(crate) fn device_packs(
        &self,
        data: &StoreData,
        org_id: &str,
        device_id: &str,
    ) -> Result<Vec<PolicyPack>, CodedError> {
        let view = PolicyView::device(data, org_id, device_id);
        let stack = data.effective_stack(org_id, &view)?;
        let mut packs = stack.packs;
        for pack in packs
            .iter_mut()
            .filter(|pack| stack.modified_pack_ids.contains(&pack.id))
        {
            sign_policy_pack(&self.signing_key, pack)?;
        }
        Ok(packs)
    }

    /// Changes a managed pack's rule through the organisation layer: the pack stays as shipped.
    pub(super) async fn set_managed_rule_mode(
        &self,
        writer: PolicyWriter<'_>,
        rule_id: &str,
        mode: Mode,
    ) -> Result<PolicyRule, CodedError> {
        let tenant_id = writer.tenant_id.to_owned();
        let change = self
            .set_layer_rule(
                writer,
                SetLayerRuleInput {
                    scope: LayerScope::organisation(),
                    rule_id: rule_id.to_owned(),
                    setting: Some((mode, LayerLock::Default)),
                },
            )
            .await?;
        let effective = match change {
            LayerRuleChange::Applied(effective) => effective,
            LayerRuleChange::Dropped(violation) => {
                return Err(CodedError::new(
                    CODE_CONFLICT,
                    format!(
                        "Locked rule `{}` cannot be weakened to {}.",
                        violation.rule_id,
                        violation.attempted.label()
                    ),
                    "Keep the rule at or above its locked mode, or grant a scoped exception.",
                ));
            }
        };
        let guard = self.inner.read().await;
        let mut rule = guard
            .packs_for(&tenant_id)
            .iter()
            .flat_map(|pack| &pack.rules)
            .find(|rule| rule.id == rule_id)
            .cloned()
            .ok_or_else(pack_revision_error)?;
        rule.mode = effective.mode;
        rule.enabled = effective.mode != Mode::Off;
        rule.locked = effective.lock == LayerLock::Locked;
        Ok(rule)
    }

    fn commit_layers(
        &self,
        guard: &mut StoreData,
        org_id: &str,
        next: Vec<LayerSettings>,
        audits: Vec<AuditEntry>,
    ) -> Result<(), CodedError> {
        let previous = guard.layers_by_org.insert(org_id.to_owned(), next);
        let held = audits.len();
        for audit in audits.into_iter().rev() {
            guard.audit.insert(0, audit);
        }
        if let Err(err) = self.persist_store(guard) {
            guard.audit.drain(..held).for_each(drop);
            match previous {
                Some(documents) => guard.layers_by_org.insert(org_id.to_owned(), documents),
                None => guard.layers_by_org.remove(org_id),
            };
            return Err(err);
        }
        Ok(())
    }
}

fn with_setting(documents: &[LayerSettings], input: &SetLayerRuleInput) -> Vec<LayerSettings> {
    let mut next: Vec<LayerSettings> = documents.to_vec();
    let slot = next.iter().position(|doc| doc.scope == input.scope);
    let document = match slot {
        Some(index) => next.get_mut(index),
        None => {
            next.push(LayerSettings {
                scope: input.scope.clone(),
                rules: Vec::new(),
            });
            next.last_mut()
        }
    };
    if let Some(document) = document {
        document.rules.retain(|r| r.rule_id != input.rule_id);
        if let Some((mode, lock)) = input.setting {
            document.rules.push(LayerRuleSetting {
                rule_id: input.rule_id.clone(),
                mode,
                lock,
            });
        }
    }
    next.retain(|doc| !doc.rules.is_empty());
    next
}

fn setting_summary(input: &SetLayerRuleInput) -> String {
    let layer = input.scope.label();
    match input.setting {
        None => format!(
            "Removed the {layer} layer's setting for `{}`",
            input.rule_id
        ),
        Some((mode, lock)) => format!(
            "Set `{}` to {} ({}) at the {layer} layer",
            input.rule_id,
            mode.label(),
            if lock == LayerLock::Locked {
                "locked"
            } else {
                "default"
            },
        ),
    }
}

fn violation_audit(
    principal: &str,
    org_id: &str,
    violation: &LayerViolation,
    now: Timestamp,
) -> AuditEntry {
    AuditEntry {
        id: format!("aud_{}", Uuid::now_v7().simple()),
        timestamp: now,
        kind: LAYER_VIOLATION_KIND.into(),
        actor: principal.to_owned(),
        summary: format!(
            "Dropped the {} layer's {} setting for `{}`: {}",
            violation.scope.label(),
            violation.attempted.label(),
            violation.rule_id,
            violation.detail
        ),
        target: violation.rule_id.clone(),
        org_id: Some(org_id.to_owned()),
        policy_change: None,
    }
}

fn require_layer_writer(
    state: &AppState,
    writer: &PolicyWriter<'_>,
    scope: &LayerScope,
) -> Result<(), CodedError> {
    if let Some(auth) = writer.auth
        && (auth.plane != AuthPlane::Console
            || !crate::access::permits(state, auth, perm::POLICY_DRAFT_WRITE))
    {
        return Err(CodedError::new(
            CODE_UNAUTHORIZED,
            format!(
                "Changing layer settings requires `{}` on the Console plane.",
                perm::POLICY_DRAFT_WRITE
            ),
            "Authenticate with a principal allowed to change policy.",
        ));
    }
    if scope.kind == LayerKind::Provider {
        let auth = writer.auth.ok_or_else(|| {
            CodedError::new(
                CODE_UNAUTHORIZED,
                "Changing provider-layer settings requires a signed-in provider policy role.",
                "Authenticate as a provider policy technician or set it at the org layer.",
            )
        })?;
        require_provider_layer_writer(state, auth)?;
    }
    Ok(())
}

fn compile_failed(err: grdr_core::policy::PolicyError) -> CodedError {
    compile_failed_message(&err.to_string())
}

fn compile_failed_message(detail: &str) -> CodedError {
    CodedError::new(
        CODE_COMPILE_FAILED,
        format!("The effective policy could not be resolved: {detail}"),
        "Check the layer settings and the policy packs, then retry.",
    )
}

pub(crate) fn scope_error(err: LayerScopeError) -> CodedError {
    CodedError::new(
        CODE_INVALID_INPUT,
        err.to_string(),
        "Use provider, org, group or device with a matching scope id.",
    )
}
