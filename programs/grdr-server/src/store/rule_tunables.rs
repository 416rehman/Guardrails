// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Typed rule tunables set per organisation, group, device or user layer and resolved against
//! the pack defaults the rules declare (`D-54`, `docs/design/13`).

use std::sync::Arc;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_core::detect::sigma::parse_sigma_rule_for_pack;
use grdr_core::detect::suppression::detect_tuning_limits;
use grdr_core::detect::tunables::{
    ResolvedTunable, TunableDecl, TunableLayerOverride, TunableValue, resolve_rule_tunables,
    sigma_rule_tunable_decls, validate_tunable_override,
};
use grdr_core::detect::types::DetectError;
use grdr_core::session::rules::SessionRuleSet;
use grdr_core::session::tunables::{apply_tunables_to_session_ruleset, session_rule_tunable_decls};
use grdr_model::error::CODE_UNAUTHORIZED;
use grdr_model::{AuditEntry, CodedError, LayerKind, LayerLock};

use super::{AppState, StoreData};
use crate::access::perm;
use crate::auth::{AuthContext, AuthPlane};

/// One rule's declared tunables, from a session rule or an installed detection rule.
struct DeclaredRule {
    rule_id: String,
    title: String,
    decls: Vec<TunableDecl>,
}

pub(crate) struct SetRuleTunableInput {
    pub rule_id: String,
    pub name: String,
    pub layer: LayerKind,
    pub scope_id: Option<String>,
    pub value: Option<TunableValue>,
    pub locked: bool,
    pub reason: Option<String>,
}

impl AppState {
    /// Resolves every declared tunable for the organisation, optionally as one group or device sees it.
    pub(crate) async fn list_rule_tunables(
        &self,
        org_id: &str,
        rule_id: Option<&str>,
        group_id: Option<&str>,
        device_id: Option<&str>,
    ) -> Vec<ResolvedTunable> {
        let guard = self.inner.read().await;
        let groups: Vec<String> = group_id.map(str::to_owned).into_iter().collect();
        declared_rules(&guard, org_id)
            .into_iter()
            .filter(|rule| rule_id.is_none_or(|r| rule.rule_id == r))
            .flat_map(|rule| {
                resolve_rule_tunables(
                    &rule.rule_id,
                    &rule.title,
                    &rule.decls,
                    &guard.detections.tunable_overrides,
                    org_id,
                    &groups,
                    device_id,
                )
            })
            .collect()
    }

    /// Sets, locks or resets one tunable at a layer and returns it as resolved for that scope.
    pub(crate) async fn set_rule_tunable(
        &self,
        auth: &AuthContext,
        input: SetRuleTunableInput,
    ) -> Result<ResolvedTunable, CodedError> {
        require_tunable_writer(self, auth)?;
        let now = Timestamp::now();
        let org_id = auth.tenant_id.clone();
        let mut guard = self.inner.write().await;
        let rule = declared_rules(&guard, &org_id)
            .into_iter()
            .find(|r| r.rule_id == input.rule_id)
            .ok_or_else(|| {
                DetectError::InvalidTunable(format!(
                    "rule `{}` declares no tunables",
                    input.rule_id
                ))
            })?;
        let decl = rule
            .decls
            .iter()
            .find(|d| d.name == input.name)
            .ok_or_else(|| {
                DetectError::InvalidTunable(format!(
                    "rule `{}` has no tunable `{}`",
                    input.rule_id, input.name
                ))
            })?
            .clone();

        let scope_id = input.scope_id.clone().filter(|s| !s.trim().is_empty());
        let mut next = guard.detections.tunable_overrides.clone();
        next.retain(|o| !same_slot(o, &org_id, &input, scope_id.as_deref()));
        let summary = match &input.value {
            None => format!(
                "Reset `{}` on `{}` at the {:?} layer",
                input.name, input.rule_id, input.layer
            ),
            Some(value) => {
                let candidate = TunableLayerOverride {
                    org_id: org_id.clone(),
                    rule_id: input.rule_id.clone(),
                    name: input.name.clone(),
                    layer: input.layer,
                    scope_id: scope_id.clone(),
                    value: value.clone(),
                    lock: if input.locked {
                        LayerLock::Locked
                    } else {
                        LayerLock::Default
                    },
                    updated_by: Some(auth.principal_id.clone()),
                    reason: input.reason.clone().filter(|r| !r.trim().is_empty()),
                };
                let valid = validate_tunable_override(&decl, &candidate, &next)?;
                let held = next.iter().filter(|o| o.org_id == org_id).count();
                if held >= detect_tuning_limits().tunable_max_overrides_per_org {
                    return Err(DetectError::InvalidTunable(
                        "organisation already holds the maximum number of tunable overrides".into(),
                    )
                    .into());
                }
                next.push(valid);
                format!(
                    "Set `{}` on `{}` at the {:?} layer",
                    input.name, input.rule_id, input.layer
                )
            }
        };

        let groups: Vec<String> = match input.layer {
            LayerKind::Group => scope_id.clone().into_iter().collect(),
            _ => Vec::new(),
        };
        let device = match input.layer {
            LayerKind::Device => scope_id.as_deref(),
            _ => None,
        };
        let resolved = resolve_rule_tunables(
            &rule.rule_id,
            &rule.title,
            std::slice::from_ref(&decl),
            &next,
            &org_id,
            &groups,
            device,
        )
        .into_iter()
        .next()
        .ok_or_else(|| DetectError::InvalidTunable("tunable did not resolve".into()))?;

        let mut candidate = guard.detections.clone();
        candidate.tunable_overrides = next;
        let audit = AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: now,
            kind: "detect.tunable.set".into(),
            actor: auth.principal_id.clone(),
            summary: auth.with_confirm_note(summary),
            target: input.rule_id.clone(),
            org_id: Some(org_id),
            policy_change: None,
        };
        self.commit_detection_change(&mut guard, candidate, audit)?;
        auth.mark_confirm_audit_recorded();
        Ok(resolved)
    }
}

/// Session rules with the organisation's and the device's tunables applied; `None` when it sets none.
pub(crate) fn tuned_session_rules(
    data: &StoreData,
    org_id: &str,
    device_id: &str,
) -> Option<Arc<SessionRuleSet>> {
    let overrides = &data.detections.tunable_overrides;
    if overrides.iter().all(|o| o.org_id != org_id) {
        return None;
    }
    let base = SessionRuleSet::shared_default_dynamic();
    Some(Arc::new(apply_tunables_to_session_ruleset(
        &base,
        overrides,
        org_id,
        &[],
        Some(device_id),
    )))
}

fn same_slot(
    existing: &TunableLayerOverride,
    org_id: &str,
    input: &SetRuleTunableInput,
    scope_id: Option<&str>,
) -> bool {
    existing.org_id == org_id
        && existing.rule_id == input.rule_id
        && existing.name == input.name
        && existing.layer == input.layer
        && existing.scope_id.as_deref() == scope_id
}

fn declared_rules(data: &StoreData, org_id: &str) -> Vec<DeclaredRule> {
    let mut out: Vec<DeclaredRule> = SessionRuleSet::shared_default_dynamic()
        .rules
        .iter()
        .filter_map(|rule| {
            let decls = session_rule_tunable_decls(rule);
            (!decls.is_empty()).then(|| DeclaredRule {
                rule_id: rule.id.clone(),
                title: rule.reason.clone(),
                decls,
            })
        })
        .collect();
    let prefix = format!("{org_id}::");
    for (key, pack) in &data.detections.packs {
        if !key.starts_with(&prefix) {
            continue;
        }
        for stored in &pack.rules {
            let Ok(parsed) = parse_sigma_rule_for_pack(&stored.raw_yaml, &pack.pack_id, None)
            else {
                continue;
            };
            let decls = sigma_rule_tunable_decls(&parsed);
            if !decls.is_empty() {
                out.push(DeclaredRule {
                    rule_id: parsed.rule_id,
                    title: parsed.title,
                    decls,
                });
            }
        }
    }
    out
}

fn require_tunable_writer(state: &AppState, auth: &AuthContext) -> Result<(), CodedError> {
    if auth.plane != AuthPlane::Console
        || !crate::access::permits(state, auth, perm::POLICY_DRAFT_WRITE)
    {
        return Err(CodedError::new(
            CODE_UNAUTHORIZED,
            format!(
                "Changing rule tunables requires `{}` on the Console plane.",
                perm::POLICY_DRAFT_WRITE
            ),
            "Authenticate with a principal allowed to change detection rules.",
        ));
    }
    Ok(())
}
