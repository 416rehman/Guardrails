// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! One Cedar request per file effect of an attempt, judged by the rules that judge a native file action.

use std::collections::BTreeSet;

use cedar_policy::{Entities, Request, Schema};
use grdr_model::{ActionAttempt, ActionClass, PolicyPack, SecondaryAction};

use super::PolicyError;
use super::entities::{build_entities, entity_uid, req_err};
use super::request::RequestBuildOptions;
use super::request_ctx::build_context;
use super::signals::extract_cedar_signals;
use crate::analyze::{TargetAnalysis, classify_target_with_cwd};
use crate::session::SessionRuleState;

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct EffectClassKey {
    action_class: &'static str,
    in_workspace: bool,
    recursive: bool,
    resource_classes: Vec<String>,
    facts: Vec<String>,
}

#[derive(Debug)]
pub struct EffectRequest {
    pub action_class: ActionClass,
    pub request: Request,
    pub request_without_grants: Option<Request>,
    pub entities: Entities,
}

/// The effects of an attempt: those read from its command plus those its caller supplied, once each.
pub(crate) fn attempt_effects(
    attempt: &ActionAttempt,
    analysis: &TargetAnalysis,
) -> Vec<SecondaryAction> {
    let mut out: Vec<SecondaryAction> = Vec::new();
    for effect in analysis
        .secondary_actions
        .iter()
        .chain(&attempt.secondary_actions)
    {
        if !out
            .iter()
            .any(|e| e.action_class == effect.action_class && e.target == effect.target)
        {
            out.push(effect.clone());
        }
    }
    out
}

pub(crate) fn is_file_class(class: ActionClass) -> bool {
    matches!(
        class,
        ActionClass::FileRead
            | ActionClass::FileWrite
            | ActionClass::FileDelete
            | ActionClass::ConfigChange
    )
}

fn derived_attempt(attempt: &ActionAttempt, effect: &SecondaryAction) -> ActionAttempt {
    let mut derived = attempt.clone();
    derived.action_class = effect.action_class;
    derived.target.clone_from(&effect.target);
    derived.secondary_actions.clear();
    derived
}

pub(crate) fn build_effect_requests(
    attempt: &ActionAttempt,
    effects: &[SecondaryAction],
    packs: &[PolicyPack],
    session_state: Option<&SessionRuleState>,
    granted_rule_ids: &BTreeSet<String>,
    opts: &RequestBuildOptions,
    schema: &Schema,
) -> Result<Vec<EffectRequest>, PolicyError> {
    let mut out = Vec::new();
    let can_collapse = session_state.is_none() && opts.extra_session_labels.is_empty();
    let mut seen_classes: BTreeSet<EffectClassKey> = BTreeSet::new();
    for effect in effects
        .iter()
        .filter(|e| is_file_class(e.action_class) && !e.target.trim().is_empty())
    {
        let derived = derived_attempt(attempt, effect);
        let analysis =
            classify_target_with_cwd(derived.action_class, &derived.target, opts.cwd.as_deref());
        let signals = extract_cedar_signals(&derived, &analysis, packs, opts)?;
        if can_collapse {
            let class_key = EffectClassKey {
                action_class: derived.action_class.as_str(),
                in_workspace: signals.in_workspace,
                recursive: signals.recursive,
                resource_classes: signals.resource_classes.iter().cloned().collect(),
                facts: signals.facts.iter().cloned().collect(),
            };
            if !seen_classes.insert(class_key) {
                continue;
            }
        }
        let graph = build_entities(&derived, &signals, opts)?;
        let action_uid = entity_uid("Grdr::Action", derived.action_class.as_str())?;
        let principal_uid = if graph.principal_is_process {
            graph.process_uid.clone()
        } else {
            graph.session_uid.clone()
        };
        let build = |grants: &BTreeSet<String>| -> Result<Request, PolicyError> {
            let ctx = build_context(
                &derived,
                analysis.command_status,
                &signals,
                session_state,
                grants,
                opts,
                derived.action_class,
            )?;
            Request::new(
                principal_uid.clone(),
                action_uid.clone(),
                graph.resource_uid.clone(),
                ctx,
                Some(schema),
            )
            .map_err(req_err)
        };
        let request = build(granted_rule_ids)?;
        let request_without_grants = if granted_rule_ids.is_empty() {
            None
        } else {
            Some(build(&BTreeSet::new())?)
        };
        out.push(EffectRequest {
            action_class: derived.action_class,
            request,
            request_without_grants,
            entities: graph.entities,
        });
    }
    Ok(out)
}
