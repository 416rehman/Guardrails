// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Row and reference checks of the action registry (design/27 section 15.6). Every message
//! names the row and the fix.

use std::collections::{BTreeMap, BTreeSet};

use crate::action_effect_validate::validate_effect;
use crate::action_methods::{MethodCatalogue, MethodInfo};
use crate::action_model::{
    ACTIONS_FILE, ActionSources, ActionSpec, Effect, MAX_PARAMS, NAV_PREFIX, OPEN_PREFIX,
    ParamType, Placement,
};
use crate::model::GenError;
use crate::route_model::RouteTree;

/// Everything a row may name, gathered once from the other registries.
pub struct ActionRefs<'a> {
    pub icons: &'a BTreeSet<&'a str>,
    pub messages: &'a BTreeSet<&'a str>,
    /// Presentation enums and their values (`presentation.toml`).
    pub enums: &'a BTreeMap<&'a str, BTreeSet<&'a str>>,
    pub patterns: &'a BTreeSet<&'a str>,
    /// Action ids that always open a flow (`special_actions.json`).
    pub special: &'a BTreeSet<&'a str>,
    pub methods: &'a MethodCatalogue,
    pub tree: &'a RouteTree,
}

pub fn fail(file: &str, detail: String) -> GenError {
    GenError::Validation {
        file: file.to_owned(),
        detail,
    }
}

pub fn row_fail(id: &str, detail: String) -> GenError {
    fail(ACTIONS_FILE, format!("action '{id}': {detail}"))
}

pub fn validate_actions(src: &ActionSources, refs: &ActionRefs<'_>) -> Result<(), GenError> {
    validate_flows(src, refs)?;
    let mut ids = BTreeSet::new();
    for action in &src.actions {
        let id = action.id.as_str();
        if !is_action_id(id) {
            return Err(row_fail(
                id,
                "the id is not lower-case words joined by '.', '_' or '-': rename it".to_owned(),
            ));
        }
        if id.starts_with(NAV_PREFIX) || id.starts_with(OPEN_PREFIX) {
            return Err(row_fail(
                id,
                format!(
                    "the '{NAV_PREFIX}' and '{OPEN_PREFIX}' prefixes belong to generated rows: pick another id"
                ),
            ));
        }
        if !ids.insert(id) {
            return Err(row_fail(
                id,
                "the id is declared twice: remove one".to_owned(),
            ));
        }
        validate_row(src, refs, action)?;
    }
    validate_inverses(src)
}

fn validate_flows(src: &ActionSources, refs: &ActionRefs<'_>) -> Result<(), GenError> {
    let mut seen = BTreeSet::new();
    for flow in &src.flows {
        let flow_fail =
            |detail: String| fail(ACTIONS_FILE, format!("flow '{}': {detail}", flow.id));
        if !seen.insert(flow.id.as_str()) {
            return Err(flow_fail("the id is declared twice: remove one".to_owned()));
        }
        match (flow.route.as_deref(), flow.pattern.as_deref()) {
            (Some(route), None) => match refs.tree.route(route) {
                Some(r) if r.spec.kind == crate::route_model::RouteKind::Flow => {}
                Some(_) => {
                    return Err(flow_fail(format!(
                        "route '{route}' is not a flow route: use a row of kind flow"
                    )));
                }
                None => {
                    return Err(flow_fail(format!(
                        "route '{route}' is not in routes.toml: fix the id"
                    )));
                }
            },
            (None, Some(pattern)) if refs.patterns.contains(pattern) => {}
            (None, Some(pattern)) => {
                return Err(flow_fail(format!(
                    "pattern '{pattern}' is not in patterns.toml: register it or fix the id"
                )));
            }
            _ => {
                return Err(flow_fail(
                    "name exactly one of route and pattern".to_owned(),
                ));
            }
        }
        let method = flow_method(refs, &flow.method).ok_or_else(|| {
            flow_fail(format!(
                "method '{}' is not in the API descriptors: use package.Service/Method",
                flow.method
            ))
        })?;
        if method.permission.is_none() {
            return Err(flow_fail(format!(
                "method '{}' has no permission option",
                flow.method
            )));
        }
    }
    Ok(())
}

fn flow_method<'a>(refs: &'a ActionRefs<'_>, method: &str) -> Option<&'a MethodInfo> {
    refs.methods.get(method)
}

fn validate_row(
    src: &ActionSources,
    refs: &ActionRefs<'_>,
    a: &ActionSpec,
) -> Result<(), GenError> {
    let id = a.id.as_str();
    let listed = a.placements.contains(&Placement::Palette);
    if listed && a.keywords.is_empty() {
        return Err(row_fail(
            id,
            "is listed in the palette without keywords: add a keywords token so people can find it"
                .to_owned(),
        ));
    }
    let keywords = (!a.keywords.is_empty()).then_some(("keywords", &a.keywords));
    for (what, key) in [("title", &a.title)].into_iter().chain(keywords) {
        if !refs.messages.contains(key.as_str()) {
            return Err(row_fail(
                id,
                format!(
                    "{what} names language token '{key}', which no strings/src file defines: add the token"
                ),
            ));
        }
    }
    if !refs.icons.contains(a.icon.as_str()) {
        return Err(row_fail(
            id,
            format!(
                "icon '{}' is not a meaning key of icons.toml: add it or pick an existing key",
                a.icon
            ),
        ));
    }
    if refs.tree.registry.realm(&a.area).is_none() {
        return Err(row_fail(
            id,
            format!("area '{}' is not a realm of routes.toml", a.area),
        ));
    }
    if a.subject.is_none() && a.placements.iter().any(|p| *p != Placement::Palette) {
        return Err(row_fail(id, "an action with no subject can only be placed in the palette: add a subject or drop the placement".to_owned()));
    }
    if let Some(subject) = &a.subject
        && !src.entities.iter().any(|e| e.kind == subject.kind)
    {
        return Err(row_fail(
            id,
            format!(
                "subject.kind '{}' is not a kind of entities.toml",
                subject.kind
            ),
        ));
    }
    validate_when(refs, a)?;
    validate_params(src, refs, a)?;
    validate_effect(src, refs, a)?;
    validate_disclosure(src, a)
}

fn validate_when(refs: &ActionRefs<'_>, a: &ActionSpec) -> Result<(), GenError> {
    let id = a.id.as_str();
    for route in &a.when.routes {
        let Some(found) = refs.tree.route(route) else {
            return Err(row_fail(
                id,
                format!("when.routes names '{route}', which routes.toml does not declare"),
            ));
        };
        if found.realm != a.area {
            return Err(row_fail(
                id,
                format!(
                    "when.routes names '{route}' of realm '{}', but the area is '{}' (D-70)",
                    found.realm, a.area
                ),
            ));
        }
    }
    let realm_scopes = refs.tree.registry.realm(&a.area).map(|r| &r.scopes);
    for scope in &a.when.scopes {
        if !realm_scopes.is_some_and(|s| s.contains(scope)) {
            return Err(row_fail(
                id,
                format!(
                    "when.scopes names '{scope}', which is not a scope of realm '{}'",
                    a.area
                ),
            ));
        }
    }
    if let Some(state) = &a.when.state {
        let Some(values) = refs.enums.get(state.enum_name.as_str()) else {
            return Err(row_fail(
                id,
                format!(
                    "when.state names enum '{}', which presentation.toml does not define",
                    state.enum_name
                ),
            ));
        };
        if let Some(bad) = state.values.iter().find(|v| !values.contains(v.as_str())) {
            return Err(row_fail(
                id,
                format!(
                    "when.state value '{bad}' is not a value of enum '{}'",
                    state.enum_name
                ),
            ));
        }
    }
    Ok(())
}

fn validate_params(
    src: &ActionSources,
    refs: &ActionRefs<'_>,
    a: &ActionSpec,
) -> Result<(), GenError> {
    let id = a.id.as_str();
    if a.params.len() > MAX_PARAMS {
        return Err(row_fail(
            id,
            format!(
                "{} params, more than {MAX_PARAMS}: open a screen of its own with a flow",
                a.params.len()
            ),
        ));
    }
    let mut names = BTreeSet::new();
    for param in &a.params {
        if !names.insert(param.name.as_str()) {
            return Err(row_fail(
                id,
                format!("param '{}' is declared twice", param.name),
            ));
        }
        let unresolved = match &param.ty {
            ParamType::Pick(kind) => (!src.entities.iter().any(|e| &e.kind == kind))
                .then(|| format!("pick:{kind} names a kind that entities.toml does not declare")),
            ParamType::Enum(name) => (!refs.enums.contains_key(name.as_str())).then(|| {
                format!("enum:{name} names an enum that presentation.toml does not define")
            }),
            ParamType::Text(token) => (!refs.messages.contains(token.as_str())).then(|| {
                format!("text:{token} names a language token that no strings/src file defines")
            }),
            ParamType::Duration => None,
        };
        if let Some(detail) = unresolved {
            return Err(row_fail(id, format!("param '{}': {detail}", param.name)));
        }
    }
    Ok(())
}

fn validate_disclosure(src: &ActionSources, a: &ActionSpec) -> Result<(), GenError> {
    let sensitive = a
        .subject
        .as_ref()
        .and_then(|s| src.entities.iter().find(|e| e.kind == s.kind))
        .is_some_and(|e| e.identity_sensitive);
    if sensitive && a.disclosure < crate::action_model::Disclosure::Identifier {
        return Err(row_fail(
            &a.id,
            "acts on an identity-sensitive kind: set disclosure = \"identifier\" or \"content\""
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_inverses(src: &ActionSources) -> Result<(), GenError> {
    for a in &src.actions {
        let Some(inverse) = a.inverse.as_deref() else {
            continue;
        };
        let Some(target) = src.actions.iter().find(|x| x.id == inverse) else {
            return Err(row_fail(
                &a.id,
                format!("inverse '{inverse}' is not an action of actions.toml"),
            ));
        };
        if !matches!(a.effect, Effect::Rpc { .. }) || !matches!(target.effect, Effect::Rpc { .. }) {
            return Err(row_fail(
                &a.id,
                format!("inverse '{inverse}' pairs two rpc actions: Undo calls a method"),
            ));
        }
        if a.subject.as_ref().map(|s| &s.kind) != target.subject.as_ref().map(|s| &s.kind) {
            return Err(row_fail(
                &a.id,
                format!("inverse '{inverse}' acts on another subject kind"),
            ));
        }
    }
    Ok(())
}

fn is_action_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.split('.').all(|part| {
            part.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                && part
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        })
}
