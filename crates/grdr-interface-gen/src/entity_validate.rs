// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Checks of the entity registry, the shortcut bindings and palette reachability
//! (design/27 sections 15.5, 15.6 and 3.8).

use std::collections::BTreeSet;

use crate::action_effect_validate::path_params;
use crate::action_model::{
    ACTIONS_FILE, ActionRegistry, ActionSources, ENTITIES_FILE, Effect, EntitySpec,
};
use crate::action_validate::{ActionRefs, fail};
use crate::model::{GenError, ShortcutSpec};
use crate::route_model::{Renderer, RouteKind};

const SHORTCUTS_FILE: &str = "contracts/interface/shortcuts.toml";

fn entity_fail(kind: &str, detail: String) -> GenError {
    fail(ENTITIES_FILE, format!("entity '{kind}': {detail}"))
}

pub fn validate_entities(src: &ActionSources, refs: &ActionRefs<'_>) -> Result<(), GenError> {
    let mut kinds = BTreeSet::new();
    let mut prefixes = BTreeSet::new();
    for e in &src.entities {
        let kind = e.kind.as_str();
        if !is_word(kind) {
            return Err(entity_fail(
                kind,
                "the kind is not lower-case words joined by '_': rename it".to_owned(),
            ));
        }
        if !kinds.insert(kind) {
            return Err(entity_fail(
                kind,
                "the kind is declared twice: remove one".to_owned(),
            ));
        }
        if let Some(prefix) = e.id_prefix.as_deref() {
            if !is_prefix(prefix) {
                return Err(entity_fail(
                    kind,
                    format!("id_prefix '{prefix}' is not 2 to 4 lower-case letters and '_'"),
                ));
            }
            if !prefixes.insert(prefix) {
                return Err(entity_fail(
                    kind,
                    format!(
                        "id_prefix '{prefix}' collides with another kind: ids would be ambiguous"
                    ),
                ));
            }
        }
        validate_entity(refs, e)?;
    }
    for route in &refs.tree.routes {
        if route.spec.kind != RouteKind::Object {
            continue;
        }
        let object_type = route.spec.object_type.as_deref().unwrap_or_default();
        if !kinds.contains(object_type) {
            return Err(fail(
                ENTITIES_FILE,
                format!(
                    "object route '{}' has object_type '{object_type}', which no entity declares: add an [[entity]] row",
                    route.spec.id
                ),
            ));
        }
    }
    Ok(())
}

fn validate_entity(refs: &ActionRefs<'_>, e: &EntitySpec) -> Result<(), GenError> {
    let kind = e.kind.as_str();
    if !refs.icons.contains(e.icon.as_str()) {
        return Err(entity_fail(
            kind,
            format!("icon '{}' is not a meaning key of icons.toml", e.icon),
        ));
    }
    for (what, key) in [("noun", &e.noun), ("subtitle", &e.subtitle)] {
        if !refs.messages.contains(key.as_str()) {
            return Err(entity_fail(
                kind,
                format!(
                    "{what} names language token '{key}', which no strings/src file defines: add the token"
                ),
            ));
        }
    }
    if !is_word(&e.title_field) {
        return Err(entity_fail(
            kind,
            format!("title_field '{}' is not a field name", e.title_field),
        ));
    }
    if !is_resource_pattern(&e.resource_pattern) {
        return Err(entity_fail(
            kind,
            format!(
                "resource_pattern '{}' is not an AIP-122 pattern such as devices/{{device}}",
                e.resource_pattern
            ),
        ));
    }
    let detail = refs.tree.route(&e.detail_route).ok_or_else(|| {
        entity_fail(
            kind,
            format!("detail_route '{}' is not in routes.toml", e.detail_route),
        )
    })?;
    if detail.spec.kind != RouteKind::Object || detail.spec.object_type.as_deref() != Some(kind) {
        return Err(entity_fail(
            kind,
            format!(
                "detail_route '{}' must be the object route whose object_type is '{kind}'",
                e.detail_route
            ),
        ));
    }
    if path_params(&detail.path).len() != 1 {
        return Err(entity_fail(
            kind,
            format!(
                "detail_route '{}' must take exactly one $id segment",
                e.detail_route
            ),
        ));
    }
    let Some(open_spec) = &e.open else {
        return Ok(());
    };
    let open = refs.tree.route(&open_spec.route).ok_or_else(|| {
        entity_fail(
            kind,
            format!("open.route '{}' is not in routes.toml", open_spec.route),
        )
    })?;
    if open.realm != "console"
        || open.realm != detail.realm
        || !open.spec.renders_on(Renderer::Web)
        || !open.path.split('/').all(|s| !s.starts_with('$'))
    {
        return Err(entity_fail(
            kind,
            format!(
                "open.route '{}' must be a web page of realm '{}' without path parameters",
                open_spec.route, detail.realm
            ),
        ));
    }
    if !is_param(&open_spec.param) {
        return Err(entity_fail(
            kind,
            format!(
                "open.param '{}' is not a search parameter name",
                open_spec.param
            ),
        ));
    }
    Ok(())
}

/// Default actions, shortcut bindings and reachability, once generated rows exist.
pub fn validate_registry(
    reg: &ActionRegistry,
    shortcuts: &[ShortcutSpec],
    refs: &ActionRefs<'_>,
) -> Result<(), GenError> {
    for e in &reg.entities {
        for id in &e.default_actions {
            match reg.action(id) {
                Some(a) if a.spec.subject.as_ref().is_some_and(|s| s.kind == e.kind) => {}
                Some(_) => {
                    return Err(entity_fail(
                        &e.kind,
                        format!("default action '{id}' acts on another kind"),
                    ));
                }
                None => {
                    return Err(entity_fail(
                        &e.kind,
                        format!("default action '{id}' is not an action"),
                    ));
                }
            }
        }
    }
    for sc in shortcuts {
        if reg.action(&sc.action).is_none() {
            return Err(fail(
                SHORTCUTS_FILE,
                format!(
                    "shortcut '{}' binds action '{}', which is not an id of the action registry: declare the action first",
                    sc.keys, sc.action
                ),
            ));
        }
        if !refs.messages.contains(sc.desc.as_str()) {
            return Err(fail(
                SHORTCUTS_FILE,
                format!(
                    "shortcut '{}' desc '{}' is not a language token: add it to strings/src",
                    sc.keys, sc.desc
                ),
            ));
        }
    }
    validate_reachability(reg, refs)
}

/// Every route a person can land on is listed in the palette, is the target of an action,
/// opens an object, or is a tab or flow of such a route.
fn validate_reachability(reg: &ActionRegistry, refs: &ActionRefs<'_>) -> Result<(), GenError> {
    let mut reachable: BTreeSet<&str> = BTreeSet::new();
    for a in &reg.actions {
        if let Some(route) = a.derived.route.as_deref() {
            reachable.insert(route);
        }
        if let Effect::Navigate { route, .. } = &a.spec.effect {
            reachable.insert(route);
        }
    }
    reachable.extend(reg.entities.iter().map(|e| e.detail_route.as_str()));
    for route in &refs.tree.routes {
        let mut at = Some(route);
        let mut found = false;
        while let Some(r) = at {
            if reachable.contains(r.spec.id.as_str()) {
                found = true;
                break;
            }
            at = matches!(r.spec.kind, RouteKind::Tab | RouteKind::Flow)
                .then(|| r.parent_route.as_deref().and_then(|p| refs.tree.route(p)))
                .flatten();
        }
        if !found {
            return Err(fail(
                ACTIONS_FILE,
                format!(
                    "route '{}' is unreachable from the palette: set palette = true on it, or add an action that navigates to it",
                    route.spec.id
                ),
            ));
        }
    }
    Ok(())
}

fn is_word(raw: &str) -> bool {
    raw.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && raw
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn is_prefix(raw: &str) -> bool {
    let letters = raw.strip_suffix('_').unwrap_or_default();
    (2..=4).contains(&letters.len()) && letters.chars().all(|c| c.is_ascii_lowercase())
}

fn is_param(raw: &str) -> bool {
    raw.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && raw.chars().all(|c| c.is_ascii_alphanumeric())
}

fn is_resource_pattern(raw: &str) -> bool {
    let parts: Vec<&str> = raw.split('/').collect();
    parts.len() >= 2
        && parts.len().is_multiple_of(2)
        && parts.iter().enumerate().all(|(i, part)| {
            if i % 2 == 0 {
                is_word(&part.replace('-', "_"))
            } else {
                part.strip_prefix('{')
                    .and_then(|p| p.strip_suffix('}'))
                    .is_some_and(is_word)
            }
        })
}
