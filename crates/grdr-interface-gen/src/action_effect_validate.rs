// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Checks of an action's effect: the route or method it targets, its realm, and the
//! placeholders of its templates (design/27 sections 15.4 and 15.6).

use std::collections::BTreeSet;

use crate::action_methods::{MethodInfo, MethodRealm};
use crate::action_model::{ActionSources, ActionSpec, Effect};
use crate::action_validate::{ActionRefs, row_fail};
use crate::model::GenError;
use crate::route_model::{ResolvedRoute, Template};

pub fn validate_effect(
    src: &ActionSources,
    refs: &ActionRefs<'_>,
    a: &ActionSpec,
) -> Result<(), GenError> {
    let id = a.id.as_str();
    if refs.special.contains(id) && !matches!(a.effect, Effect::Flow { .. }) {
        return Err(row_fail(
            id,
            "is a special action (special_actions.json): use a flow effect, never a plain click"
                .to_owned(),
        ));
    }
    match &a.effect {
        Effect::Navigate {
            route,
            params,
            query,
            keep,
        } => {
            let target = known_route(refs, a, route)?;
            let wanted: BTreeSet<String> = path_params(&target.path).into_iter().collect();
            let given: BTreeSet<String> = params.keys().cloned().collect();
            if wanted != given {
                return Err(row_fail(
                    id,
                    format!(
                        "navigate to '{route}' needs params {wanted:?}, but gives {given:?}: list one per $segment of its path"
                    ),
                ));
            }
            if query.is_some() && !target.search_keys.iter().any(|k| k == "filter") {
                return Err(row_fail(
                    id,
                    format!(
                        "navigate to '{route}' carries a query, but that route has no filter search key"
                    ),
                ));
            }
            for key in keep {
                if !target.search_keys.iter().any(|k| k == key.as_str()) {
                    return Err(row_fail(
                        id,
                        format!(
                            "navigate keeps '{}', which route '{route}' does not accept",
                            key.as_str()
                        ),
                    ));
                }
            }
            let templates = params.values().chain(query.iter());
            check_templates(a, templates)
        }
        Effect::Filter { value, .. } => {
            if a.when.routes.is_empty() {
                return Err(row_fail(
                    id,
                    "a filter effect names the pages it applies to in when.routes".to_owned(),
                ));
            }
            for route in &a.when.routes {
                let target = known_route(refs, a, route)?;
                if target.template != Template::Workspace {
                    return Err(row_fail(
                        id,
                        format!(
                            "a filter effect targets '{route}', which is not a workspace route: use navigate with a query"
                        ),
                    ));
                }
            }
            check_templates(a, value.iter())
        }
        Effect::Rpc { method, values } => {
            let info = known_method(refs, a, method)?;
            if info.is_high_stakes() {
                return Err(row_fail(
                    id,
                    format!(
                        "rpc effect names '{method}', a critical or confirm-gated method: use a flow"
                    ),
                ));
            }
            check_templates(a, values.values())?;
            check_permission(refs, a, info)
        }
        Effect::Flow { flow } => {
            if !src.flows.iter().any(|f| &f.id == flow) {
                return Err(row_fail(
                    id,
                    format!("flow '{flow}' is not a [[flow]] row of actions.toml"),
                ));
            }
            Ok(())
        }
        Effect::Client(_) => Ok(()),
    }
}

fn known_route<'a>(
    refs: &'a ActionRefs<'_>,
    a: &ActionSpec,
    route: &str,
) -> Result<&'a ResolvedRoute, GenError> {
    let found = refs.tree.route(route).ok_or_else(|| {
        row_fail(
            &a.id,
            format!(
                "{} effect names route '{route}', which routes.toml does not declare",
                a.effect.kind()
            ),
        )
    })?;
    if found.realm != a.area {
        return Err(row_fail(
            &a.id,
            format!(
                "area '{}' acts on route '{route}' of realm '{}': the console and operator realms never cross (D-70)",
                a.area, found.realm
            ),
        ));
    }
    Ok(found)
}

fn known_method<'a>(
    refs: &'a ActionRefs<'_>,
    a: &ActionSpec,
    method: &str,
) -> Result<&'a MethodInfo, GenError> {
    let info = refs.methods.get(method).ok_or_else(|| {
        row_fail(
            &a.id,
            format!("method '{method}' is not in the API descriptors: use package.Service/Method"),
        )
    })?;
    let wanted = if a.area == "operator" {
        MethodRealm::Operator
    } else {
        MethodRealm::Console
    };
    if info.realm != wanted {
        return Err(row_fail(
            &a.id,
            format!(
                "area '{}' calls '{method}' of another realm: console actions call grdr.api methods and operator actions grdr.operator methods (D-70)",
                a.area
            ),
        ));
    }
    Ok(info)
}

/// The permission an `rpc` action takes from its method must exist in the realm's catalogue.
fn check_permission(
    refs: &ActionRefs<'_>,
    a: &ActionSpec,
    info: &MethodInfo,
) -> Result<(), GenError> {
    let Some(permission) = info.permission.as_deref() else {
        return Err(row_fail(
            &a.id,
            "its method has no permission option: add one to the proto".to_owned(),
        ));
    };
    if refs
        .tree
        .registry
        .permissions
        .iter()
        .any(|p| p.id == permission && p.realm == a.area)
    {
        Ok(())
    } else {
        Err(row_fail(
            &a.id,
            format!(
                "its method needs permission '{permission}', which permissions.toml does not list for realm '{}'",
                a.area
            ),
        ))
    }
}

/// `{subject.id}`, `{subject.label}` and `{param.<name>}` are the only placeholders.
fn check_templates<'a>(
    a: &ActionSpec,
    templates: impl Iterator<Item = &'a String>,
) -> Result<(), GenError> {
    for template in templates {
        for name in placeholders(template) {
            let ok = match name.split_once('.') {
                Some(("subject", "id" | "label")) => a.subject.is_some(),
                Some(("param", param)) => a.params.iter().any(|p| p.name == param),
                _ => false,
            };
            if !ok {
                return Err(row_fail(
                    &a.id,
                    format!(
                        "placeholder '{{{name}}}' in '{template}' does not resolve: use {{subject.id}}, {{subject.label}} or {{param.<name>}} of a declared param"
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn placeholders(template: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = template;
    while let Some((_, after)) = rest.split_once('{') {
        let Some((name, tail)) = after.split_once('}') else {
            break;
        };
        out.push(name);
        rest = tail;
    }
    out
}

/// The `$name` segments of a route path.
pub fn path_params(path: &str) -> Vec<String> {
    path.split('/')
        .filter_map(|seg| seg.strip_prefix('$'))
        .map(str::to_owned)
        .collect()
}
