// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Builds the [`ActionRegistry`]: the declared rows, a `nav.<id>` row per palette route and an
//! `open.<kind>` row per entity, each with permission, confirmation, audit class and
//! requirement taken from its target (design/27 sections 15.4 and 15.6).

use crate::action_effect_validate::path_params;
use crate::action_methods::MethodInfo;
use crate::action_model::{
    ACTIONS_FILE, ActionRegistry, ActionSources, ActionSpec, Cardinality, Derived, Disclosure,
    Effect, EntitySpec, NAV_PREFIX, OPEN_PREFIX, Placement, ResolvedAction, SubjectSpec, WhenSpec,
};
use crate::action_validate::{ActionRefs, fail, validate_actions};
use crate::entity_validate::{validate_entities, validate_registry};
use crate::model::{GenError, ShortcutSpec};
use crate::route_model::ResolvedRoute;

const GENERIC_ICON: &str = "action.generic";
const OPEN_TITLE: &str = "actions.open.title";
const OPEN_KEYWORDS: &str = "actions.open.keywords";
const NONE: &str = "none";

pub fn build_action_registry(
    mut src: ActionSources,
    shortcuts: &[ShortcutSpec],
    refs: &ActionRefs<'_>,
) -> Result<ActionRegistry, GenError> {
    validate_entities(&src, refs)?;
    validate_actions(&src, refs)?;
    for entity in &mut src.entities {
        entity.requires = refs
            .tree
            .route(&entity.detail_route)
            .map(|r| r.requires.clone())
            .unwrap_or_default();
    }
    let mut actions = Vec::new();
    for route in refs
        .tree
        .routes
        .iter()
        .filter(|r| r.palette && path_params(&r.path).is_empty())
    {
        actions.push(derive(refs, &src, nav_action(refs, route)?, true)?);
    }
    for entity in &src.entities {
        actions.push(derive(refs, &src, open_action(refs, entity)?, true)?);
    }
    for action in &src.actions {
        actions.push(derive(refs, &src, action.clone(), false)?);
    }
    let registry = ActionRegistry {
        actions,
        flows: src.flows,
        entities: src.entities,
    };
    validate_registry(&registry, shortcuts, refs)?;
    Ok(registry)
}

fn nav_action(refs: &ActionRefs<'_>, route: &ResolvedRoute) -> Result<ActionSpec, GenError> {
    let id = &route.spec.id;
    Ok(ActionSpec {
        id: format!("{NAV_PREFIX}{id}"),
        title: route.spec.title.clone(),
        keywords: route.spec.purpose.clone(),
        icon: nearest_icon(refs, route),
        area: route.realm.clone(),
        subject: None,
        when: WhenSpec::default(),
        params: Vec::new(),
        effect: Effect::Navigate {
            route: id.clone(),
            params: Default::default(),
            query: None,
            keep: Vec::new(),
        },
        inverse: None,
        placements: vec![Placement::Palette],
        disclosure: Disclosure::Structural,
    })
}

/// A row without its own icon (a tab or settings page) shows its nearest ancestor's.
fn nearest_icon(refs: &ActionRefs<'_>, route: &ResolvedRoute) -> String {
    let mut at = Some(route);
    while let Some(r) = at {
        if let Some(icon) = &r.spec.icon {
            return icon.clone();
        }
        at = r.parent_route.as_deref().and_then(|p| refs.tree.route(p));
    }
    GENERIC_ICON.to_owned()
}

fn open_action(refs: &ActionRefs<'_>, entity: &EntitySpec) -> Result<ActionSpec, GenError> {
    let detail = refs.tree.route(&entity.detail_route).ok_or_else(|| {
        fail(
            ACTIONS_FILE,
            format!("entity '{}': detail route is missing", entity.kind),
        )
    })?;
    let param = path_params(&detail.path).pop().unwrap_or_default();
    Ok(ActionSpec {
        id: format!("{OPEN_PREFIX}{}", entity.kind),
        title: OPEN_TITLE.to_owned(),
        keywords: OPEN_KEYWORDS.to_owned(),
        icon: entity.icon.clone(),
        area: detail.realm.clone(),
        subject: Some(SubjectSpec {
            kind: entity.kind.clone(),
            cardinality: Cardinality::One,
        }),
        when: WhenSpec::default(),
        params: Vec::new(),
        effect: Effect::Navigate {
            route: entity.detail_route.clone(),
            params: [(param, "{subject.id}".to_owned())].into(),
            query: None,
            keep: Vec::new(),
        },
        inverse: None,
        placements: vec![Placement::Palette, Placement::More, Placement::Row],
        disclosure: if entity.identity_sensitive {
            Disclosure::Identifier
        } else {
            Disclosure::Structural
        },
    })
}

fn derive(
    refs: &ActionRefs<'_>,
    src: &ActionSources,
    spec: ActionSpec,
    generated: bool,
) -> Result<ResolvedAction, GenError> {
    let derived = match &spec.effect {
        Effect::Navigate { route, .. } => from_route(refs, &spec, route)?,
        Effect::Filter { .. } => from_filter(refs, &spec)?,
        Effect::Rpc { method, .. } => {
            let info = method_info(refs, &spec, method)?;
            from_method(refs, src, &spec, info, None)
        }
        Effect::Flow { flow } => {
            let row = src.flows.iter().find(|f| &f.id == flow);
            let info = row.and_then(|f| refs.methods.get(&f.method));
            let info = info.ok_or_else(|| {
                fail(
                    ACTIONS_FILE,
                    format!("action '{}': flow '{flow}' has no method", spec.id),
                )
            })?;
            from_method(refs, src, &spec, info, row.and_then(|f| f.route.as_deref()))
        }
        Effect::Client(_) => Derived {
            permission: String::new(),
            requires: String::new(),
            scopes: realm_scopes(refs, &spec.area),
            confirm: NONE.to_owned(),
            audit: NONE.to_owned(),
            route: None,
        },
    };
    Ok(ResolvedAction {
        spec,
        derived,
        generated,
    })
}

fn method_info<'a>(
    refs: &'a ActionRefs<'_>,
    spec: &ActionSpec,
    method: &str,
) -> Result<&'a MethodInfo, GenError> {
    refs.methods.get(method).ok_or_else(|| {
        fail(
            ACTIONS_FILE,
            format!("action '{}': method '{method}' is unknown", spec.id),
        )
    })
}

fn from_route(refs: &ActionRefs<'_>, spec: &ActionSpec, route: &str) -> Result<Derived, GenError> {
    let target = refs.tree.route(route).ok_or_else(|| {
        fail(
            ACTIONS_FILE,
            format!("action '{}': route '{route}' is unknown", spec.id),
        )
    })?;
    Ok(Derived {
        permission: target.permission.clone(),
        requires: target.requires.clone(),
        scopes: target.scopes.clone(),
        confirm: NONE.to_owned(),
        audit: NONE.to_owned(),
        route: Some(route.to_owned()),
    })
}

/// A filter acts on every page in `when.routes`, so they must agree on what they need.
fn from_filter(refs: &ActionRefs<'_>, spec: &ActionSpec) -> Result<Derived, GenError> {
    let mut derived: Option<Derived> = None;
    for route in &spec.when.routes {
        let next = from_route(refs, spec, route)?;
        match &derived {
            Some(first)
                if first.permission != next.permission || first.requires != next.requires =>
            {
                return Err(fail(
                    ACTIONS_FILE,
                    format!(
                        "action '{}': its pages '{}' and '{route}' need different permissions: split the row",
                        spec.id,
                        first.route.as_deref().unwrap_or_default()
                    ),
                ));
            }
            Some(_) => {}
            None => derived = Some(next),
        }
    }
    derived.ok_or_else(|| {
        fail(
            ACTIONS_FILE,
            format!("action '{}': a filter names no page", spec.id),
        )
    })
}

fn from_method(
    refs: &ActionRefs<'_>,
    src: &ActionSources,
    spec: &ActionSpec,
    info: &MethodInfo,
    flow_route: Option<&str>,
) -> Derived {
    let entity = spec
        .subject
        .as_ref()
        .and_then(|s| src.entities.iter().find(|e| e.kind == s.kind))
        .and_then(|e| refs.tree.route(&e.detail_route));
    let flow = flow_route.and_then(|r| refs.tree.route(r));
    let origin = flow.or(entity);
    Derived {
        permission: info.permission.clone().unwrap_or_default(),
        requires: origin.map(|r| r.requires.clone()).unwrap_or_default(),
        scopes: origin.map_or_else(|| realm_scopes(refs, &spec.area), |r| r.scopes.clone()),
        confirm: info.confirm.clone().unwrap_or_else(|| NONE.to_owned()),
        audit: info.audit.clone().unwrap_or_else(|| NONE.to_owned()),
        route: flow_route.map(str::to_owned),
    }
}

fn realm_scopes(refs: &ActionRefs<'_>, area: &str) -> Vec<String> {
    refs.tree
        .registry
        .realm(area)
        .map(|r| r.scopes.clone())
        .unwrap_or_default()
}
