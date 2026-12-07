// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Resolves validated rows into a [`RouteTree`]: inherited fields, URL paths, depth,
//! breadcrumb trails, child order and what each row is on the web.

use crate::model::GenError;
use crate::route_model::{
    MAX_DEPTH, Presence, Renderer, ResolvedRoute, RouteKind, RouteRegistry, RouteSpec, RouteTree,
    Template,
};
use crate::route_validate::{RouteRefs, fail, validate_registry};

/// Validates the registry against the icon and token catalogues and resolves it.
pub fn build_route_tree(reg: RouteRegistry, refs: &RouteRefs<'_>) -> Result<RouteTree, GenError> {
    validate_registry(&reg, refs)?;
    let mut routes = Vec::with_capacity(reg.routes.len());
    for spec in &reg.routes {
        routes.push(resolve(&reg, spec)?);
    }
    for route in &routes {
        check_children(&reg, route)?;
    }
    for realm in &reg.realms {
        match reg.route(&realm.home) {
            Some(home) if chain(&reg, home)?.0 == realm.id => {}
            _ => {
                return Err(fail(format!(
                    "realm '{}' names home '{}', which is not a route of that realm: point home at its landing area",
                    realm.id, realm.home
                )));
            }
        }
    }
    Ok(RouteTree {
        registry: reg,
        routes,
    })
}

/// Walks up to the realm and returns it with the ancestors (root first, `spec` last).
fn chain<'a>(
    reg: &'a RouteRegistry,
    spec: &'a RouteSpec,
) -> Result<(String, Vec<&'a RouteSpec>), GenError> {
    let mut ancestors = vec![spec];
    let mut current = spec;
    for _ in 0..=reg.routes.len() {
        let Some(parent) = current.parent.as_deref() else {
            break;
        };
        if let Some(realm) = reg.realm(parent) {
            ancestors.reverse();
            return Ok((realm.id.clone(), ancestors));
        }
        let Some(next) = reg.route(parent) else {
            break;
        };
        ancestors.push(next);
        current = next;
    }
    Err(fail(format!(
        "route '{}' does not lead up to a realm (a parent is missing or the parents form a loop): fix the parent chain",
        spec.id
    )))
}

fn resolve(reg: &RouteRegistry, spec: &RouteSpec) -> Result<ResolvedRoute, GenError> {
    let (realm, ancestors) = chain(reg, spec)?;
    let realm_spec = reg
        .realm(&realm)
        .ok_or_else(|| fail(format!("realm '{realm}' is not declared")))?;

    let mut scopes = realm_spec.scopes.clone();
    let mut requires = None;
    let mut permission = None;
    let mut path = String::new();
    let mut depth = 0_usize;
    for (index, row) in ancestors.iter().enumerate() {
        if let Some(own) = &row.scopes {
            if let Some(extra) = own.iter().find(|s| !scopes.contains(s)) {
                return Err(fail(format!(
                    "route '{}' adds scope '{extra}' that its parent does not have: a row can only narrow its parent's scopes",
                    row.id
                )));
            }
            scopes.clone_from(own);
        }
        requires = row.requires.clone().or(requires);
        permission = row.permission.clone().or(permission);
        if row.kind != RouteKind::Object {
            depth = depth.saturating_add(1);
        }
        let parent = index.checked_sub(1).and_then(|i| ancestors.get(i));
        let is_default_tab = row.kind == RouteKind::Tab
            && parent.is_some_and(|p| p.default_child.as_deref() == Some(row.id.as_str()));
        if !is_default_tab {
            path.push('/');
            path.push_str(&row.segment);
        }
    }
    for scope in spec.title_by_scope.keys() {
        if !scopes.contains(scope) {
            return Err(fail(format!(
                "route '{}' sets title_by_scope.{scope}, a scope it does not appear in: remove it or add the scope",
                spec.id
            )));
        }
    }
    let id = spec.id.as_str();
    let requires = requires.ok_or_else(|| {
        fail(format!(
            "route '{id}' has no requires on it or any ancestor: add requires to its area"
        ))
    })?;
    let permission = permission.ok_or_else(|| {
        fail(format!(
            "route '{id}' has no permission on it or any ancestor: add permission to its area"
        ))
    })?;
    check_realm_ref(reg, id, &realm, &requires, &permission)?;
    if depth > MAX_DEPTH {
        return Err(fail(format!(
            "route '{id}' is {depth} routed levels deep, more than {MAX_DEPTH} (area, page, tab): flatten it into a page, tab or view switch"
        )));
    }

    let mut nav_children: Vec<&RouteSpec> =
        reg.children(id).filter(|c| c.kind.is_nav_child()).collect();
    nav_children.sort_by_key(|c| c.order.unwrap_or(i64::MAX));
    let web = presence(spec, &nav_children, Renderer::Web);

    let mut search_keys = Vec::new();
    for fragment in &spec.search {
        if let Some(found) = reg.fragment(fragment) {
            search_keys.extend(found.keys.iter().cloned());
        }
    }
    Ok(ResolvedRoute {
        realm,
        parent_route: spec.parent.clone().filter(|p| reg.route(p).is_some()),
        template: spec.template.unwrap_or(Template::Object),
        path,
        depth,
        scopes,
        requires,
        permission,
        palette: spec.palette.unwrap_or_else(|| spec.kind.default_palette()),
        search_keys,
        trail: ancestors.iter().map(|a| a.id.clone()).collect(),
        nav_children: nav_children.iter().map(|c| c.id.clone()).collect(),
        web,
        spec: spec.clone(),
    })
}

fn check_realm_ref(
    reg: &RouteRegistry,
    id: &str,
    realm: &str,
    requires: &str,
    permission: &str,
) -> Result<(), GenError> {
    if reg
        .requirements
        .iter()
        .any(|r| r.id == requires && r.realm != realm)
    {
        return Err(fail(format!(
            "route '{id}' in realm '{realm}' requires '{requires}' of another realm: use a requirement of its own realm"
        )));
    }
    if reg
        .permissions
        .iter()
        .any(|p| p.id == permission && p.realm != realm)
    {
        return Err(fail(format!(
            "route '{id}' in realm '{realm}' names permission '{permission}' of another realm: realms never share permissions (D-70)"
        )));
    }
    Ok(())
}

fn presence(spec: &RouteSpec, nav_children: &[&RouteSpec], renderer: Renderer) -> Presence {
    if !spec.renders_on(renderer) {
        return Presence::Absent;
    }
    if nav_children.iter().any(|c| c.renders_on(renderer)) {
        Presence::Redirect
    } else {
        Presence::Screen
    }
}

fn check_children(reg: &RouteRegistry, route: &ResolvedRoute) -> Result<(), GenError> {
    let spec = &route.spec;
    let id = spec.id.as_str();
    match (route.nav_children.is_empty(), spec.default_child.as_deref()) {
        (true, None) => {}
        (true, Some(child)) => {
            return Err(fail(format!(
                "route '{id}' names default_child '{child}' but has no child pages or tabs: remove default_child"
            )));
        }
        (false, None) => {
            return Err(fail(format!(
                "route '{id}' has child pages or tabs but no default_child: set default_child to the child shown first"
            )));
        }
        (false, Some(child)) => {
            if !route.nav_children.iter().any(|c| c == child) {
                return Err(fail(format!(
                    "route '{id}' names default_child '{child}', which is not one of its pages or tabs: pick one of {}",
                    route.nav_children.join(", ")
                )));
            }
        }
    }
    for renderer in Renderer::ALL {
        if !spec.renders_on(renderer) {
            continue;
        }
        if let Some(parent) = route.parent_route.as_deref().and_then(|p| reg.route(p))
            && !parent.renders_on(renderer)
        {
            return Err(fail(format!(
                "route '{id}' renders on {} but its parent '{}' does not: add {} to the parent's renderers",
                renderer.as_str(),
                parent.id,
                renderer.as_str()
            )));
        }
        let has_child_here = route
            .nav_children
            .iter()
            .filter_map(|c| reg.route(c))
            .any(|c| c.renders_on(renderer));
        let default_here = spec
            .default_child
            .as_deref()
            .and_then(|c| reg.route(c))
            .is_some_and(|c| c.renders_on(renderer));
        if has_child_here && !default_here {
            return Err(fail(format!(
                "route '{id}' shows child pages on {} but its default_child does not render there: render the default child on {} or pick another default",
                renderer.as_str(),
                renderer.as_str()
            )));
        }
    }
    Ok(())
}
