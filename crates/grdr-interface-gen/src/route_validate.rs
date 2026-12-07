// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Row and reference checks of the route registry (design/27 section 3.7). Every message
//! names the row and the fix.

use std::collections::{BTreeMap, BTreeSet};

use crate::model::GenError;
use crate::route_model::{
    GroupKind, MAX_TABS, PERMISSIONS_FILE, ROUTES_FILE, RouteKind, RouteRegistry, RouteSpec,
};

/// The icon and language-token keys a registry row may name.
pub struct RouteRefs<'a> {
    pub icons: &'a BTreeSet<&'a str>,
    pub messages: &'a BTreeSet<&'a str>,
}

pub fn fail(detail: String) -> GenError {
    GenError::Validation {
        file: ROUTES_FILE.to_owned(),
        detail,
    }
}

pub fn validate_registry(reg: &RouteRegistry, refs: &RouteRefs<'_>) -> Result<(), GenError> {
    validate_tables(reg, refs)?;
    let mut ids = BTreeSet::new();
    for route in &reg.routes {
        if !is_route_id(&route.id) {
            return Err(fail(format!(
                "route id '{}' is not lower-case words joined by '.' or '_': rename it",
                route.id
            )));
        }
        if reg.realm(&route.id).is_some() || !ids.insert(route.id.as_str()) {
            return Err(fail(format!(
                "route id '{}' is used twice: give each row its own id",
                route.id
            )));
        }
    }
    for route in &reg.routes {
        validate_parent(reg, route)?;
        validate_row(reg, refs, route)?;
    }
    validate_siblings(reg)
}

fn validate_tables(reg: &RouteRegistry, refs: &RouteRefs<'_>) -> Result<(), GenError> {
    unique(reg.realms.iter().map(|r| r.id.as_str()), "realm")?;
    unique(reg.groups.iter().map(|g| g.id.as_str()), "group")?;
    unique(
        reg.requirements.iter().map(|r| r.id.as_str()),
        "requirement",
    )?;
    unique(reg.topics.iter().map(|t| t.id.as_str()), "topic")?;
    unique(reg.attention.iter().map(String::as_str), "attention")?;
    unique(reg.search_keys.iter().map(|k| k.id.as_str()), "search_key")?;
    unique(reg.fragments.iter().map(|f| f.id.as_str()), "fragment")?;
    unique(reg.permissions.iter().map(|p| p.id.as_str()), "permission")?;
    for group in &reg.groups {
        known_realm(reg, &group.realm, &format!("group '{}'", group.id))?;
        token(refs, &group.title, &format!("group '{}' title", group.id))?;
    }
    for req in &reg.requirements {
        known_realm(reg, &req.realm, &format!("requirement '{}'", req.id))?;
    }
    for perm in &reg.permissions {
        if reg.realm(&perm.realm).is_none() {
            return Err(GenError::Validation {
                file: PERMISSIONS_FILE.to_owned(),
                detail: format!(
                    "permission '{}' names realm '{}', which routes.toml does not declare",
                    perm.id, perm.realm
                ),
            });
        }
    }
    for topic in &reg.topics {
        if topic.query_keys.is_empty() != topic.invalidates_all {
            return Err(fail(format!(
                "topic '{}' must list query_keys or set invalidates_all = true, not both or neither",
                topic.id
            )));
        }
    }
    for fragment in &reg.fragments {
        for key in &fragment.keys {
            if !reg.search_keys.iter().any(|k| &k.id == key) {
                return Err(fail(format!(
                    "fragment '{}' names search key '{key}': add a [[search_key]] row for it",
                    fragment.id
                )));
            }
        }
    }
    Ok(())
}

fn validate_parent(reg: &RouteRegistry, route: &RouteSpec) -> Result<(), GenError> {
    let Some(parent) = route.parent.as_deref() else {
        return Err(fail(format!(
            "route '{}' has no parent: set parent to a route id or to a realm ({})",
            route.id,
            realm_list(reg)
        )));
    };
    let parent_kind = match (reg.realm(parent), reg.route(parent)) {
        (Some(_), _) => None,
        (None, Some(row)) => Some(row.kind),
        (None, None) => {
            return Err(fail(format!(
                "route '{}' names parent '{parent}', which is neither a route nor a realm: fix the id",
                route.id
            )));
        }
    };
    let allowed = match route.kind {
        RouteKind::Area => parent_kind.is_none(),
        RouteKind::Page | RouteKind::SettingsPage => parent_kind == Some(RouteKind::Area),
        RouteKind::Tab => matches!(
            parent_kind,
            Some(RouteKind::Object | RouteKind::Area | RouteKind::Page)
        ),
        RouteKind::Object => matches!(parent_kind, None | Some(RouteKind::Area | RouteKind::Page)),
        RouteKind::Flow => parent_kind != Some(RouteKind::Flow),
    };
    if allowed {
        return Ok(());
    }
    let parent_desc = parent_kind.map_or("a realm", RouteKind::as_str);
    if route.kind == RouteKind::Tab && parent_kind == Some(RouteKind::Tab) {
        return Err(fail(format!(
            "tab '{}' sits inside tab '{parent}': tabs cannot nest; make it a tab of the object or a view switch",
            route.id
        )));
    }
    Err(fail(format!(
        "route '{}' is a {} under {parent_desc} '{parent}': {}",
        route.id,
        route.kind.as_str(),
        match route.kind {
            RouteKind::Area => "areas sit directly under a realm",
            RouteKind::Page | RouteKind::SettingsPage => "pages sit under an area",
            RouteKind::Tab => "tabs sit under an object, a page or an area",
            RouteKind::Object => "objects sit under a page, an area or a realm",
            RouteKind::Flow => "flows do not start from another flow",
        }
    )))
}

fn validate_row(
    reg: &RouteRegistry,
    refs: &RouteRefs<'_>,
    route: &RouteSpec,
) -> Result<(), GenError> {
    let id = route.id.as_str();
    if route.template.is_none() {
        return Err(fail(format!(
            "route '{id}' has no template: add template = overview, collection, queue, object, settings, workspace or flow"
        )));
    }
    validate_segment(route)?;
    validate_group(reg, route)?;
    if route.kind.is_navigable() && route.order.is_none() {
        return Err(fail(format!(
            "route '{id}' is a {} without order: add order = <position among its siblings>",
            route.kind.as_str()
        )));
    }
    token(refs, &route.title, &format!("route '{id}' title"))?;
    token(refs, &route.purpose, &format!("route '{id}' purpose"))?;
    for (scope, key) in &route.title_by_scope {
        token(refs, key, &format!("route '{id}' title_by_scope.{scope}"))?;
    }
    match route.icon.as_deref() {
        Some(icon) if !refs.icons.contains(icon) => {
            return Err(fail(format!(
                "route '{id}' names icon '{icon}', which contracts/interface/icons.toml does not define: add it or pick an existing key"
            )));
        }
        None if route.kind.needs_icon() => {
            return Err(fail(format!(
                "route '{id}' is a {} without icon: add icon = <icons.toml key>",
                route.kind.as_str()
            )));
        }
        _ => {}
    }
    if (route.kind == RouteKind::Object) != route.object_type.is_some() {
        return Err(fail(format!(
            "route '{id}': object rows, and only object rows, declare object_type"
        )));
    }
    if let Some(req) = route.requires.as_deref()
        && !reg.requirements.iter().any(|r| r.id == req)
    {
        return Err(fail(format!(
            "route '{id}' requires '{req}', which no [[requirement]] row declares: use one of {}",
            reg.requirements
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    if let Some(perm) = route.permission.as_deref()
        && !reg.permissions.iter().any(|p| p.id == perm)
    {
        return Err(fail(format!(
            "route '{id}' names permission '{perm}', which {PERMISSIONS_FILE} does not list: use a design/21 section 7 catalogue entry"
        )));
    }
    for fragment in &route.search {
        if reg.fragment(fragment).is_none() {
            return Err(fail(format!(
                "route '{id}' names search fragment '{fragment}': use a [[fragment]] id"
            )));
        }
    }
    if !route.views.is_empty() && !route.search.iter().any(|f| f == "view") {
        return Err(fail(format!(
            "route '{id}' lists views without the 'view' search fragment: add \"view\" to search"
        )));
    }
    for topic in &route.live_topics {
        if !reg.topics.iter().any(|t| &t.id == topic) {
            return Err(fail(format!(
                "route '{id}' names live topic '{topic}': add a [[topic]] row or fix the name"
            )));
        }
    }
    if let Some(att) = route.attention.as_deref()
        && !reg.attention.iter().any(|a| a == att)
    {
        return Err(fail(format!(
            "route '{id}' names attention count '{att}': add an [[attention]] row or fix the name"
        )));
    }
    Ok(())
}

fn validate_segment(route: &RouteSpec) -> Result<(), GenError> {
    let ok = if route.kind == RouteKind::Object {
        let (prefix, param) = match route.segment.rsplit_once('/') {
            Some((prefix, param)) => (Some(prefix), param),
            None => (None, route.segment.as_str()),
        };
        prefix.is_none_or(is_slug)
            && param.strip_prefix('$').is_some_and(|name| {
                name.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                    && name.chars().all(|c| c.is_ascii_alphanumeric())
            })
    } else {
        is_slug(&route.segment)
    };
    if ok {
        return Ok(());
    }
    Err(fail(format!(
        "route '{}' has segment '{}': use lower-case words joined by '-', or '$paramName' for an object",
        route.id, route.segment
    )))
}

fn validate_group(reg: &RouteRegistry, route: &RouteSpec) -> Result<(), GenError> {
    let wanted = match route.kind {
        RouteKind::Area => Some(GroupKind::Rail),
        RouteKind::SettingsPage => Some(GroupKind::Settings),
        _ => None,
    };
    match (wanted, route.group.as_deref()) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(fail(format!(
            "route '{}' is a {} with a group: only areas and settings pages belong to a group",
            route.id,
            route.kind.as_str()
        ))),
        (Some(kind), None) => Err(fail(format!(
            "route '{}' has no group: add group = <{} group id>",
            route.id,
            if kind == GroupKind::Rail {
                "rail"
            } else {
                "settings"
            }
        ))),
        (Some(kind), Some(group)) => match reg.group(group) {
            Some(g) if g.kind == kind => Ok(()),
            Some(_) => Err(fail(format!(
                "route '{}' names group '{group}' of the wrong kind: areas use rail groups, settings pages use settings groups",
                route.id
            ))),
            None => Err(fail(format!(
                "route '{}' names group '{group}', which no [[group]] row declares",
                route.id
            ))),
        },
    }
}

fn validate_siblings(reg: &RouteRegistry) -> Result<(), GenError> {
    let mut by_parent: BTreeMap<&str, Vec<&RouteSpec>> = BTreeMap::new();
    for route in &reg.routes {
        if let Some(parent) = route.parent.as_deref() {
            by_parent.entry(parent).or_default().push(route);
        }
    }
    for (parent, children) in by_parent {
        let mut segments = BTreeSet::new();
        let mut orders = BTreeSet::new();
        for child in &children {
            if !segments.insert(child.segment.as_str()) {
                return Err(fail(format!(
                    "segment '{}' repeats under '{parent}' (route '{}'): give each sibling its own segment",
                    child.segment, child.id
                )));
            }
            if child.kind.is_navigable()
                && let Some(order) = child.order
                && !orders.insert((child.group.as_deref(), order))
            {
                return Err(fail(format!(
                    "order {order} repeats under '{parent}' (route '{}'): give each sibling in a group its own position",
                    child.id
                )));
            }
        }
        let tabs = children.iter().filter(|c| c.kind == RouteKind::Tab).count();
        if tabs > MAX_TABS {
            return Err(fail(format!(
                "'{parent}' has {tabs} tabs, more than {MAX_TABS}: merge facets or move one into a page"
            )));
        }
    }
    Ok(())
}

fn unique<'a>(ids: impl Iterator<Item = &'a str>, what: &str) -> Result<(), GenError> {
    let mut seen = BTreeSet::new();
    for id in ids {
        if !seen.insert(id) {
            return Err(fail(format!(
                "[[{what}]] id '{id}' is declared twice: remove one"
            )));
        }
    }
    Ok(())
}

fn known_realm(reg: &RouteRegistry, realm: &str, what: &str) -> Result<(), GenError> {
    if reg.realm(realm).is_some() {
        Ok(())
    } else {
        Err(fail(format!(
            "{what} names realm '{realm}': use one of {}",
            realm_list(reg)
        )))
    }
}

fn token(refs: &RouteRefs<'_>, key: &str, what: &str) -> Result<(), GenError> {
    if refs.messages.contains(key) {
        Ok(())
    } else {
        Err(fail(format!(
            "{what} names language token '{key}', which no strings/src file defines: add the token"
        )))
    }
}

fn realm_list(reg: &RouteRegistry) -> String {
    reg.realms
        .iter()
        .map(|r| r.id.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn is_slug(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.starts_with('-')
        && !raw.ends_with('-')
        && !raw.contains("--")
        && raw
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn is_route_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.split('.').all(|part| {
            part.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                && part
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        })
}
