// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Reads `routes.toml` (schema v2) and `permissions.toml` into a [`RouteRegistry`].

use std::collections::BTreeMap;

use crate::loader_extra::{opt_str, opt_str_array, opt_table_array, req_str, req_table_array};
use crate::model::GenError;
use crate::route_model::{
    FragmentSpec, GroupKind, GroupSpec, PERMISSIONS_FILE, PermissionSpec, ROUTES_FILE,
    ROUTES_SCHEMA, RealmSpec, Renderer, RequirementSpec, RouteKind, RouteRegistry, RouteSpec,
    SearchKeySpec, SearchKeyType, Template, TopicSpec,
};
use crate::toml_doc::{TomlValue, parse_toml_table};

type Table = BTreeMap<String, TomlValue>;

/// Parses the two registry sources. Shape errors are reported here; cross-row rules are
/// checked by [`crate::route_validate::validate_routes`].
pub fn parse_route_registry(
    routes_text: &str,
    permissions_text: &str,
) -> Result<RouteRegistry, GenError> {
    let doc = parse_toml_table(routes_text).map_err(|source| GenError::Toml {
        path: ROUTES_FILE.into(),
        source,
    })?;
    let schema = doc.get("schema").and_then(TomlValue::as_i64);
    if schema != Some(ROUTES_SCHEMA) {
        return Err(invalid(format!(
            "schema is {schema:?}: set `schema = {ROUTES_SCHEMA}` at the top of the file"
        )));
    }
    let perm_doc = parse_toml_table(permissions_text).map_err(|source| GenError::Toml {
        path: PERMISSIONS_FILE.into(),
        source,
    })?;

    Ok(RouteRegistry {
        realms: rows(&doc, "realm")?
            .into_iter()
            .map(|t| {
                Ok(RealmSpec {
                    id: req_str(t, "id", ROUTES_FILE)?,
                    scopes: opt_str_array(t, "scopes"),
                    home: req_str(t, "home", ROUTES_FILE)?,
                })
            })
            .collect::<Result<_, GenError>>()?,
        requirements: opt_table_array(&doc, "requirement")
            .into_iter()
            .map(|t| {
                Ok(RequirementSpec {
                    id: req_str(t, "id", ROUTES_FILE)?,
                    realm: req_str(t, "realm", ROUTES_FILE)?,
                })
            })
            .collect::<Result<_, GenError>>()?,
        topics: opt_table_array(&doc, "topic")
            .into_iter()
            .map(|t| {
                Ok(TopicSpec {
                    id: req_str(t, "id", ROUTES_FILE)?,
                    query_keys: opt_str_array(t, "query_keys"),
                    invalidates_all: opt_bool(t, "invalidates_all").unwrap_or(false),
                })
            })
            .collect::<Result<_, GenError>>()?,
        attention: opt_table_array(&doc, "attention")
            .into_iter()
            .map(|t| req_str(t, "id", ROUTES_FILE))
            .collect::<Result<_, GenError>>()?,
        search_keys: opt_table_array(&doc, "search_key")
            .into_iter()
            .map(parse_search_key)
            .collect::<Result<_, GenError>>()?,
        fragments: opt_table_array(&doc, "fragment")
            .into_iter()
            .map(|t| {
                Ok(FragmentSpec {
                    id: req_str(t, "id", ROUTES_FILE)?,
                    keys: opt_str_array(t, "keys"),
                })
            })
            .collect::<Result<_, GenError>>()?,
        groups: opt_table_array(&doc, "group")
            .into_iter()
            .map(parse_group)
            .collect::<Result<_, GenError>>()?,
        permissions: rows(&perm_doc, "permission")?
            .into_iter()
            .map(|t| {
                Ok(PermissionSpec {
                    id: req_str(t, "id", PERMISSIONS_FILE)?,
                    realm: req_str(t, "realm", PERMISSIONS_FILE)?,
                })
            })
            .collect::<Result<_, GenError>>()?,
        routes: rows(&doc, "route")?
            .into_iter()
            .map(parse_route)
            .collect::<Result<_, GenError>>()?,
    })
}

fn rows<'a>(doc: &'a Table, key: &str) -> Result<Vec<&'a Table>, GenError> {
    req_table_array(doc, key, ROUTES_FILE)
}

fn invalid(detail: String) -> GenError {
    GenError::Validation {
        file: ROUTES_FILE.to_owned(),
        detail,
    }
}

fn opt_bool(table: &Table, key: &str) -> Option<bool> {
    table.get(key).and_then(TomlValue::as_bool)
}

fn parse_search_key(t: &Table) -> Result<SearchKeySpec, GenError> {
    let id = req_str(t, "id", ROUTES_FILE)?;
    let raw = req_str(t, "type", ROUTES_FILE)?;
    let key_type = SearchKeyType::parse(&raw).ok_or_else(|| {
        invalid(format!(
            "search key '{id}' has type '{raw}': use text, id, count or view"
        ))
    })?;
    Ok(SearchKeySpec { id, key_type })
}

fn parse_group(t: &Table) -> Result<GroupSpec, GenError> {
    let id = req_str(t, "id", ROUTES_FILE)?;
    let raw = req_str(t, "kind", ROUTES_FILE)?;
    let kind = GroupKind::parse(&raw).ok_or_else(|| {
        invalid(format!(
            "group '{id}' has kind '{raw}': use rail or settings"
        ))
    })?;
    Ok(GroupSpec {
        realm: req_str(t, "realm", ROUTES_FILE)?,
        kind,
        order: t.get("order").and_then(TomlValue::as_i64).unwrap_or(0),
        title: req_str(t, "title", ROUTES_FILE)?,
        id,
    })
}

fn parse_route(t: &Table) -> Result<RouteSpec, GenError> {
    let id = req_str(t, "id", ROUTES_FILE)?;
    let raw_kind = req_str(t, "kind", ROUTES_FILE)?;
    let kind = RouteKind::parse(&raw_kind).ok_or_else(|| {
        invalid(format!(
            "route '{id}' has kind '{raw_kind}': use area, page, object, tab, flow or settings-page"
        ))
    })?;
    let template = match opt_str(t, "template") {
        Some(raw) => Some(Template::parse(&raw).ok_or_else(|| {
            invalid(format!(
                "route '{id}' has template '{raw}': use overview, collection, queue, object, settings, workspace or flow"
            ))
        })?),
        None => None,
    };
    let mut renderers = Vec::new();
    for raw in opt_str_array(t, "renderers") {
        let renderer = Renderer::parse(&raw).ok_or_else(|| {
            invalid(format!(
                "route '{id}' names renderer '{raw}': use web, desktop or tray"
            ))
        })?;
        renderers.push(renderer);
    }
    let title_by_scope = match t.get("title_by_scope") {
        Some(TomlValue::Table(map)) => map
            .iter()
            .map(|(scope, v)| {
                v.as_str()
                    .map(|s| (scope.clone(), s.to_owned()))
                    .ok_or_else(|| {
                        invalid(format!(
                            "route '{id}' title_by_scope.{scope} must be a language token"
                        ))
                    })
            })
            .collect::<Result<_, GenError>>()?,
        Some(_) => {
            return Err(invalid(format!(
                "route '{id}' title_by_scope must be an inline table of scope = token"
            )));
        }
        None => BTreeMap::new(),
    };
    Ok(RouteSpec {
        parent: opt_str(t, "parent"),
        kind,
        segment: req_str(t, "segment", ROUTES_FILE)?,
        template,
        group: opt_str(t, "group"),
        order: t.get("order").and_then(TomlValue::as_i64),
        title: req_str(t, "title", ROUTES_FILE)?,
        title_by_scope,
        purpose: req_str(t, "purpose", ROUTES_FILE)?,
        icon: opt_str(t, "icon"),
        object_type: opt_str(t, "object_type"),
        scopes: t.get("scopes").and_then(TomlValue::as_str_array),
        requires: opt_str(t, "requires"),
        permission: opt_str(t, "permission"),
        default_child: opt_str(t, "default_child"),
        time_scoped: opt_bool(t, "time_scoped").unwrap_or(false),
        search: opt_str_array(t, "search"),
        views: opt_str_array(t, "views"),
        live_topics: opt_str_array(t, "live_topics"),
        attention: opt_str(t, "attention"),
        palette: opt_bool(t, "palette"),
        renderers,
        id,
    })
}
