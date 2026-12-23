// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use super::{
    HttpMethod, HttpRouteSpec, HttpRoutesManifest, ListenerKind, MANIFEST_SCHEMA, OwnerModule,
    RouteAuth, RouteBinding, RoutePlane, RouteReason, RouteTableError,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpRoutesFile {
    schema: String,
    route: Vec<HttpRouteSpec>,
}

type RegisteredCatalog = BTreeMap<String, Vec<HttpMethod>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TargetRouter {
    Console,
    Operator,
    Management,
    Metrics,
}

pub(super) fn collect_methods<S, F>(
    ids: impl IntoIterator<Item = &'static str>,
    lookup: F,
) -> Result<RegisteredCatalog, RouteTableError>
where
    F: Fn(&str) -> Option<RouteBinding<S>>,
{
    let mut catalog = RegisteredCatalog::new();
    for id in ids {
        let binding = lookup(id).ok_or_else(|| {
            RouteTableError::new(format!("handler id `{id}` missing from binding table"))
        })?;
        let mut seen_methods = BTreeSet::new();
        for &method in &binding.methods {
            if !seen_methods.insert(method) {
                return Err(RouteTableError::new(format!(
                    "duplicate HTTP method `{}` on handler id `{id}`",
                    method.as_str()
                )));
            }
        }
        if catalog.insert(id.to_owned(), binding.methods).is_some() {
            return Err(RouteTableError::new(format!(
                "duplicate handler id `{id}` in module registry"
            )));
        }
    }
    Ok(catalog)
}

pub(super) fn live_catalog(owner: OwnerModule) -> Result<RegisteredCatalog, RouteTableError> {
    match owner {
        OwnerModule::Federation => collect_methods(
            crate::federation::handler_ids(),
            crate::federation::binding_for,
        ),
        OwnerModule::Bff => collect_methods(crate::bff::handler_ids(), crate::bff::binding_for),
        OwnerModule::Oidc => collect_methods(
            crate::bff::oidc::handler_ids(),
            crate::bff::oidc::binding_for,
        ),
        OwnerModule::Saml => collect_methods(
            crate::bff::saml::handler_ids(),
            crate::bff::saml::binding_for,
        ),
        OwnerModule::Passkeys => collect_methods(
            crate::bff::passkeys::handler_ids(),
            crate::bff::passkeys::binding_for,
        ),
        OwnerModule::Bootstrap => collect_methods(
            crate::bff::bootstrap::handler_ids(),
            crate::bff::bootstrap::binding_for,
        ),
        OwnerModule::McpServer => collect_methods(
            crate::routes::mcp_server::handler_ids(),
            crate::routes::mcp_server::binding_for,
        ),
        OwnerModule::Vpa => collect_methods(crate::vpa::handler_ids(), crate::vpa::binding_for),
        OwnerModule::Chat => collect_methods(crate::chat::handler_ids(), crate::chat::binding_for),
        OwnerModule::ConsoleLaunch => collect_methods(
            crate::console_launch::handler_ids(),
            crate::console_launch::binding_for,
        ),
        OwnerModule::Listeners => collect_methods(
            crate::listeners::handler_ids(),
            crate::listeners::binding_for,
        ),
        OwnerModule::Metrics => {
            collect_methods(crate::metrics::handler_ids(), crate::metrics::binding_for)
        }
    }
}

pub(super) fn validate_manifest_with_catalog<F>(
    toml_src: &str,
    catalog_for: F,
) -> Result<HttpRoutesManifest, RouteTableError>
where
    F: Fn(OwnerModule) -> Result<RegisteredCatalog, RouteTableError>,
{
    let file: HttpRoutesFile = toml::from_str(toml_src).map_err(|err| {
        RouteTableError::new(format!("invalid contracts/http-routes.toml: {err}"))
    })?;
    if file.schema != MANIFEST_SCHEMA {
        return Err(RouteTableError::new(format!(
            "unexpected manifest schema `{}`; expected `{MANIFEST_SCHEMA}`",
            file.schema
        )));
    }
    if file.route.is_empty() {
        return Err(RouteTableError::new("route manifest must not be empty"));
    }

    let mut catalogs = BTreeMap::new();
    for owner in OwnerModule::ALL {
        catalogs.insert(owner, catalog_for(owner)?);
    }

    let mut seen_ids = BTreeSet::new();
    let mut seen_paths: BTreeMap<(TargetRouter, String), String> = BTreeMap::new();
    let mut matched_handlers: BTreeMap<OwnerModule, BTreeSet<String>> = BTreeMap::new();

    for entry in &file.route {
        validate_entry_fields(entry, &mut seen_ids, &mut seen_paths)?;
        let owner_catalog = catalogs.get(&entry.owner).ok_or_else(|| {
            RouteTableError::new(format!(
                "missing handler catalog for `{}`",
                entry.owner.as_str()
            ))
        })?;
        let registered_methods = owner_catalog.get(&entry.handler).ok_or_else(|| {
            RouteTableError::new(format!(
                "route `{}` references missing handler `{}` on owner `{}`",
                entry.id,
                entry.handler,
                entry.owner.as_str()
            ))
        })?;
        let declared_set: BTreeSet<_> = entry.methods.iter().copied().collect();
        let registered_set: BTreeSet<_> = registered_methods.iter().copied().collect();
        if declared_set != registered_set {
            return Err(RouteTableError::new(format!(
                "method mismatch on route `{}` (`{}`): table declares {:?}, handler registers {:?}",
                entry.id,
                entry.path,
                method_names(&declared_set),
                method_names(&registered_set)
            )));
        }
        if !matched_handlers
            .entry(entry.owner)
            .or_default()
            .insert(entry.handler.clone())
        {
            return Err(RouteTableError::new(format!(
                "duplicate handler mapping `{}` on owner `{}`",
                entry.handler,
                entry.owner.as_str()
            )));
        }
    }

    for (owner, catalog) in &catalogs {
        let matched = matched_handlers.get(owner);
        for handler_id in catalog.keys() {
            if !matched.is_some_and(|set| set.contains(handler_id)) {
                return Err(RouteTableError::new(format!(
                    "handler `{handler_id}` in owner `{}` has no entry in contracts/http-routes.toml",
                    owner.as_str()
                )));
            }
        }
    }

    Ok(HttpRoutesManifest::new(file.route))
}

fn method_names(methods: &BTreeSet<HttpMethod>) -> Vec<&'static str> {
    methods.iter().map(|m| m.as_str()).collect()
}

fn validate_entry_fields(
    entry: &HttpRouteSpec,
    seen_ids: &mut BTreeSet<String>,
    seen_paths: &mut BTreeMap<(TargetRouter, String), String>,
) -> Result<(), RouteTableError> {
    if entry.id.trim().is_empty() || entry.handler.trim().is_empty() {
        return Err(RouteTableError::new(
            "route id and handler must be non-empty",
        ));
    }
    if !entry.path.starts_with('/') || entry.path.starts_with("/grdr.") {
        return Err(RouteTableError::new(format!(
            "invalid hand HTTP route path `{}` on `{}`",
            entry.path, entry.id
        )));
    }
    if !seen_ids.insert(entry.id.clone()) {
        return Err(RouteTableError::new(format!(
            "duplicate route id `{}`",
            entry.id
        )));
    }
    if entry.methods.is_empty() {
        return Err(RouteTableError::new(format!(
            "route `{}` has empty methods",
            entry.id
        )));
    }
    let unique_methods: BTreeSet<_> = entry.methods.iter().copied().collect();
    if unique_methods.len() != entry.methods.len() {
        return Err(RouteTableError::new(format!(
            "route `{}` contains duplicate HTTP methods",
            entry.id
        )));
    }
    if entry.reason == RouteReason::Standard
        && entry
            .standard
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
    {
        return Err(RouteTableError::new(format!(
            "route `{}` has reason = \"standard\" without a non-empty `standard` reference",
            entry.id
        )));
    }
    if entry.openapi.is_some() && entry.reason != RouteReason::Standard {
        return Err(RouteTableError::new(format!(
            "route `{}` declares an openapi group without reason = \"standard\"",
            entry.id
        )));
    }
    validate_listener_and_plane(entry)?;

    let norm_path = normalize_route_path(&entry.path);
    for &target in target_routers(entry) {
        if let Some(existing_id) = seen_paths.insert((target, norm_path.clone()), entry.id.clone())
        {
            return Err(RouteTableError::new(format!(
                "overlapping route path `{}` on {:?} router between `{}` and `{}`",
                entry.path, target, existing_id, entry.id
            )));
        }
    }
    Ok(())
}

fn target_routers(entry: &HttpRouteSpec) -> &'static [TargetRouter] {
    match (entry.listener, entry.plane) {
        (ListenerKind::Management, _) => &[TargetRouter::Management],
        (ListenerKind::Metrics, _) => &[TargetRouter::Metrics],
        (ListenerKind::Operator, _) => &[TargetRouter::Operator],
        (ListenerKind::Api, RoutePlane::Console) => &[TargetRouter::Console],
        (ListenerKind::Api, RoutePlane::Both) => &[TargetRouter::Console, TargetRouter::Operator],
        (ListenerKind::Api, RoutePlane::Operator) => &[],
    }
}

fn normalize_route_path(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            if seg.starts_with('{') && seg.ends_with('}') {
                "{}"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn validate_listener_and_plane(entry: &HttpRouteSpec) -> Result<(), RouteTableError> {
    match entry.listener {
        ListenerKind::Management => {
            if entry.reason != RouteReason::Probe
                || entry.auth != RouteAuth::Public
                || entry.plane != RoutePlane::Both
            {
                return Err(RouteTableError::new(format!(
                    "management listener route `{}` must have plane = \"both\", reason = \"probe\", and auth = \"public\"",
                    entry.id
                )));
            }
        }
        ListenerKind::Metrics => {
            if entry.reason != RouteReason::Probe
                || entry.auth != RouteAuth::Public
                || entry.plane != RoutePlane::Both
            {
                return Err(RouteTableError::new(format!(
                    "metrics listener route `{}` must have plane = \"both\", reason = \"probe\", and auth = \"public\"",
                    entry.id
                )));
            }
        }
        ListenerKind::Operator => {
            if entry.reason == RouteReason::Probe || entry.plane != RoutePlane::Operator {
                return Err(RouteTableError::new(format!(
                    "operator listener route `{}` must have plane = \"operator\" and cannot be a probe",
                    entry.id
                )));
            }
        }
        ListenerKind::Api => {
            if entry.reason == RouteReason::Probe || entry.plane == RoutePlane::Operator {
                return Err(RouteTableError::new(format!(
                    "api listener route `{}` cannot be a probe or operator-only plane",
                    entry.id
                )));
            }
        }
    }
    Ok(())
}
