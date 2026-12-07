// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Emits `@grdr/i18n`'s route module: the typed route tables, rails, settings navigation,
//! palette entries and the live-topic map (design/27 section 3.7).

use std::fmt::Write as _;

use crate::emit_brand::generated_header;
use crate::emit_web::ts_str;
use crate::model::InterfaceBundle;
use crate::route_model::{GroupKind, Presence, ResolvedRoute, RouteKind, RouteTree};

pub const ROUTES_TS_PATH: &str = "web/packages/i18n/src/routes.generated.ts";

pub fn render_routes_ts(bundle: &InterfaceBundle) -> String {
    let tree = &bundle.routes;
    let reg = &tree.registry;
    let mut out = generated_header(bundle, "contracts/interface/routes.toml");
    out.push_str("import type { MessageKey } from \"./generated\";\n\n");

    let mut scopes: Vec<&str> = reg
        .realms
        .iter()
        .flat_map(|r| r.scopes.iter().map(String::as_str))
        .collect();
    scopes.sort_unstable();
    scopes.dedup();
    union(&mut out, "RouteScope", scopes.iter().copied());
    union(
        &mut out,
        "LiveTopic",
        reg.topics.iter().map(|t| t.id.as_str()),
    );
    union(
        &mut out,
        "AttentionKind",
        reg.attention.iter().map(String::as_str),
    );
    union(
        &mut out,
        "RouteRequirement",
        reg.requirements.iter().map(|r| r.id.as_str()),
    );

    out.push_str("\nexport const SEARCH_KEYS = {\n");
    for key in &reg.search_keys {
        let _ = writeln!(
            out,
            "  {}: {},",
            ts_str(&key.id),
            ts_str(key.key_type.as_str())
        );
    }
    out.push_str("} as const;\n\nexport type SearchKey = keyof typeof SEARCH_KEYS;\n\n");

    out.push_str(
        "/** Query-key resources each live topic refreshes; \"all\" refreshes every query. */\n",
    );
    out.push_str("export const TOPIC_QUERY_KEYS: Readonly<Record<LiveTopic, readonly string[] | \"all\">> = {\n");
    for topic in &reg.topics {
        if topic.invalidates_all {
            let _ = writeln!(out, "  {}: \"all\",", ts_str(&topic.id));
        } else {
            let _ = writeln!(
                out,
                "  {}: [{}],",
                ts_str(&topic.id),
                list(&topic.query_keys)
            );
        }
    }
    out.push_str("};\n\n");

    out.push_str(ROUTE_DEF_TS);
    for realm in &reg.realms {
        render_realm(&mut out, tree, &realm.id, &realm.home);
    }
    out
}

const ROUTE_DEF_TS: &str = "export interface RouteDef {
  readonly kind: \"area\" | \"page\" | \"object\" | \"tab\" | \"flow\" | \"settings-page\";
  readonly parent: string | null;
  readonly path: string;
  readonly template: \"overview\" | \"collection\" | \"queue\" | \"object\" | \"settings\" | \"workspace\" | \"flow\";
  readonly title: MessageKey;
  readonly titleByScope: Partial<Record<RouteScope, MessageKey>>;
  readonly purpose: MessageKey;
  readonly icon: string | null;
  readonly objectType: string | null;
  readonly scopes: readonly RouteScope[];
  readonly requires: RouteRequirement;
  readonly permission: string;
  readonly defaultChild: string | null;
  readonly timeScoped: boolean;
  readonly search: readonly SearchKey[];
  readonly views: readonly string[];
  readonly liveTopics: readonly LiveTopic[];
  readonly attention: AttentionKind | null;
  readonly palette: boolean;
  readonly renderers: readonly (\"web\" | \"desktop\" | \"tray\")[];
  /** Ancestors from the area down to this route. */
  readonly trail: readonly string[];
  /** Child pages, settings pages or tabs rendered on the web, in order. */
  readonly subNav: readonly string[];
  /** On the web: its own screen, a redirect to `defaultChild`, or not rendered. */
  readonly web: \"screen\" | \"redirect\" | null;
}

export interface RouteGroup<Id extends string> {
  readonly id: string;
  readonly title: MessageKey;
  readonly items: readonly Id[];
}

";

fn render_realm(out: &mut String, tree: &RouteTree, realm: &str, home: &str) {
    let reg = &tree.registry;
    let upper = realm.to_ascii_uppercase();
    let pascal = pascal(realm);
    let routes: Vec<&ResolvedRoute> = tree.in_realm(realm).collect();

    let _ = writeln!(out, "export const {upper}_ROUTES = {{");
    for route in &routes {
        render_route(out, tree, route);
    }
    out.push_str("} as const satisfies Record<string, RouteDef>;\n\n");
    let _ = writeln!(
        out,
        "export type {pascal}RouteId = keyof typeof {upper}_ROUTES;"
    );
    let _ = writeln!(
        out,
        "export const {upper}_HOME = {} as const;",
        ts_str(home)
    );
    union(
        out,
        &format!("{pascal}WebScreenId"),
        routes
            .iter()
            .filter(|r| r.web == Presence::Screen)
            .map(|r| r.spec.id.as_str()),
    );
    union(
        out,
        &format!("{pascal}WebRedirectId"),
        routes
            .iter()
            .filter(|r| r.web == Presence::Redirect)
            .map(|r| r.spec.id.as_str()),
    );

    let _ = writeln!(
        out,
        "\nexport const {upper}_RAIL: readonly RouteGroup<{pascal}RouteId>[] = ["
    );
    let mut rail: Vec<_> = reg
        .groups
        .iter()
        .filter(|g| g.realm == realm && g.kind == GroupKind::Rail)
        .collect();
    rail.sort_by_key(|g| g.order);
    for group in rail {
        let mut items: Vec<&&ResolvedRoute> = routes
            .iter()
            .filter(|r| {
                r.spec.kind == RouteKind::Area
                    && r.web != Presence::Absent
                    && r.spec.group.as_deref() == Some(group.id.as_str())
            })
            .collect();
        if items.is_empty() {
            continue;
        }
        items.sort_by_key(|r| r.spec.order);
        let ids: Vec<String> = items.iter().map(|r| r.spec.id.clone()).collect();
        let _ = writeln!(
            out,
            "  {{ id: {}, title: {}, items: [{}] }},",
            ts_str(&group.id),
            ts_str(&group.title),
            list(&ids)
        );
    }
    out.push_str("];\n\n");

    let _ = writeln!(
        out,
        "/** Grouped sub-navigation of settings-type areas. */\nexport const {upper}_SETTINGS_NAV: Partial<Record<{pascal}RouteId, readonly RouteGroup<{pascal}RouteId>[]>> = {{"
    );
    let mut settings: Vec<_> = reg
        .groups
        .iter()
        .filter(|g| g.realm == realm && g.kind == GroupKind::Settings)
        .collect();
    settings.sort_by_key(|g| g.order);
    for area in routes.iter().filter(|r| r.spec.kind == RouteKind::Area) {
        let mut lines = Vec::new();
        for group in &settings {
            let ids: Vec<String> = area
                .nav_children
                .iter()
                .filter_map(|c| tree.route(c))
                .filter(|c| {
                    c.web != Presence::Absent && c.spec.group.as_deref() == Some(group.id.as_str())
                })
                .map(|c| c.spec.id.clone())
                .collect();
            if !ids.is_empty() {
                lines.push(format!(
                    "    {{ id: {}, title: {}, items: [{}] }},",
                    ts_str(&group.id),
                    ts_str(&group.title),
                    list(&ids)
                ));
            }
        }
        if !lines.is_empty() {
            let _ = writeln!(
                out,
                "  {}: [\n{}\n  ],",
                ts_str(&area.spec.id),
                lines.join("\n")
            );
        }
    }
    out.push_str("};\n\n");

    let palette: Vec<String> = routes
        .iter()
        .filter(|r| r.palette && r.web != Presence::Absent)
        .map(|r| r.spec.id.clone())
        .collect();
    let _ = writeln!(
        out,
        "export const {upper}_PALETTE: readonly {pascal}RouteId[] = [{}];\n",
        list(&palette)
    );
}

fn render_route(out: &mut String, tree: &RouteTree, route: &ResolvedRoute) {
    let spec = &route.spec;
    let opt = |v: Option<&str>| v.map_or_else(|| "null".to_owned(), ts_str);
    let by_scope: Vec<String> = spec
        .title_by_scope
        .iter()
        .map(|(scope, key)| format!("{}: {}", ts_str(scope), ts_str(key)))
        .collect();
    let sub_nav: Vec<String> = route
        .nav_children
        .iter()
        .filter(|c| tree.route(c).is_some_and(|r| r.web != Presence::Absent))
        .cloned()
        .collect();
    let renderers: Vec<String> = spec
        .renderers
        .iter()
        .map(|r| r.as_str().to_owned())
        .collect();
    let _ = writeln!(out, "  {}: {{", ts_str(&spec.id));
    let _ = writeln!(
        out,
        "    kind: {}, parent: {}, path: {}, template: {},",
        ts_str(spec.kind.as_str()),
        opt(route.parent_route.as_deref()),
        ts_str(&route.path),
        ts_str(route.template.as_str()),
    );
    let _ = writeln!(
        out,
        "    title: {}, titleByScope: {{ {} }}, purpose: {}, icon: {}, objectType: {},",
        ts_str(&spec.title),
        by_scope.join(", "),
        ts_str(&spec.purpose),
        opt(spec.icon.as_deref()),
        opt(spec.object_type.as_deref()),
    );
    let _ = writeln!(
        out,
        "    scopes: [{}], requires: {}, permission: {}, defaultChild: {}, timeScoped: {},",
        list(&route.scopes),
        ts_str(&route.requires),
        ts_str(&route.permission),
        opt(spec.default_child.as_deref()),
        spec.time_scoped,
    );
    let _ = writeln!(
        out,
        "    search: [{}], views: [{}], liveTopics: [{}], attention: {}, palette: {},",
        list(&route.search_keys),
        list(&spec.views),
        list(&spec.live_topics),
        opt(spec.attention.as_deref()),
        route.palette,
    );
    let _ = writeln!(
        out,
        "    renderers: [{}], trail: [{}], subNav: [{}], web: {},",
        list(&renderers),
        list(&route.trail),
        list(&sub_nav),
        route.web.as_ts(),
    );
    out.push_str("  },\n");
}

fn union<'a>(out: &mut String, name: &str, items: impl Iterator<Item = &'a str>) {
    let quoted: Vec<String> = items.map(ts_str).collect();
    let body = if quoted.is_empty() {
        "never".to_owned()
    } else {
        quoted.join(" | ")
    };
    let _ = writeln!(out, "export type {name} = {body};");
}

fn list(items: &[String]) -> String {
    items
        .iter()
        .map(|s| ts_str(s))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn pascal(raw: &str) -> String {
    raw.split(['.', '_', '-'])
        .filter(|p| !p.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            chars.next().map_or_else(String::new, |first| {
                first.to_ascii_uppercase().to_string() + chars.as_str()
            })
        })
        .collect()
}
