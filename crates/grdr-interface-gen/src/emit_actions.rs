// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Emits `generated/actions.json` and `@grdr/i18n`'s registry module: the typed `ACTIONS`,
//! `ENTITIES` and `SHORTCUTS` tables, the entity kind union and the pasted-id recogniser
//! (design/27 sections 15.4 to 15.6).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;

use crate::action_model::{ActionRegistry, Effect, EntitySpec, FlowSpec, ResolvedAction};
use crate::emit_brand::generated_header;
use crate::emit_contracts::serialize_pretty;
use crate::model::{GenError, InterfaceBundle, ShortcutSpec};

pub const ACTIONS_JSON_PATH: &str = "contracts/interface/generated/actions.json";
pub const REGISTRY_TS_PATH: &str = "web/packages/i18n/src/registry.generated.ts";

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum EffectView<'a> {
    Navigate {
        route: &'a str,
        params: &'a BTreeMap<String, String>,
        query: Option<&'a str>,
        keep: Vec<&'static str>,
    },
    Filter {
        op: &'static str,
        field: &'a str,
        value: Option<&'a str>,
    },
    Rpc {
        method: &'a str,
        values: &'a BTreeMap<String, String>,
    },
    Flow {
        flow: &'a str,
    },
    Client {
        verb: &'static str,
    },
}

#[derive(Serialize)]
struct SubjectView<'a> {
    kind: &'a str,
    cardinality: &'static str,
}

#[derive(Serialize)]
struct StateView<'a> {
    field: &'a str,
    #[serde(rename = "enum")]
    enum_name: &'a str,
    values: &'a [String],
}

#[derive(Serialize)]
struct WhenView<'a> {
    routes: &'a [String],
    scopes: &'a [String],
    state: Option<StateView<'a>>,
}

#[derive(Serialize)]
struct ParamView<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    ty: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ActionView<'a> {
    id: &'a str,
    title: &'a str,
    keywords: Option<&'a str>,
    icon: &'a str,
    area: &'a str,
    subject: Option<SubjectView<'a>>,
    when: WhenView<'a>,
    params: Vec<ParamView<'a>>,
    effect: EffectView<'a>,
    inverse: Option<&'a str>,
    placements: Vec<&'static str>,
    disclosure: &'static str,
    permission: &'a str,
    requires: &'a str,
    scopes: &'a [String],
    confirm: &'a str,
    audit: &'a str,
    route: Option<&'a str>,
    generated: bool,
}

#[derive(Serialize)]
struct OpenView<'a> {
    route: &'a str,
    param: &'a str,
    value: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EntityView<'a> {
    kind: &'a str,
    id_prefix: Option<&'a str>,
    resource_pattern: &'a str,
    icon: &'a str,
    noun: &'a str,
    title_field: &'a str,
    title_class: &'static str,
    subtitle: &'a str,
    detail_route: &'a str,
    open: Option<OpenView<'a>>,
    search: bool,
    requires: &'a str,
    identity_sensitive: bool,
    default_actions: &'a [String],
}

#[derive(Serialize)]
struct FlowView<'a> {
    id: &'a str,
    route: Option<&'a str>,
    pattern: Option<&'a str>,
    method: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ShortcutView<'a> {
    action: &'a str,
    scope: &'a str,
    keys: &'a str,
    macos_keys: &'a str,
    desc: &'a str,
}

#[derive(Serialize)]
struct RegistryView<'a> {
    actions: Vec<ActionView<'a>>,
    flows: Vec<FlowView<'a>>,
    entities: Vec<EntityView<'a>>,
}

fn action_view(a: &ResolvedAction) -> ActionView<'_> {
    let s = &a.spec;
    let effect = match &s.effect {
        Effect::Navigate {
            route,
            params,
            query,
            keep,
        } => EffectView::Navigate {
            route,
            params,
            query: query.as_deref(),
            keep: keep.iter().map(|k| k.as_str()).collect(),
        },
        Effect::Filter { op, field, value } => EffectView::Filter {
            op: op.as_str(),
            field,
            value: value.as_deref(),
        },
        Effect::Rpc { method, values } => EffectView::Rpc { method, values },
        Effect::Flow { flow } => EffectView::Flow { flow },
        Effect::Client(verb) => EffectView::Client {
            verb: verb.as_str(),
        },
    };
    ActionView {
        id: &s.id,
        title: &s.title,
        keywords: (!s.keywords.is_empty()).then_some(s.keywords.as_str()),
        icon: &s.icon,
        area: &s.area,
        subject: s.subject.as_ref().map(|x| SubjectView {
            kind: &x.kind,
            cardinality: x.cardinality.as_str(),
        }),
        when: WhenView {
            routes: &s.when.routes,
            scopes: &s.when.scopes,
            state: s.when.state.as_ref().map(|st| StateView {
                field: &st.field,
                enum_name: &st.enum_name,
                values: &st.values,
            }),
        },
        params: s
            .params
            .iter()
            .map(|p| ParamView {
                name: &p.name,
                ty: p.ty.render(),
            })
            .collect(),
        effect,
        inverse: s.inverse.as_deref(),
        placements: s.placements.iter().map(|p| p.as_str()).collect(),
        disclosure: s.disclosure.as_str(),
        permission: &a.derived.permission,
        requires: &a.derived.requires,
        scopes: &a.derived.scopes,
        confirm: &a.derived.confirm,
        audit: &a.derived.audit,
        route: a.derived.route.as_deref(),
        generated: a.generated,
    }
}

fn entity_view(e: &EntitySpec) -> EntityView<'_> {
    EntityView {
        kind: &e.kind,
        id_prefix: e.id_prefix.as_deref(),
        resource_pattern: &e.resource_pattern,
        icon: &e.icon,
        noun: &e.noun,
        title_field: &e.title_field,
        title_class: e.title_class.as_str(),
        subtitle: &e.subtitle,
        detail_route: &e.detail_route,
        open: e.open.as_ref().map(|o| OpenView {
            route: &o.route,
            param: &o.param,
            value: o.value.as_str(),
        }),
        search: e.search,
        requires: &e.requires,
        identity_sensitive: e.identity_sensitive,
        default_actions: &e.default_actions,
    }
}

fn flow_view(f: &FlowSpec) -> FlowView<'_> {
    FlowView {
        id: &f.id,
        route: f.route.as_deref(),
        pattern: f.pattern.as_deref(),
        method: &f.method,
    }
}

fn registry_view(reg: &ActionRegistry) -> RegistryView<'_> {
    RegistryView {
        actions: reg.actions.iter().map(action_view).collect(),
        flows: reg.flows.iter().map(flow_view).collect(),
        entities: reg.entities.iter().map(entity_view).collect(),
    }
}

pub fn render_actions_json(bundle: &InterfaceBundle) -> Result<String, GenError> {
    serialize_pretty(&registry_view(&bundle.actions), ACTIONS_JSON_PATH)
}

fn shortcut_view(s: &ShortcutSpec) -> ShortcutView<'_> {
    ShortcutView {
        action: &s.action,
        scope: &s.scope,
        keys: &s.keys,
        macos_keys: &s.macos_keys,
        desc: &s.desc,
    }
}

fn pretty(value: &impl Serialize) -> Result<String, GenError> {
    serde_json::to_string_pretty(value).map_err(|source| GenError::Json {
        path: REGISTRY_TS_PATH.into(),
        source,
    })
}

const TYPES_TS: &str = "export type Cardinality = \"one\" | \"many\";
export type Placement = \"palette\" | \"more\" | \"row\" | \"context-menu\";
export type OpenValue = \"id\" | \"label\" | \"label-lower\";

export type ActionEffect =
  | {
      readonly kind: \"navigate\";
      readonly route: string;
      readonly params: Readonly<Record<string, string>>;
      readonly query: string | null;
      readonly keep: readonly (\"range\" | \"filter\")[];
    }
  | {
      readonly kind: \"filter\";
      readonly op: \"add\" | \"exclude\" | \"only\" | \"group\" | \"narrow_time\";
      readonly field: string;
      readonly value: string | null;
    }
  | { readonly kind: \"rpc\"; readonly method: string; readonly values: Readonly<Record<string, string>> }
  | { readonly kind: \"flow\"; readonly flow: string }
  | { readonly kind: \"client\"; readonly verb: ClientVerb };

export interface ActionDef {
  readonly id: string;
  readonly title: MessageKey;
  readonly keywords: MessageKey | null;
  readonly icon: string;
  readonly area: \"console\" | \"operator\";
  readonly subject: { readonly kind: EntityKind; readonly cardinality: Cardinality } | null;
  readonly when: {
    readonly routes: readonly string[];
    readonly scopes: readonly string[];
    readonly state: { readonly field: string; readonly enum: string; readonly values: readonly string[] } | null;
  };
  readonly params: readonly { readonly name: string; readonly type: string }[];
  readonly effect: ActionEffect;
  readonly inverse: string | null;
  readonly placements: readonly Placement[];
  readonly disclosure: \"structural\" | \"identifier\" | \"content\";
  /** What the action needs and records, taken from its method or target route. */
  readonly permission: string;
  readonly requires: string;
  readonly scopes: readonly string[];
  readonly confirm: \"none\" | \"consequence\" | \"typed\" | \"propose\" | \"quorum\";
  readonly audit: string;
  readonly route: string | null;
  readonly generated: boolean;
}

export interface EntityDef {
  readonly kind: EntityKind;
  readonly idPrefix: string | null;
  readonly resourcePattern: string;
  readonly icon: string;
  readonly noun: MessageKey;
  readonly titleField: string;
  readonly titleClass: \"structural\" | \"identifier\" | \"content\";
  readonly subtitle: MessageKey;
  readonly detailRoute: string;
  /** The page the console shell opens the object on, and which search value carries it. */
  readonly open: { readonly route: ConsoleRouteId; readonly param: string; readonly value: OpenValue } | null;
  readonly search: boolean;
  readonly requires: string;
  readonly identitySensitive: boolean;
  readonly defaultActions: readonly string[];
}

export interface ShortcutDef {
  readonly action: ActionId;
  readonly scope: string;
  readonly keys: string;
  readonly macosKeys: string;
  readonly desc: MessageKey;
}

";

const FUNCTIONS_TS: &str = "
/** The kind a pasted id belongs to, by its registered prefix; null when none matches. */
export function entityKindForId(id: string): EntityKind | null {
  const prefix = id.slice(0, id.indexOf(\"_\") + 1);
  return prefix === \"\" ? null : (ENTITY_ID_PREFIXES[prefix] ?? null);
}

/** Where the console shell opens an object: a page route and the search it carries. */
export function entityOpenTarget(
  kind: EntityKind,
  id: string,
  label: string,
): { readonly route: ConsoleRouteId; readonly search: Readonly<Record<string, string>> } | null {
  const open = ENTITIES[kind].open;
  if (open === null) return null;
  const { route, param, value } = open;
  const carried = value === \"id\" ? id : value === \"label\" ? label : label.toLowerCase();
  return { route, search: { [param]: carried } };
}
";

fn union(out: &mut String, name: &str, values: impl Iterator<Item = String>) {
    let _ = write!(out, "export type {name} =");
    let mut any = false;
    for v in values {
        any = true;
        let _ = write!(out, "\n  | {}", crate::emit_web::ts_str(&v));
    }
    if !any {
        out.push_str(" never");
    }
    out.push_str(";\n\n");
}

pub fn render_registry_ts(bundle: &InterfaceBundle) -> Result<String, GenError> {
    let reg = &bundle.actions;
    let mut out = generated_header(
        bundle,
        "contracts/interface/actions.toml, entities.toml and shortcuts.toml",
    );
    out.push_str("import type { MessageKey } from \"./generated\";\nimport type { ConsoleRouteId } from \"./routes.generated\";\n\n");
    union(
        &mut out,
        "ActionId",
        reg.actions.iter().map(|a| a.spec.id.clone()),
    );
    union(
        &mut out,
        "EntityKind",
        reg.entities.iter().map(|e| e.kind.clone()),
    );
    union(
        &mut out,
        "ClientVerb",
        crate::action_model::ClientVerb::ALL
            .iter()
            .map(|v| v.as_str().to_owned()),
    );
    out.push_str(TYPES_TS);

    let view = registry_view(reg);
    let actions: BTreeMap<&str, &ActionView<'_>> = view.actions.iter().map(|a| (a.id, a)).collect();
    let entities: BTreeMap<&str, &EntityView<'_>> =
        view.entities.iter().map(|e| (e.kind, e)).collect();
    let _ = writeln!(
        out,
        "export const ACTIONS = {} as const satisfies Readonly<Record<ActionId, ActionDef>>;\n",
        pretty(&actions)?
    );
    let _ = writeln!(
        out,
        "export const ENTITIES = {} as const satisfies Readonly<Record<EntityKind, EntityDef>>;\n",
        pretty(&entities)?
    );
    let prefixes: BTreeMap<&str, &str> = reg
        .entities
        .iter()
        .filter_map(|e| e.id_prefix.as_deref().map(|p| (p, e.kind.as_str())))
        .collect();
    let _ = writeln!(
        out,
        "export const ENTITY_ID_PREFIXES: Readonly<Record<string, EntityKind>> = {};\n",
        pretty(&prefixes)?
    );
    let shortcuts: Vec<ShortcutView<'_>> = bundle.shortcuts.iter().map(shortcut_view).collect();
    let _ = writeln!(
        out,
        "export const SHORTCUTS = {} as const satisfies readonly ShortcutDef[];",
        pretty(&shortcuts)?
    );
    out.push_str(FUNCTIONS_TS);
    Ok(out)
}
