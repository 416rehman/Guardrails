// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Emits `grdr-ui-model`'s action tables: `ActionId`, `EntityKind` and the static rows the
//! desktop app, the tray and the CLI read, matching the web registry (design/27 section 15.6).

use std::fmt::Write as _;

use crate::action_model::{
    ActionRegistry, Cardinality, ClientVerb, Disclosure, Effect, ResolvedAction,
};
use crate::emit_brand::generated_header;
use crate::emit_routes_ts::pascal;
use crate::emit_rust::rust_str;
use crate::model::{InterfaceBundle, ShortcutSpec};

pub const ACTIONS_RS_PATH: &str = "crates/grdr-ui-model/src/action_registry.rs";

const TYPES_RS: &str = "#![cfg_attr(rustfmt, rustfmt::skip)]

/// The part of the product an action belongs to; the two never cross (D-70).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Area {
    Console,
    Operator,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cardinality {
    One,
    Many,
}

/// How much of a person's data an action shows or sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Disclosure {
    Structural,
    Identifier,
    Content,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Placement {
    Palette,
    More,
    Row,
    ContextMenu,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeepKey {
    Range,
    Filter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FilterOp {
    Add,
    Exclude,
    Only,
    Group,
    NarrowTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Subject {
    pub kind: EntityKind,
    pub cardinality: Cardinality,
}

/// What running an action does; each kind is written once per renderer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    Navigate {
        route: &'static str,
        params: &'static [(&'static str, &'static str)],
        query: Option<&'static str>,
        keep: &'static [KeepKey],
    },
    Filter {
        op: FilterOp,
        field: &'static str,
        value: Option<&'static str>,
    },
    Rpc {
        method: &'static str,
        values: &'static [(&'static str, &'static str)],
    },
    Flow {
        flow: &'static str,
    },
    Client(ClientVerb),
}

/// One action. `permission`, `confirm`, `audit` and `requires` come from the method or route
/// the effect targets; a row never states them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionRow {
    pub id: ActionId,
    pub title: &'static str,
    pub keywords: Option<&'static str>,
    pub icon: &'static str,
    pub area: Area,
    pub subject: Option<Subject>,
    pub effect: Effect,
    pub inverse: Option<ActionId>,
    pub placements: &'static [Placement],
    pub disclosure: Disclosure,
    pub permission: &'static str,
    pub requires: &'static str,
    pub scopes: &'static [&'static str],
    pub confirm: &'static str,
    pub audit: &'static str,
    pub route: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntityRow {
    pub kind: EntityKind,
    pub id_prefix: Option<&'static str>,
    pub resource_pattern: &'static str,
    pub icon: &'static str,
    pub noun: &'static str,
    pub detail_route: &'static str,
    pub search: bool,
    pub requires: &'static str,
    pub identity_sensitive: bool,
    pub default_actions: &'static [ActionId],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortcutRow {
    pub action: ActionId,
    pub scope: &'static str,
    pub keys: &'static str,
    pub macos_keys: &'static str,
    pub desc: &'static str,
}

";

fn id_enum(out: &mut String, name: &str, doc: &str, ids: &[&str]) {
    let _ = writeln!(
        out,
        "/// {doc}\n#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]\npub enum {name} {{"
    );
    for id in ids {
        let _ = writeln!(out, "    {},", pascal(id));
    }
    let _ = writeln!(out, "}}\n\nimpl {name} {{");
    let _ = writeln!(out, "    pub const ALL: [Self; {}] = [", ids.len());
    for id in ids {
        let _ = writeln!(out, "        Self::{},", pascal(id));
    }
    out.push_str("    ];\n\n    #[must_use]\n    pub const fn as_id(self) -> &'static str {\n        match self {\n");
    for id in ids {
        let _ = writeln!(out, "            Self::{} => {},", pascal(id), rust_str(id));
    }
    out.push_str("        }\n    }\n\n    #[must_use]\n    pub fn from_id(raw: &str) -> Option<Self> {\n        match raw {\n");
    for id in ids {
        let _ = writeln!(
            out,
            "            {} => Some(Self::{}),",
            rust_str(id),
            pascal(id)
        );
    }
    out.push_str("            _ => None,\n        }\n    }\n}\n\n");
}

fn variant<T: Copy>(path: &str, value: T, name: fn(T) -> String) -> String {
    format!("{path}::{}", name(value))
}

fn cardinality(c: Cardinality) -> String {
    variant("Cardinality", c, |c| pascal(c.as_str()))
}

fn disclosure(d: Disclosure) -> String {
    variant("Disclosure", d, |d| pascal(d.as_str()))
}

fn pairs(map: &std::collections::BTreeMap<String, String>) -> String {
    let list: Vec<String> = map
        .iter()
        .map(|(k, v)| format!("({}, {})", rust_str(k), rust_str(v)))
        .collect();
    format!("&[{}]", list.join(", "))
}

fn effect(e: &Effect) -> String {
    match e {
        Effect::Navigate {
            route,
            params,
            query,
            keep,
        } => format!(
            "Effect::Navigate {{ route: {}, params: {}, query: {}, keep: &[{}] }}",
            rust_str(route),
            pairs(params),
            opt_str(query.as_deref()),
            keep.iter()
                .map(|k| format!("KeepKey::{}", pascal(k.as_str())))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Effect::Filter { op, field, value } => format!(
            "Effect::Filter {{ op: FilterOp::{}, field: {}, value: {} }}",
            pascal(op.as_str()),
            rust_str(field),
            opt_str(value.as_deref())
        ),
        Effect::Rpc { method, values } => format!(
            "Effect::Rpc {{ method: {}, values: {} }}",
            rust_str(method),
            pairs(values)
        ),
        Effect::Flow { flow } => format!("Effect::Flow {{ flow: {} }}", rust_str(flow)),
        Effect::Client(verb) => format!("Effect::Client(ClientVerb::{})", pascal(verb.as_str())),
    }
}

fn opt_str(value: Option<&str>) -> String {
    value.map_or_else(|| "None".to_owned(), |v| format!("Some({})", rust_str(v)))
}

fn str_slice(items: &[String]) -> String {
    format!(
        "&[{}]",
        items
            .iter()
            .map(|s| rust_str(s))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn action_row(a: &ResolvedAction) -> String {
    let s = &a.spec;
    let subject = s.subject.as_ref().map_or_else(
        || "None".to_owned(),
        |x| {
            format!(
                "Some(Subject {{ kind: EntityKind::{}, cardinality: {} }})",
                pascal(&x.kind),
                cardinality(x.cardinality)
            )
        },
    );
    let inverse = s.inverse.as_deref().map_or_else(
        || "None".to_owned(),
        |i| format!("Some(ActionId::{})", pascal(i)),
    );
    let placements: Vec<String> = s
        .placements
        .iter()
        .map(|p| format!("Placement::{}", pascal(p.as_str())))
        .collect();
    format!(
        "    ActionRow {{ id: ActionId::{}, title: {}, keywords: {}, icon: {}, area: Area::{}, subject: {}, effect: {}, inverse: {}, placements: &[{}], disclosure: {}, permission: {}, requires: {}, scopes: {}, confirm: {}, audit: {}, route: {} }},\n",
        pascal(&s.id),
        rust_str(&s.title),
        opt_str((!s.keywords.is_empty()).then_some(s.keywords.as_str())),
        rust_str(&s.icon),
        pascal(&s.area),
        subject,
        effect(&s.effect),
        inverse,
        placements.join(", "),
        disclosure(s.disclosure),
        rust_str(&a.derived.permission),
        rust_str(&a.derived.requires),
        str_slice(&a.derived.scopes),
        rust_str(&a.derived.confirm),
        rust_str(&a.derived.audit),
        opt_str(a.derived.route.as_deref()),
    )
}

fn entity_rows(out: &mut String, reg: &ActionRegistry) {
    let _ = writeln!(
        out,
        "pub static ENTITIES: [EntityRow; {}] = [",
        reg.entities.len()
    );
    for e in &reg.entities {
        let defaults: Vec<String> = e
            .default_actions
            .iter()
            .map(|id| format!("ActionId::{}", pascal(id)))
            .collect();
        let _ = writeln!(
            out,
            "    EntityRow {{ kind: EntityKind::{}, id_prefix: {}, resource_pattern: {}, icon: {}, noun: {}, detail_route: {}, search: {}, requires: {}, identity_sensitive: {}, default_actions: &[{}] }},",
            pascal(&e.kind),
            opt_str(e.id_prefix.as_deref()),
            rust_str(&e.resource_pattern),
            rust_str(&e.icon),
            rust_str(&e.noun),
            rust_str(&e.detail_route),
            e.search,
            rust_str(&e.requires),
            e.identity_sensitive,
            defaults.join(", ")
        );
    }
    out.push_str("];\n\n");
}

fn shortcut_rows(out: &mut String, shortcuts: &[ShortcutSpec]) {
    let _ = writeln!(
        out,
        "pub static SHORTCUTS: [ShortcutRow; {}] = [",
        shortcuts.len()
    );
    for s in shortcuts {
        let _ = writeln!(
            out,
            "    ShortcutRow {{ action: ActionId::{}, scope: {}, keys: {}, macos_keys: {}, desc: {} }},",
            pascal(&s.action),
            rust_str(&s.scope),
            rust_str(&s.keys),
            rust_str(&s.macos_keys),
            rust_str(&s.desc)
        );
    }
    out.push_str("];\n");
}

fn closed_enum_rs<T: Copy>(
    out: &mut String,
    name: &str,
    doc: &str,
    all: &[T],
    word: fn(T) -> &'static str,
) {
    let _ = writeln!(
        out,
        "/// {doc}\n#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]\npub enum {name} {{"
    );
    for v in all {
        let _ = writeln!(out, "    {},", pascal(word(*v)));
    }
    out.push_str("}\n\n");
}

pub fn render_actions_rs(bundle: &InterfaceBundle) -> String {
    let reg = &bundle.actions;
    let mut out = generated_header(
        bundle,
        "contracts/interface/actions.toml, entities.toml and shortcuts.toml",
    );
    out.push_str(TYPES_RS);
    closed_enum_rs(
        &mut out,
        "ClientVerb",
        "Things the shell does by itself, with no server call.",
        ClientVerb::ALL,
        ClientVerb::as_str,
    );
    let ids: Vec<&str> = reg.actions.iter().map(|a| a.spec.id.as_str()).collect();
    id_enum(
        &mut out,
        "ActionId",
        "Every action of the registry: declared rows and generated `nav.*` and `open.*` rows.",
        &ids,
    );
    let kinds: Vec<&str> = reg.entities.iter().map(|e| e.kind.as_str()).collect();
    id_enum(
        &mut out,
        "EntityKind",
        "Every kind of object a person can open.",
        &kinds,
    );
    out.push_str("impl EntityKind {\n    /// The kind a pasted id belongs to, by its registered prefix.\n    #[must_use]\n    pub fn from_id_prefix(id: &str) -> Option<Self> {\n");
    out.push_str("        ENTITIES.iter().find(|e| e.id_prefix.is_some_and(|p| id.starts_with(p))).map(|e| e.kind)\n    }\n}\n\n");
    let _ = writeln!(
        out,
        "pub static ACTIONS: [ActionRow; {}] = [",
        reg.actions.len()
    );
    for a in &reg.actions {
        out.push_str(&action_row(a));
    }
    out.push_str("];\n\n");
    entity_rows(&mut out, reg);
    shortcut_rows(&mut out, &bundle.shortcuts);
    out
}
