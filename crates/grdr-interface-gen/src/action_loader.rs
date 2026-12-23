// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Reads `actions.toml` and `entities.toml` into [`ActionSources`]. Shape errors are reported
//! here, cross-row rules by [`crate::action_validate`].

use std::collections::BTreeMap;

use crate::action_model::{
    ACTIONS_FILE, ACTIONS_SCHEMA, ActionSources, ActionSpec, Cardinality, ClientVerb, Disclosure,
    ENTITIES_FILE, ENTITIES_SCHEMA, Effect, EntitySpec, FilterOp, FlowSpec, KeepKey, OpenSpec,
    OpenValue, ParamSpec, ParamType, Placement, StateMatch, SubjectSpec, WhenSpec,
};
use crate::loader_extra::{opt_str, opt_str_array, opt_table_array, req_str};
use crate::model::GenError;
use crate::toml_doc::{TomlValue, parse_toml_table};

type Table = BTreeMap<String, TomlValue>;

const WHEN_KEYS: [&str; 3] = ["routes", "scopes", "state"];

pub fn parse_action_sources(
    actions_text: &str,
    entities_text: &str,
) -> Result<ActionSources, GenError> {
    let actions_doc = parse_doc(actions_text, ACTIONS_FILE, ACTIONS_SCHEMA)?;
    let entities_doc = parse_doc(entities_text, ENTITIES_FILE, ENTITIES_SCHEMA)?;
    Ok(ActionSources {
        actions: opt_table_array(&actions_doc, "action")
            .into_iter()
            .map(parse_action)
            .collect::<Result<_, _>>()?,
        flows: opt_table_array(&actions_doc, "flow")
            .into_iter()
            .map(parse_flow)
            .collect::<Result<_, _>>()?,
        entities: opt_table_array(&entities_doc, "entity")
            .into_iter()
            .map(parse_entity)
            .collect::<Result<_, _>>()?,
    })
}

fn parse_doc(text: &str, file: &str, schema: &str) -> Result<Table, GenError> {
    let doc = parse_toml_table(text).map_err(|source| GenError::Toml {
        path: file.into(),
        source,
    })?;
    match doc.get("schema").and_then(TomlValue::as_str) {
        Some(found) if found == schema => Ok(doc),
        found => Err(invalid(
            file,
            format!("schema is {found:?}: set `schema = \"{schema}\"` at the top of the file"),
        )),
    }
}

fn invalid(file: &str, detail: String) -> GenError {
    GenError::Validation {
        file: file.to_owned(),
        detail,
    }
}

fn word<T>(
    file: &str,
    what: &str,
    raw: &str,
    parse: fn(&str) -> Option<T>,
    words: String,
) -> Result<T, GenError> {
    parse(raw).ok_or_else(|| invalid(file, format!("{what} '{raw}' is not one of: {words}")))
}

fn parse_action(t: &Table) -> Result<ActionSpec, GenError> {
    let id = req_str(t, "id", ACTIONS_FILE)?;
    let row = |detail: &str| invalid(ACTIONS_FILE, format!("action '{id}': {detail}"));
    let placements = opt_str_array(t, "placements")
        .iter()
        .map(|raw| {
            word(
                ACTIONS_FILE,
                &format!("action '{id}' placement"),
                raw,
                Placement::parse,
                Placement::words(),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let params = match t.get("params") {
        Some(TomlValue::Array(items)) => items
            .iter()
            .map(|item| parse_param(&id, item))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(row("params must be a list of { name, type } tables")),
        None => Vec::new(),
    };
    let disclosure = match opt_str(t, "disclosure") {
        Some(raw) => word(
            ACTIONS_FILE,
            &format!("action '{id}' disclosure"),
            &raw,
            Disclosure::parse,
            Disclosure::words(),
        )?,
        None => Disclosure::Structural,
    };
    let effect_table = t
        .get("effect")
        .and_then(TomlValue::as_table)
        .ok_or_else(|| row("missing effect = { kind = ... }"))?;
    Ok(ActionSpec {
        title: req_str(t, "title", ACTIONS_FILE)?,
        keywords: opt_str(t, "keywords").unwrap_or_default(),
        icon: req_str(t, "icon", ACTIONS_FILE)?,
        area: req_str(t, "area", ACTIONS_FILE)?,
        subject: parse_subject(&id, t)?,
        when: parse_when(&id, t)?,
        params,
        effect: parse_effect(&id, effect_table)?,
        inverse: opt_str(t, "inverse"),
        placements,
        disclosure,
        id,
    })
}

fn parse_subject(id: &str, t: &Table) -> Result<Option<SubjectSpec>, GenError> {
    let Some(value) = t.get("subject") else {
        return Ok(None);
    };
    let table = value.as_table().ok_or_else(|| {
        invalid(
            ACTIONS_FILE,
            format!("action '{id}': subject must be {{ kind, cardinality }}"),
        )
    })?;
    let cardinality = match opt_str(table, "cardinality") {
        Some(raw) => word(
            ACTIONS_FILE,
            &format!("action '{id}' cardinality"),
            &raw,
            Cardinality::parse,
            "one, many".to_owned(),
        )?,
        None => Cardinality::One,
    };
    Ok(Some(SubjectSpec {
        kind: req_str(table, "kind", ACTIONS_FILE)?,
        cardinality,
    }))
}

fn parse_when(id: &str, t: &Table) -> Result<WhenSpec, GenError> {
    let Some(value) = t.get("when") else {
        return Ok(WhenSpec::default());
    };
    let table = value.as_table().ok_or_else(|| {
        invalid(
            ACTIONS_FILE,
            format!("action '{id}': when must be an inline table"),
        )
    })?;
    reject_unknown(id, "when", table, &WHEN_KEYS)?;
    let state = match table.get("state") {
        Some(TomlValue::Table(s)) => Some(StateMatch {
            field: req_str(s, "field", ACTIONS_FILE)?,
            enum_name: req_str(s, "enum", ACTIONS_FILE)?,
            values: opt_str_array(s, "values"),
        }),
        Some(_) => {
            return Err(invalid(
                ACTIONS_FILE,
                format!("action '{id}': when.state must be {{ field, enum, values }}"),
            ));
        }
        None => None,
    };
    Ok(WhenSpec {
        routes: opt_str_array(table, "routes"),
        scopes: opt_str_array(table, "scopes"),
        state,
    })
}

fn reject_unknown(id: &str, what: &str, table: &Table, allowed: &[&str]) -> Result<(), GenError> {
    match table.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(key) => Err(invalid(
            ACTIONS_FILE,
            format!(
                "action '{id}': {what} has unknown key '{key}': the matchers are a closed set ({})",
                allowed.join(", ")
            ),
        )),
        None => Ok(()),
    }
}

fn parse_param(id: &str, item: &TomlValue) -> Result<ParamSpec, GenError> {
    let table = item.as_table().ok_or_else(|| {
        invalid(
            ACTIONS_FILE,
            format!("action '{id}': each param is {{ name, type }}"),
        )
    })?;
    let raw = req_str(table, "type", ACTIONS_FILE)?;
    let ty = ParamType::parse(&raw).ok_or_else(|| {
        invalid(
            ACTIONS_FILE,
            format!(
                "action '{id}': param type '{raw}' is not pick:<kind>, enum:<Enum>, duration or text:<token>"
            ),
        )
    })?;
    Ok(ParamSpec {
        name: req_str(table, "name", ACTIONS_FILE)?,
        ty,
    })
}

fn string_map(
    id: &str,
    what: &str,
    t: &Table,
    key: &str,
) -> Result<BTreeMap<String, String>, GenError> {
    match t.get(key) {
        Some(TomlValue::Table(map)) => map
            .iter()
            .map(|(k, v)| {
                v.as_str()
                    .map(|s| (k.clone(), s.to_owned()))
                    .ok_or_else(|| {
                        invalid(
                            ACTIONS_FILE,
                            format!("action '{id}': {what}.{k} must be a string"),
                        )
                    })
            })
            .collect(),
        Some(_) => Err(invalid(
            ACTIONS_FILE,
            format!("action '{id}': {what} must be a table of strings"),
        )),
        None => Ok(BTreeMap::new()),
    }
}

fn parse_effect(id: &str, t: &Table) -> Result<Effect, GenError> {
    let kind = req_str(t, "kind", ACTIONS_FILE)?;
    let missing = |key: &str| {
        invalid(
            ACTIONS_FILE,
            format!("action '{id}': {kind} effect needs {key}"),
        )
    };
    let allowed: &[&str] = match kind.as_str() {
        "navigate" => &["kind", "route", "params", "query", "keep"],
        "filter" => &["kind", "op", "field", "value"],
        "rpc" => &["kind", "method", "values"],
        "flow" => &["kind", "flow"],
        "client" => &["kind", "verb"],
        other => {
            return Err(invalid(
                ACTIONS_FILE,
                format!(
                    "action '{id}': effect kind '{other}' is not one of navigate, filter, rpc, flow, client"
                ),
            ));
        }
    };
    if let Some(stray) = t.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(invalid(
            ACTIONS_FILE,
            format!(
                "action '{id}': a {kind} effect does not take '{stray}': use {}",
                allowed.join(", ")
            ),
        ));
    }
    match kind.as_str() {
        "navigate" => Ok(Effect::Navigate {
            route: opt_str(t, "route").ok_or_else(|| missing("route"))?,
            params: string_map(id, "effect.params", t, "params")?,
            query: opt_str(t, "query"),
            keep: opt_str_array(t, "keep")
                .iter()
                .map(|raw| {
                    word(
                        ACTIONS_FILE,
                        &format!("action '{id}' keep"),
                        raw,
                        KeepKey::parse,
                        KeepKey::words(),
                    )
                })
                .collect::<Result<_, _>>()?,
        }),
        "filter" => {
            let raw = opt_str(t, "op").ok_or_else(|| missing("op"))?;
            Ok(Effect::Filter {
                op: word(
                    ACTIONS_FILE,
                    &format!("action '{id}' filter op"),
                    &raw,
                    FilterOp::parse,
                    FilterOp::words(),
                )?,
                field: opt_str(t, "field").ok_or_else(|| missing("field"))?,
                value: opt_str(t, "value"),
            })
        }
        "rpc" => Ok(Effect::Rpc {
            method: opt_str(t, "method").ok_or_else(|| missing("method"))?,
            values: string_map(id, "effect.values", t, "values")?,
        }),
        "flow" => Ok(Effect::Flow {
            flow: opt_str(t, "flow").ok_or_else(|| missing("flow"))?,
        }),
        _ => {
            let raw = opt_str(t, "verb").ok_or_else(|| missing("verb"))?;
            Ok(Effect::Client(word(
                ACTIONS_FILE,
                &format!("action '{id}' client verb"),
                &raw,
                ClientVerb::parse,
                ClientVerb::words(),
            )?))
        }
    }
}

fn parse_flow(t: &Table) -> Result<FlowSpec, GenError> {
    Ok(FlowSpec {
        id: req_str(t, "id", ACTIONS_FILE)?,
        route: opt_str(t, "route"),
        pattern: opt_str(t, "pattern"),
        method: req_str(t, "method", ACTIONS_FILE)?,
    })
}

fn parse_entity(t: &Table) -> Result<EntitySpec, GenError> {
    let kind = req_str(t, "kind", ENTITIES_FILE)?;
    let title_class = match opt_str(t, "title_class") {
        Some(raw) => word(
            ENTITIES_FILE,
            &format!("entity '{kind}' title_class"),
            &raw,
            Disclosure::parse,
            Disclosure::words(),
        )?,
        None => Disclosure::Structural,
    };
    let open = t
        .get("open")
        .and_then(TomlValue::as_table)
        .map(|table| parse_open(&kind, table))
        .transpose()?;
    Ok(EntitySpec {
        id_prefix: opt_str(t, "id_prefix"),
        resource_pattern: req_str(t, "resource_pattern", ENTITIES_FILE)?,
        icon: req_str(t, "icon", ENTITIES_FILE)?,
        noun: req_str(t, "noun", ENTITIES_FILE)?,
        title_field: req_str(t, "title_field", ENTITIES_FILE)?,
        title_class,
        subtitle: req_str(t, "subtitle", ENTITIES_FILE)?,
        detail_route: req_str(t, "detail_route", ENTITIES_FILE)?,
        open,
        search: t
            .get("search")
            .and_then(TomlValue::as_bool)
            .unwrap_or(false),
        requires: String::new(),
        identity_sensitive: t
            .get("identity_sensitive")
            .and_then(TomlValue::as_bool)
            .unwrap_or(false),
        default_actions: opt_str_array(t, "default_actions"),
        kind,
    })
}

fn parse_open(kind: &str, table: &Table) -> Result<OpenSpec, GenError> {
    let value = word(
        ENTITIES_FILE,
        &format!("entity '{kind}' open.value"),
        &req_str(table, "value", ENTITIES_FILE)?,
        OpenValue::parse,
        OpenValue::words(),
    )?;
    Ok(OpenSpec {
        route: req_str(table, "route", ENTITIES_FILE)?,
        param: req_str(table, "param", ENTITIES_FILE)?,
        value,
    })
}
