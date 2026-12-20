// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The OCSF part of a mapping file: the classes Guardrails writes, which record goes to which
//! class and activity, and the outcome ids a verdict carries.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ExportError;
use crate::mapping_yaml::{Map, Node};
use crate::ocsf_facts::ValueName;

const LITERAL_PREFIX: &str = "literal:";

const SECTION_CLASSES: &str = "classes";
const SECTION_ROUTES: &str = "routes";
const SECTION_VERDICT_OUTCOMES: &str = "verdict_outcomes";
const SECTION_SEVERITY_NAMES: &str = "severity_names";
const SECTION_ACTIVITIES: &str = "activities";
const SECTION_FIELDS: &str = "fields";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcsfActivity {
    pub id: u32,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcsfClass {
    pub class_uid: u32,
    pub class_name: String,
    pub category_uid: u32,
    pub category_name: String,
    pub activities: BTreeMap<String, OcsfActivity>,
    /// Where the class's own attributes come from: a dotted path in the event, bound to a named
    /// value of the record or to `literal:<json>`.
    pub fields: BTreeMap<String, String>,
}

/// Where one kind of record lands: a class, one of its activities and, for records that carry
/// their own state, the status id of that state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcsfRoute {
    pub class: String,
    pub activity: String,
    pub status_id: Option<u32>,
}

/// The security-control ids a verdict is written with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictOutcome {
    pub action_id: u32,
    pub disposition_id: u32,
    pub status_id: u32,
}

/// A route with its class and activity resolved.
#[derive(Debug, Clone, Copy)]
pub struct ResolvedRoute<'a> {
    pub class: &'a OcsfClass,
    pub activity: &'a OcsfActivity,
    pub status_id: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcsfTables {
    pub classes: BTreeMap<String, OcsfClass>,
    pub routes: BTreeMap<String, OcsfRoute>,
    pub verdict_outcomes: BTreeMap<String, VerdictOutcome>,
    pub severity_names: BTreeMap<u32, String>,
}

impl OcsfTables {
    pub(crate) fn from_tree(root: &Map) -> Result<Self, ExportError> {
        let tables = Self {
            classes: section(root, SECTION_CLASSES, read_class)?,
            routes: section(root, SECTION_ROUTES, read_route)?,
            verdict_outcomes: section(root, SECTION_VERDICT_OUTCOMES, read_outcome)?,
            severity_names: section(root, SECTION_SEVERITY_NAMES, |_, node| {
                scalar_text(node, "severity name")
            })?
            .into_iter()
            .map(|(id, name)| id.parse().map(|id| (id, name)).map_err(|_| bad_id(&id)))
            .collect::<Result<_, _>>()?,
        };
        tables.check_routes()?;
        tables.check_field_bindings()?;
        Ok(tables)
    }

    pub fn route(&self, key: &str) -> Result<ResolvedRoute<'_>, ExportError> {
        let route = self
            .routes
            .get(key)
            .ok_or_else(|| mapping_error(format!("no OCSF route for `{key}`")))?;
        self.resolve(key, route)
    }

    pub fn outcome(&self, key: &str) -> Result<VerdictOutcome, ExportError> {
        self.verdict_outcomes
            .get(key)
            .copied()
            .ok_or_else(|| mapping_error(format!("no verdict outcome for `{key}`")))
    }

    pub fn severity_name(&self, severity_id: u32) -> Result<&str, ExportError> {
        self.severity_names
            .get(&severity_id)
            .map(String::as_str)
            .ok_or_else(|| mapping_error(format!("no severity name for id {severity_id}")))
    }

    fn resolve<'a>(
        &'a self,
        key: &str,
        route: &'a OcsfRoute,
    ) -> Result<ResolvedRoute<'a>, ExportError> {
        let class = self.classes.get(&route.class).ok_or_else(|| {
            mapping_error(format!(
                "route `{key}` names unknown class `{}`",
                route.class
            ))
        })?;
        let activity = class.activities.get(&route.activity).ok_or_else(|| {
            mapping_error(format!(
                "route `{key}` names unknown activity `{}` of `{}`",
                route.activity, route.class
            ))
        })?;
        Ok(ResolvedRoute {
            class,
            activity,
            status_id: route.status_id,
        })
    }

    fn check_routes(&self) -> Result<(), ExportError> {
        self.routes
            .iter()
            .try_for_each(|(key, route)| self.resolve(key, route).map(drop))
    }

    fn check_field_bindings(&self) -> Result<(), ExportError> {
        for (class_key, class) in &self.classes {
            for (path, source) in &class.fields {
                if let Some(literal) = source.strip_prefix(LITERAL_PREFIX) {
                    serde_json::from_str::<Value>(literal).map_err(|err| {
                        mapping_error(format!(
                            "class `{class_key}` field `{path}` has invalid literal JSON: {err}"
                        ))
                    })?;
                } else if ValueName::parse(source).is_none() {
                    return Err(mapping_error(format!(
                        "class `{class_key}` field `{path}` names unknown value `{source}`"
                    )));
                }
            }
        }
        Ok(())
    }
}

fn section<T>(
    root: &Map,
    name: &str,
    read: impl Fn(&str, &Node) -> Result<T, ExportError>,
) -> Result<BTreeMap<String, T>, ExportError> {
    let Some(node) = root.get(name) else {
        return Ok(BTreeMap::new());
    };
    let entries = node
        .as_map()
        .ok_or_else(|| mapping_error(format!("`{name}` must be a map")))?;
    entries
        .iter()
        .map(|(key, entry)| read(key, entry).map(|value| (key.clone(), value)))
        .collect()
}

fn read_class(key: &str, node: &Node) -> Result<OcsfClass, ExportError> {
    let fields = fields_of(node, key)?;
    let activities = section(fields, SECTION_ACTIVITIES, |name, activity| {
        let fields = fields_of(activity, name)?;
        Ok(OcsfActivity {
            id: number(fields, "id", name)?,
            name: text(fields, "name", name)?,
        })
    })?;
    Ok(OcsfClass {
        class_uid: number(fields, "class_uid", key)?,
        class_name: text(fields, "class_name", key)?,
        category_uid: number(fields, "category_uid", key)?,
        category_name: text(fields, "category_name", key)?,
        activities,
        fields: section(fields, SECTION_FIELDS, |path, source| {
            scalar_text(source, path)
        })?,
    })
}

fn read_route(key: &str, node: &Node) -> Result<OcsfRoute, ExportError> {
    let fields = fields_of(node, key)?;
    Ok(OcsfRoute {
        class: text(fields, "class", key)?,
        activity: text(fields, "activity", key)?,
        status_id: fields
            .get("status_id")
            .map(|_| number(fields, "status_id", key))
            .transpose()?,
    })
}

fn read_outcome(key: &str, node: &Node) -> Result<VerdictOutcome, ExportError> {
    let fields = fields_of(node, key)?;
    Ok(VerdictOutcome {
        action_id: number(fields, "action_id", key)?,
        disposition_id: number(fields, "disposition_id", key)?,
        status_id: number(fields, "status_id", key)?,
    })
}

fn fields_of<'a>(node: &'a Node, owner: &str) -> Result<&'a Map, ExportError> {
    node.as_map()
        .ok_or_else(|| mapping_error(format!("`{owner}` must be a map")))
}

fn scalar_text(node: &Node, what: &str) -> Result<String, ExportError> {
    node.as_scalar()
        .map(str::to_owned)
        .ok_or_else(|| mapping_error(format!("{what} must be a plain value")))
}

fn text(fields: &Map, name: &str, owner: &str) -> Result<String, ExportError> {
    fields
        .get(name)
        .and_then(Node::as_scalar)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| mapping_error(format!("`{owner}` needs `{name}`")))
}

fn number(fields: &Map, name: &str, owner: &str) -> Result<u32, ExportError> {
    text(fields, name, owner)?
        .parse()
        .map_err(|_| mapping_error(format!("`{owner}.{name}` must be a whole number")))
}

fn bad_id(raw: &str) -> ExportError {
    mapping_error(format!("severity id `{raw}` must be a whole number"))
}

pub(crate) fn mapping_error(message: String) -> ExportError {
    ExportError::Mapping(message)
}
