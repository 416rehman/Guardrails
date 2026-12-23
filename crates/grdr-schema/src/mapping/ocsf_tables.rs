// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The receipt, finding and audit part of an OCSF mapping file: the classes Guardrails writes,
//! which record goes to which class and activity, and the outcome ids a verdict carries.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

use super::error::{MappingError, invalid};

pub const LITERAL_PREFIX: &str = "literal:";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OcsfActivity {
    pub id: u32,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OcsfClass {
    pub class_uid: u32,
    pub class_name: String,
    pub category_uid: u32,
    pub category_name: String,
    pub activities: BTreeMap<String, OcsfActivity>,
    /// Where the class's own attributes come from: a dotted path in the event, bound to a named
    /// value of the record or to `literal:<json>`.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

/// Where one kind of record lands: a class, one of its activities and, for records that carry
/// their own state, the status id of that state.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OcsfRoute {
    pub class: String,
    pub activity: String,
    pub status_id: Option<u32>,
}

/// The security-control ids a verdict is written with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OcsfTables {
    #[serde(default)]
    pub classes: BTreeMap<String, OcsfClass>,
    #[serde(default)]
    pub routes: BTreeMap<String, OcsfRoute>,
    #[serde(default)]
    pub verdict_outcomes: BTreeMap<String, VerdictOutcome>,
    #[serde(default)]
    pub severity_names: BTreeMap<u32, String>,
}

impl OcsfTables {
    pub fn route(&self, key: &str) -> Result<ResolvedRoute<'_>, MappingError> {
        let route = self
            .routes
            .get(key)
            .ok_or_else(|| invalid(format!("no OCSF route for `{key}`")))?;
        self.resolve(key, route)
    }

    pub fn outcome(&self, key: &str) -> Result<VerdictOutcome, MappingError> {
        self.verdict_outcomes
            .get(key)
            .copied()
            .ok_or_else(|| invalid(format!("no verdict outcome for `{key}`")))
    }

    pub fn severity_name(&self, severity_id: u32) -> Result<&str, MappingError> {
        self.severity_names
            .get(&severity_id)
            .map(String::as_str)
            .ok_or_else(|| invalid(format!("no severity name for id {severity_id}")))
    }

    /// Fails when a route names a class or activity the tables do not define, or a class binds a
    /// literal that is not JSON.
    pub(super) fn check(&self) -> Result<(), MappingError> {
        for (key, route) in &self.routes {
            self.resolve(key, route)?;
        }
        for (class_key, class) in &self.classes {
            for (path, source) in &class.fields {
                if let Some(literal) = source.strip_prefix(LITERAL_PREFIX) {
                    serde_json::from_str::<Value>(literal).map_err(|err| {
                        invalid(format!(
                            "class `{class_key}` field `{path}` has invalid literal JSON: {err}"
                        ))
                    })?;
                }
            }
        }
        Ok(())
    }

    /// Fails when a class binds a source that is neither a literal nor a value the writer of the
    /// records offers. The writer owns the list of names, so it passes `is_known`.
    pub fn check_value_names(&self, is_known: impl Fn(&str) -> bool) -> Result<(), MappingError> {
        for (class_key, class) in &self.classes {
            for (path, source) in &class.fields {
                if !source.starts_with(LITERAL_PREFIX) && !is_known(source) {
                    return Err(invalid(format!(
                        "class `{class_key}` field `{path}` names unknown value `{source}`"
                    )));
                }
            }
        }
        Ok(())
    }

    fn resolve<'a>(
        &'a self,
        key: &str,
        route: &'a OcsfRoute,
    ) -> Result<ResolvedRoute<'a>, MappingError> {
        let class = self.classes.get(&route.class).ok_or_else(|| {
            invalid(format!(
                "route `{key}` names unknown class `{}`",
                route.class
            ))
        })?;
        let activity = class.activities.get(&route.activity).ok_or_else(|| {
            invalid(format!(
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
}
