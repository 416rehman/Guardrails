// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The Activity Lens and Focus (docs/design/27 section 14.1): what a person is looking at, as
//! one value the server, the desktop and the browser share and a link carries.

use grdr_model::activity::{FieldUse, check_field_use};
use serde::{Deserialize, Serialize};

use crate::lens_error::LensError;
use crate::lens_filter::canonical_filter;
use crate::lens_range::{Compare, Window};
use crate::lens_rules::LensRules;

/// The population an Activity view reads: this device, an organisation or a provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Scope {
    Local,
    Organisation { id: String },
    Provider { id: String },
}

/// The population: scope, time range, filter, grouping and comparison baseline. Every pane at
/// every level reads the same Lens. A Lens built through this module is canonical: the filter
/// is in its canonical text and the group holds distinct, registered fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lens {
    pub scope: Scope,
    pub window: Window,
    /// Canonical AIP-160, or empty for no filter.
    pub filter: String,
    pub group: Vec<String>,
    pub compare: Option<Compare>,
}

/// The selection inside the population: a session, a turn of it and an event. Zooming in sets
/// Focus and zooming out clears the innermost part; the Lens survives both.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Focus {
    pub session: Option<String>,
    pub turn: Option<u32>,
    pub event: Option<String>,
}

/// One Activity link: the Lens, the Focus and the view keys that travel with them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityLocation {
    pub lens: Lens,
    pub focus: Focus,
    /// The inspector's tab.
    pub detail: Option<String>,
    /// Hide events that do not match the Lens inside a session.
    pub only: bool,
    /// The saved view this state came from.
    pub saved_view: Option<String>,
}

impl Scope {
    /// The path prefix of this scope, which is also its place in a cache key.
    #[must_use]
    pub fn key(&self) -> String {
        match self {
            Self::Local => "l".to_owned(),
            Self::Organisation { id } => format!("o/{id}"),
            Self::Provider { id } => format!("p/{id}"),
        }
    }
}

/// What an identifier such as `ses_8f2` looks like: letters, digits and `_ . : -`, starting
/// with a letter or digit.
pub(crate) const ID_PATTERN: &str = "^[A-Za-z0-9][A-Za-z0-9_.:-]*$";

/// True when `raw` matches [`ID_PATTERN`] and fits within `max_bytes`.
pub(crate) fn is_id(raw: &str, max_bytes: usize) -> bool {
    if raw.len() > max_bytes {
        return false;
    }
    let mut chars = raw.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
}

impl Lens {
    /// The Lens a person lands on with nothing chosen: the scope's default range and no filter.
    #[must_use]
    pub fn new(scope: Scope, rules: &LensRules) -> Self {
        Self {
            window: rules.default_window(&scope),
            scope,
            filter: String::new(),
            group: Vec::new(),
            compare: None,
        }
    }

    /// The same Lens with every part checked and written canonically. Fails when a part is
    /// invalid; never changes what the Lens selects.
    pub fn canonicalise(&self, rules: &LensRules) -> Result<Self, LensError> {
        let scope = match &self.scope {
            Scope::Local => Scope::Local,
            Scope::Organisation { id } if is_id(id, rules.max_id_bytes) => {
                Scope::Organisation { id: id.clone() }
            }
            Scope::Organisation { id } => return Err(LensError::value("organisation", id)),
            Scope::Provider { id } if is_id(id, rules.max_id_bytes) => {
                Scope::Provider { id: id.clone() }
            }
            Scope::Provider { id } => return Err(LensError::value("provider", id)),
        };
        Ok(Self {
            scope,
            window: Window::parse(&self.window.param(rules), rules)?,
            filter: canonical_filter(&self.filter, rules)?,
            group: canonical_group(&self.group, rules)?,
            compare: match &self.compare {
                Some(compare) => Some(Compare::parse(&compare.param(), rules)?),
                None => None,
            },
        })
    }
}

impl Focus {
    /// The Focus with ids checked. A turn means nothing without its session, so it is dropped.
    pub fn canonicalise(&self, rules: &LensRules) -> Result<Self, LensError> {
        let session = checked_id(
            "session",
            self.session.as_deref(),
            &rules.session_prefix,
            rules.max_id_bytes,
        )?;
        let event = checked_id(
            "selected",
            self.event.as_deref(),
            &rules.event_prefix,
            rules.max_id_bytes,
        )?;
        let turn = self.turn.filter(|turn| *turn > 0 && session.is_some());
        Ok(Self {
            session,
            turn,
            event,
        })
    }
}

fn checked_id(
    key: &str,
    raw: Option<&str>,
    prefix: &str,
    max_bytes: usize,
) -> Result<Option<String>, LensError> {
    match raw {
        None => Ok(None),
        Some(id) if is_id(id, max_bytes) && id.starts_with(prefix) => Ok(Some(id.to_owned())),
        Some(id) => Err(LensError::value(key, id)),
    }
}

/// Distinct group fields in the order given, each one the registry lets a read group by.
pub(crate) fn canonical_group(
    fields: &[String],
    rules: &LensRules,
) -> Result<Vec<String>, LensError> {
    let mut out: Vec<String> = Vec::with_capacity(fields.len());
    for field in fields {
        let field = field.trim();
        check_field_use(field, FieldUse::GroupBy).map_err(|_| LensError::value("group", field))?;
        if !out.iter().any(|f| f == field) {
            out.push(field.to_owned());
        }
    }
    if out.len() > rules.group_by_max {
        return Err(LensError::value("group", &out.join(",")));
    }
    Ok(out)
}
