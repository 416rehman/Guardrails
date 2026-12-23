// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The two closed vocabularies of a catalogue entry: what kind of product the agent is
//! (`docs/design/05` section 3) and which control points Guardrails can really reach it through.

use std::collections::BTreeMap;

use grdr_discover::yaml::YamlValue;
use grdr_model::CodedError;
use serde::{Deserialize, Serialize};

use crate::catalogue_parse::{cat_err, req_str};

/// What kind of product an agent is, as the console and the inventory group it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentKind {
    Cli,
    IdeExtension,
    Desktop,
    Browser,
    LocalRuntime,
    Cloud,
    Saas,
    LlmClient,
}

/// A way Guardrails can observe or control an agent. An entry lists only the routes proved for
/// that agent, so a hookless agent never claims `hook`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnforcementRoute {
    Hook,
    Plugin,
    Acp,
    McpBroker,
    Proxy,
    SandboxWrap,
    Sensor,
}

impl AgentKind {
    pub const ALL: [Self; 8] = [
        Self::Cli,
        Self::IdeExtension,
        Self::Desktop,
        Self::Browser,
        Self::LocalRuntime,
        Self::Cloud,
        Self::Saas,
        Self::LlmClient,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::IdeExtension => "ide-extension",
            Self::Desktop => "desktop",
            Self::Browser => "browser",
            Self::LocalRuntime => "local-runtime",
            Self::Cloud => "cloud",
            Self::Saas => "saas",
            Self::LlmClient => "llm-client",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == raw)
    }
}

impl EnforcementRoute {
    pub const ALL: [Self; 7] = [
        Self::Hook,
        Self::Plugin,
        Self::Acp,
        Self::McpBroker,
        Self::Proxy,
        Self::SandboxWrap,
        Self::Sensor,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hook => "hook",
            Self::Plugin => "plugin",
            Self::Acp => "acp",
            Self::McpBroker => "mcp-broker",
            Self::Proxy => "proxy",
            Self::SandboxWrap => "sandbox-wrap",
            Self::Sensor => "sensor",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|route| route.as_str() == raw)
    }
}

fn names<T>(all: &[T], name: impl Fn(&T) -> &'static str) -> String {
    all.iter().map(name).collect::<Vec<_>>().join(", ")
}

pub(crate) fn parse_kind(
    map: &BTreeMap<String, YamlValue>,
    id: &str,
) -> Result<AgentKind, CodedError> {
    let raw = req_str(map, "kind", "GRDR-AGENTS-0004")?;
    AgentKind::parse(&raw).ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!(
                "agent `{id}` names unknown kind `{raw}`; use one of {}",
                names(&AgentKind::ALL, |kind| kind.as_str())
            ),
        )
    })
}

/// The `enforcement_routes` list: non-empty, closed vocabulary, no repeats, and `hook` exactly
/// when the entry's hook is supported.
pub(crate) fn parse_enforcement_routes(
    map: &BTreeMap<String, YamlValue>,
    id: &str,
    hook_supported: bool,
) -> Result<Vec<EnforcementRoute>, CodedError> {
    let seq = map
        .get("enforcement_routes")
        .and_then(YamlValue::as_seq)
        .filter(|seq| !seq.is_empty())
        .ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` needs a non-empty `enforcement_routes` list"),
            )
        })?;
    let mut routes = Vec::with_capacity(seq.len());
    for item in seq {
        let raw = item.as_str().unwrap_or_default();
        let route = EnforcementRoute::parse(raw).ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!(
                    "agent `{id}` names unknown enforcement route `{raw}`; use one of {}",
                    names(&EnforcementRoute::ALL, |route| route.as_str())
                ),
            )
        })?;
        if routes.contains(&route) {
            return Err(cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` repeats enforcement route `{raw}`"),
            ));
        }
        routes.push(route);
    }
    let lists_hook = routes.contains(&EnforcementRoute::Hook);
    if lists_hook != hook_supported {
        let detail = if lists_hook {
            "lists the `hook` route but hook.supported is false"
        } else {
            "has a supported hook but does not list the `hook` route"
        };
        return Err(cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}` {detail}"),
        ));
    }
    Ok(routes)
}
