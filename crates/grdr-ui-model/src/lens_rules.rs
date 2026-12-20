// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::OnceLock;

use grdr_model::activity::{filter_specs, registry};
use grdr_model::aip_filter::FilterFieldSpec;
use grdr_schema::limits::{FilterLimits, embedded_limits};
use serde::Deserialize;

use crate::lens::Scope;
use crate::lens_error::LensError;
use crate::lens_range::{Window, relative_seconds};

const GRAMMAR_TOML: &str = include_str!("../../../contracts/interface/lens.toml");
const GRAMMAR_SCHEMA: u32 = 1;

static RULES: OnceLock<Result<LensRules, LensError>> = OnceLock::new();

#[derive(Deserialize)]
struct Grammar {
    schema: u32,
    presets: Vec<String>,
    suggest_edit_share: usize,
    id_prefix: IdPrefix,
    default_range: DefaultRange,
}

#[derive(Deserialize)]
struct IdPrefix {
    session: String,
    event: String,
}

#[derive(Deserialize)]
struct DefaultRange {
    local: String,
    organisation: String,
    provider: String,
}

/// A relative window that keeps its own spelling, such as `24h`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Preset {
    pub label: String,
    pub seconds: u64,
}

/// Everything a Lens is checked against: the filterable fields of the Activity registry, the
/// operator's bounds from `contracts/limits.toml` and the grammar in `interface/lens.toml`.
#[derive(Debug)]
pub struct LensRules {
    pub(crate) specs: Vec<FilterFieldSpec>,
    pub(crate) filter_limits: FilterLimits,
    pub(crate) retention_secs: u64,
    pub(crate) group_by_max: usize,
    pub(crate) max_id_bytes: usize,
    pub(crate) presets: Vec<Preset>,
    pub(crate) suggest_edit_share: usize,
    pub(crate) session_prefix: String,
    pub(crate) event_prefix: String,
    defaults: [(ScopeKind, Window); 3],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScopeKind {
    Local,
    Organisation,
    Provider,
}

impl LensRules {
    /// The rules every surface shares, read once from the embedded sources.
    pub fn embedded() -> Result<&'static Self, LensError> {
        RULES.get_or_init(build).as_ref().map_err(Clone::clone)
    }

    /// The range a link leaves out for this scope.
    #[must_use]
    pub fn default_window(&self, scope: &Scope) -> Window {
        let kind = match scope {
            Scope::Local => ScopeKind::Local,
            Scope::Organisation { .. } => ScopeKind::Organisation,
            Scope::Provider { .. } => ScopeKind::Provider,
        };
        self.defaults
            .iter()
            .find(|(k, _)| *k == kind)
            .map_or(Window::Live, |(_, window)| *window)
    }

    /// The preset spellings, shortest first.
    #[must_use]
    pub fn preset_labels(&self) -> Vec<&str> {
        self.presets.iter().map(|p| p.label.as_str()).collect()
    }
}

fn unavailable(detail: impl Into<String>) -> LensError {
    LensError::Unavailable {
        detail: detail.into(),
    }
}

fn build() -> Result<LensRules, LensError> {
    let grammar: Grammar =
        toml::from_str(GRAMMAR_TOML).map_err(|e| unavailable(format!("lens.toml: {e}")))?;
    if grammar.schema != GRAMMAR_SCHEMA {
        return Err(unavailable("lens.toml: unsupported schema version"));
    }
    let limits = embedded_limits().map_err(|e| unavailable(format!("limits: {e}")))?;
    let reg = registry().map_err(|e| unavailable(format!("registry: {e:?}")))?;
    let mut presets = grammar
        .presets
        .iter()
        .map(|label| {
            relative_seconds(label)
                .filter(|s| *s > 0)
                .map(|seconds| Preset {
                    label: label.clone(),
                    seconds,
                })
                .ok_or_else(|| unavailable(format!("lens.toml: bad preset `{label}`")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    presets.sort_by_key(|p| p.seconds);
    let window = |raw: &str| {
        relative_seconds(raw)
            .map(|seconds| Window::Relative { seconds })
            .ok_or_else(|| unavailable(format!("lens.toml: bad default range `{raw}`")))
    };
    Ok(LensRules {
        specs: filter_specs(reg),
        filter_limits: limits.filter,
        retention_secs: limits.activity.retention_secs,
        group_by_max: usize::try_from(limits.activity.group_by_max).unwrap_or(usize::MAX),
        max_id_bytes: limits.server.detect.max_id_bytes,
        presets,
        suggest_edit_share: grammar.suggest_edit_share.max(1),
        session_prefix: grammar.id_prefix.session,
        event_prefix: grammar.id_prefix.event,
        defaults: [
            (ScopeKind::Local, window(&grammar.default_range.local)?),
            (
                ScopeKind::Organisation,
                window(&grammar.default_range.organisation)?,
            ),
            (
                ScopeKind::Provider,
                window(&grammar.default_range.provider)?,
            ),
        ],
    })
}
