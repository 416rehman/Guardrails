// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use grdr_model::{AssuranceLevel, TamperGrade};
use serde::{Deserialize, Serialize};

use crate::canary::HookHealthState;
use crate::catalogue::{AgentCatalogue, AgentManifest};
use crate::install::embedded_catalogue;
use crate::install_entries::HookTimeoutRounding;
use crate::user_hook_paths::{UserHookEnvOverrides, UserHookPaths};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HookTargetKind(Cow<'static, str>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallOutcome {
    Applied,
    AlreadyInstalled,
    DryRunPreview,
    Unchanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookInstallState {
    Effective,
    Outdated,
    NotConfigured,
    NoHookFormat,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookStatusReport {
    pub agent: String,
    pub state: HookInstallState,
    pub health: HookHealthState,
    pub installed: bool,
    pub config_path: PathBuf,
    pub assurance_level: AssuranceLevel,
    pub tamper: TamperGrade,
    #[serde(default)]
    pub stale_matcher: bool,
    #[serde(default)]
    pub outdated_events: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookInstallReport {
    pub agent: String,
    pub config_path: PathBuf,
    pub journal_path: PathBuf,
    pub outcome: InstallOutcome,
    pub health: HookHealthState,
    pub preview_json: String,
    pub timeout_rounding: Option<HookTimeoutRounding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookDryRunDiff {
    pub agent: String,
    pub config_path: PathBuf,
    pub before_content: String,
    pub after_content: String,
    pub added_events: Vec<String>,
    pub changed: bool,
    pub timeout_rounding: Option<HookTimeoutRounding>,
}

impl HookTargetKind {
    #[allow(
        non_upper_case_globals,
        reason = "preserves API compatibility for existing HookTargetKind::ClaudeCode callers while P14 manifests drive targets dynamically"
    )]
    pub const ClaudeCode: Self = Self(Cow::Borrowed("claude-code"));

    #[allow(
        non_upper_case_globals,
        reason = "preserves API compatibility for existing HookTargetKind::Cursor callers"
    )]
    pub const Cursor: Self = Self(Cow::Borrowed("cursor"));

    #[allow(
        non_upper_case_globals,
        reason = "preserves API compatibility for existing HookTargetKind::Gemini callers"
    )]
    pub const Gemini: Self = Self(Cow::Borrowed("gemini-cli"));

    pub fn from_name(raw: &str) -> Result<Self, String> {
        let cat = embedded_catalogue()?;
        Self::from_name_with_catalogue(raw, cat)
    }

    pub fn from_name_with_catalogue(raw: &str, catalogue: &AgentCatalogue) -> Result<Self, String> {
        let normalized = raw.trim().replace('_', "-");
        if let Some(manifest) = catalogue.resolve(&normalized) {
            if manifest.hook.supported {
                return Ok(Self(Cow::Owned(manifest.id.clone())));
            }
            return Err(format!(
                "GRDR-AGENTS-0001: agent `{}` uses adapter `{}` and has no native hook config target",
                manifest.id, manifest.adapter
            ));
        }
        Err(format!(
            "GRDR-AGENTS-0001: unsupported hook install target `{raw}`"
        ))
    }

    #[must_use]
    pub fn from_manifest(manifest: &AgentManifest) -> Self {
        Self(Cow::Owned(manifest.id.clone()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_ref()
    }

    #[must_use]
    pub fn config_path(&self, home_dir: &Path) -> PathBuf {
        if let Ok(cat) = embedded_catalogue()
            && let Some(manifest) = cat.resolve(self.as_str())
            && let Ok(paths) = UserHookPaths::resolve(manifest, &UserHookEnvOverrides::none())
            && let Ok(path) = paths.config(home_dir)
        {
            return path;
        }
        let slug: String = self
            .as_str()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        let safe_slug = if slug.is_empty() { "agent" } else { &slug };
        home_dir.join(format!(".{safe_slug}/hooks.json"))
    }

    #[must_use]
    pub fn journal_path(&self, state_dir: &Path) -> PathBuf {
        let slug: String = self
            .as_str()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        let safe_slug = if slug.is_empty() { "agent" } else { &slug };
        state_dir.join(format!("hook-backup-{safe_slug}.json"))
    }
}
