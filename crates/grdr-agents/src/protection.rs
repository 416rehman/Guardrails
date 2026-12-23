// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Whether Guardrails protects a discovered agent, read from the same hook check as
//! `grdr hook status`.

use std::path::Path;

use grdr_model::HookProtection;
use grdr_ports::LocalFsPort;

use crate::catalogue::{AgentCatalogue, AgentManifest};
use crate::hook_dialects::HookFormatState;
use crate::install::{HookInstallState, HookTargetKind, hook_status_with_catalogue};

/// The protection state of one catalogued agent. `hook_installed` answers when the hook check
/// cannot run, for example without a home directory.
pub(crate) fn protection_of(
    manifest: &AgentManifest,
    home: Option<&Path>,
    hook_command: &str,
    catalogue: &AgentCatalogue,
    fs: &dyn LocalFsPort,
    hook_installed: bool,
) -> HookProtection {
    if !matches!(HookFormatState::of(manifest), HookFormatState::Declared { .. }) {
        return HookProtection::NoHookFormat;
    }
    let report = home.and_then(|home| {
        hook_status_with_catalogue(
            &HookTargetKind::from_manifest(manifest),
            home,
            hook_command,
            catalogue,
            fs,
        )
        .ok()
    });
    report.map_or_else(
        || HookProtection::of_hook(hook_installed),
        |report| match report.state {
            HookInstallState::Effective => HookProtection::Protected,
            HookInstallState::Outdated => HookProtection::NeedsRepair,
            HookInstallState::NotConfigured => HookProtection::NotProtected,
            HookInstallState::NoHookFormat => HookProtection::NoHookFormat,
        },
    )
}
