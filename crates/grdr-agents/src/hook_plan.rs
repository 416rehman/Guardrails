// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Plans the hook installs and repairs the daemon applies, from the files it captured. The same
//! installer as `grdr hook install` runs against a recording filesystem, so the daemon never
//! parses an agent's configuration (`docs/design/05`).

use std::path::Path;

use grdr_model::hook_reconcile::{
    HookOutcome, HookPlanOutcome, HookReconcileRequest, HookReconcileResult, ManagedHookFile,
    PlannedOp, WritePlace,
};

use crate::catalogue::{AgentCatalogue, AgentManifest, HookInstallLayout};
use crate::hook_dialects::HookFormatState;
use crate::install::{HookTargetKind, InstallOutcome, install_hook_with_catalogue};
use crate::install_entries::{MergeOutcome, compute_hook_preview, validate_hook_command};
use crate::install_journal::state_dir_for_home;
use crate::planning_fs::PlanningFs;
use crate::snapshot_fs::HOME_ROOT;

const NO_HOME: &str = "the scan found no home directory";
const NOT_MANAGED: &str = "the catalogue declares no managed-settings route for this agent";

/// Plans every target's hook. A target the installer refuses is reported and does not stop the
/// others.
#[must_use]
pub fn plan_hook_reconcile(
    catalogue: &AgentCatalogue,
    request: &HookReconcileRequest,
    hook_command: &str,
) -> HookReconcileResult {
    let user_fs = PlanningFs::new(&request.snapshot);
    let mut result = HookReconcileResult::default();
    for target in &request.targets {
        let outcome = match (catalogue.resolve(&target.agent_id), &target.managed) {
            (None, _) => HookPlanOutcome::NotCatalogued,
            (Some(manifest), Some(file)) => plan_managed(
                manifest,
                file,
                hook_command,
                request.apply,
                &mut result.ops,
            ),
            (Some(manifest), None) => plan_user(
                catalogue,
                manifest,
                request,
                hook_command,
                &user_fs,
            ),
        };
        result.outcomes.push(HookOutcome {
            agent_id: target.agent_id.clone(),
            managed: target.managed.is_some(),
            outcome,
        });
    }
    result.ops.splice(0..0, user_fs.into_ops());
    result
}

fn refuse(reason: String) -> HookPlanOutcome {
    HookPlanOutcome::Refused { reason }
}

fn plan_user(
    catalogue: &AgentCatalogue,
    manifest: &AgentManifest,
    request: &HookReconcileRequest,
    hook_command: &str,
    fs: &PlanningFs,
) -> HookPlanOutcome {
    if !request.snapshot.has_home {
        return refuse(NO_HOME.to_owned());
    }
    let home = Path::new(HOME_ROOT);
    let installed = install_hook_with_catalogue(
        &HookTargetKind::from_manifest(manifest),
        home,
        &state_dir_for_home(home),
        hook_command,
        !request.apply,
        catalogue,
        fs,
    );
    match installed.map(|report| report.outcome) {
        Ok(InstallOutcome::Applied) => HookPlanOutcome::Applied,
        Ok(InstallOutcome::AlreadyInstalled | InstallOutcome::Unchanged) => {
            HookPlanOutcome::AlreadyInstalled
        }
        Ok(InstallOutcome::DryRunPreview) => HookPlanOutcome::WouldApply,
        Err(reason) => refuse(reason),
    }
}

fn plan_managed(
    manifest: &AgentManifest,
    file: &ManagedHookFile,
    hook_command: &str,
    apply: bool,
    ops: &mut Vec<PlannedOp>,
) -> HookPlanOutcome {
    if !manifest.hook.managed_settings || manifest.hook.install_layout != HookInstallLayout::JsonFile
    {
        return refuse(NOT_MANAGED.to_owned());
    }
    let prepared = validate_hook_command(hook_command)
        .and_then(|()| HookFormatState::require(manifest))
        .and_then(|()| {
            compute_hook_preview(
                manifest,
                file.existing.as_deref().filter(|raw| !raw.trim().is_empty()),
                Path::new(&file.path),
                hook_command,
            )
        });
    match prepared {
        Ok((MergeOutcome::AlreadyPresent, _, _)) => HookPlanOutcome::AlreadyInstalled,
        Ok((MergeOutcome::Added, _, _)) if !apply => HookPlanOutcome::WouldApply,
        Ok((MergeOutcome::Added, merged, _)) => {
            ops.push(PlannedOp::Write {
                place: WritePlace::Absolute {
                    path: file.path.clone(),
                },
                bytes: merged.into_bytes(),
                private: false,
                executable: false,
            });
            HookPlanOutcome::Applied
        }
        Err(reason) => refuse(reason),
    }
}
