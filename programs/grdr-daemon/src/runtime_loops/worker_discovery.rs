// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Canonical sibling, `libexec`, and `self`-slot worker binary discovery.

use std::path::{Path, PathBuf};

use grdr_store_local::fs_hardening::redact_path_label;
use grdr_wire::install_layout::{
    InstallLayout, UpdateAuthorityKind, install_layout_for, load_brand_install_names,
    resolve_active_slot, resolve_update_authority, worker_binary_filename, worker_search_dirs,
};

use crate::child_loop::pinned_binary::verify_binary_ancestors_and_file;

pub(crate) struct WorkerLookupContext {
    pub(crate) layout: InstallLayout,
    pub(crate) authority: UpdateAuthorityKind,
    pub(crate) active_slot: Option<String>,
}

pub(crate) struct WorkerOverrides<'a> {
    pub(crate) uplink: Option<&'a PathBuf>,
    pub(crate) infer: Option<&'a PathBuf>,
    pub(crate) engine: Option<&'a PathBuf>,
    pub(crate) updater: Option<&'a PathBuf>,
    pub(crate) proxy: Option<&'a PathBuf>,
}

pub(crate) struct WorkerBins {
    pub(crate) uplink: Option<PathBuf>,
    pub(crate) infer: Option<PathBuf>,
    pub(crate) engine: Option<PathBuf>,
    pub(crate) updater: Option<PathBuf>,
    pub(crate) proxy: Option<PathBuf>,
}

pub(crate) fn resolve_worker_lookup_context(
    state_dir: Option<&Path>,
) -> Option<WorkerLookupContext> {
    let names = load_brand_install_names()?;
    let layout = install_layout_for(grdr_wire::data_dirs::current_platform(), &names);
    let authority = resolve_update_authority(&layout, state_dir);
    let active_slot = if authority == UpdateAuthorityKind::SelfManaged {
        resolve_active_slot(&layout.slots_dir)
    } else {
        None
    };
    Some(WorkerLookupContext {
        layout,
        authority,
        active_slot,
    })
}

pub(crate) fn discover_trusted_worker_result_with_layout(
    exe_path: &Path,
    base_name: &str,
    protected: bool,
    layout: &InstallLayout,
    authority: UpdateAuthorityKind,
    active_slot: Option<&str>,
) -> Result<PathBuf, String> {
    let filename = worker_binary_filename(base_name, layout.platform);
    let dirs = worker_search_dirs(exe_path, layout, authority, active_slot);
    let mut refusals = Vec::with_capacity(dirs.len());
    for dir in dirs {
        let candidate = dir.join(&filename);
        match std::fs::symlink_metadata(&candidate) {
            Ok(_) => match verify_binary_ancestors_and_file(&candidate, protected) {
                Ok(_) => return Ok(candidate),
                Err(reason) => {
                    tracing::warn!(
                        path = %redact_path_label(&candidate),
                        detail = %reason,
                        "refusing untrusted sibling binary"
                    );
                    return Err(reason);
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                refusals.push(format!("{}: not found", redact_path_label(&candidate)));
            }
            Err(err) => {
                tracing::warn!(
                    path = %redact_path_label(&candidate),
                    error = %err,
                    "failed to inspect candidate worker binary"
                );
                return Err(format!("{}: {err}", redact_path_label(&candidate)));
            }
        }
    }
    if refusals.is_empty() {
        Err(format!("{filename}: not found"))
    } else {
        Err(refusals.join("; "))
    }
}

pub(crate) fn discover_trusted_worker_with_layout(
    exe_path: &Path,
    base_name: &str,
    protected: bool,
    layout: &InstallLayout,
    authority: UpdateAuthorityKind,
    active_slot: Option<&str>,
) -> Option<PathBuf> {
    discover_trusted_worker_result_with_layout(
        exe_path,
        base_name,
        protected,
        layout,
        authority,
        active_slot,
    )
    .ok()
}

pub(crate) fn discover_trusted_worker_for_state_dir(
    base_name: &str,
    protected: bool,
    state_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("daemon path unavailable: {e}"))?;
    let Some(lookup) = resolve_worker_lookup_context(state_dir) else {
        return Err(format!(
            "{base_name}: install layout unavailable (not found)"
        ));
    };
    discover_trusted_worker_result_with_layout(
        &exe,
        base_name,
        protected,
        &lookup.layout,
        lookup.authority,
        lookup.active_slot.as_deref(),
    )
}

fn resolve_one(
    cli_override: Option<&PathBuf>,
    exe_path: Option<&Path>,
    base_name: &str,
    is_protected: bool,
    auto_lookup: Option<&WorkerLookupContext>,
) -> Option<PathBuf> {
    if let Some(override_path) = cli_override {
        return Some(override_path.clone());
    }
    let (exe, ctx) = exe_path.zip(auto_lookup)?;
    discover_trusted_worker_with_layout(
        exe,
        base_name,
        is_protected,
        &ctx.layout,
        ctx.authority,
        ctx.active_slot.as_deref(),
    )
}

pub(crate) fn resolve_worker_bins_for_exe(
    exe_path: Option<&Path>,
    overrides: WorkerOverrides<'_>,
    is_protected: bool,
    state_dir: &Path,
) -> WorkerBins {
    let lookup = resolve_worker_lookup_context(Some(state_dir));
    let auto_lookup = lookup.as_ref().filter(|ctx| {
        is_protected
            || exe_path
                .and_then(Path::parent)
                .is_some_and(|dir| ctx.layout.is_installed_exe_dir(dir))
    });
    WorkerBins {
        uplink: resolve_one(
            overrides.uplink,
            exe_path,
            "grdr-uplink",
            is_protected,
            auto_lookup,
        ),
        infer: resolve_one(
            overrides.infer,
            exe_path,
            "grdr-infer",
            is_protected,
            auto_lookup,
        ),
        engine: resolve_one(
            overrides.engine,
            exe_path,
            "grdr-engine",
            is_protected,
            auto_lookup,
        ),
        updater: resolve_one(
            overrides.updater,
            exe_path,
            "grdr-updater",
            is_protected,
            auto_lookup,
        ),
        proxy: resolve_one(
            overrides.proxy,
            exe_path,
            "grdr-proxy",
            is_protected,
            auto_lookup,
        ),
    }
}

pub(crate) fn resolve_worker_bins(
    overrides: WorkerOverrides<'_>,
    is_protected: bool,
    state_dir: &Path,
) -> WorkerBins {
    let exe = std::env::current_exe().ok();
    resolve_worker_bins_for_exe(exe.as_deref(), overrides, is_protected, state_dir)
}

#[cfg(test)]
mod tests;
