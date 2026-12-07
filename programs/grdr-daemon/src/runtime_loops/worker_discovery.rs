// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Canonical sibling, `libexec`, and `self`-slot worker binary discovery.

use std::path::{Path, PathBuf};

use grdr_store_local::fs_hardening::redact_path_label;
use grdr_wire::install_layout::{
    InstallLayout, UpdateAuthorityKind, install_layout_for, load_brand_install_names,
    resolve_active_slot, resolve_update_authority_for, worker_binary_filename, worker_search_dirs,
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

fn current_daemon_exe() -> Option<PathBuf> {
    let raw = std::env::current_exe().ok()?;
    #[cfg(unix)]
    {
        return Some(std::fs::canonicalize(&raw).unwrap_or(raw));
    }
    #[cfg(not(unix))]
    {
        Some(raw)
    }
}

pub(crate) fn resolve_worker_lookup_context(
    is_protected: bool,
    data_dir: Option<&Path>,
    state_dir: Option<&Path>,
) -> Option<WorkerLookupContext> {
    let names = load_brand_install_names()?;
    let layout = install_layout_for(grdr_wire::data_dirs::current_platform(), &names);
    let exe = current_daemon_exe();
    let user_data_dir = (!is_protected).then_some(data_dir).flatten();
    let authority = resolve_update_authority_for(&layout, user_data_dir, exe.as_deref(), state_dir);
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

pub(crate) fn resolve_effective_update_authority(
    is_protected: bool,
    data_dir: &Path,
    state_dir: &Path,
) -> UpdateAuthorityKind {
    resolve_worker_lookup_context(is_protected, Some(data_dir), Some(state_dir)).map_or_else(
        || UpdateAuthorityKind::default_for(grdr_wire::data_dirs::current_platform()),
        |ctx| ctx.authority,
    )
}

pub(crate) fn discover_trusted_worker_with_layout(
    exe_path: &Path,
    base_name: &str,
    protected: bool,
    layout: &InstallLayout,
    authority: UpdateAuthorityKind,
    active_slot: Option<&str>,
) -> Option<PathBuf> {
    let filename = worker_binary_filename(base_name, layout.platform);
    for dir in worker_search_dirs(exe_path, layout, authority, active_slot) {
        let candidate = dir.join(&filename);
        match std::fs::symlink_metadata(&candidate) {
            Ok(_) => match verify_binary_ancestors_and_file(&candidate, protected) {
                Ok(_) => return Some(candidate),
                Err(reason) => {
                    tracing::warn!(
                        path = %redact_path_label(&candidate),
                        detail = %reason,
                        "refusing untrusted sibling binary"
                    );
                    return None;
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                tracing::warn!(
                    path = %redact_path_label(&candidate),
                    error = %err,
                    "failed to inspect candidate worker binary"
                );
                return None;
            }
        }
    }
    None
}

pub(crate) fn discover_trusted_sibling(
    base_name: &str,
    protected: bool,
    ctx: Option<&WorkerLookupContext>,
) -> Option<PathBuf> {
    let exe = current_daemon_exe()?;
    if let Some(lookup) = ctx {
        return discover_trusted_worker_with_layout(
            &exe,
            base_name,
            protected,
            &lookup.layout,
            lookup.authority,
            lookup.active_slot.as_deref(),
        );
    }
    let owned_ctx = resolve_worker_lookup_context(protected, None, None)?;
    discover_trusted_worker_with_layout(
        &exe,
        base_name,
        protected,
        &owned_ctx.layout,
        owned_ctx.authority,
        owned_ctx.active_slot.as_deref(),
    )
}

fn resolve_one(
    cli_override: Option<&PathBuf>,
    base_name: &str,
    is_protected: bool,
    lookup: Option<&WorkerLookupContext>,
) -> Option<PathBuf> {
    cli_override
        .cloned()
        .or_else(|| discover_trusted_sibling(base_name, is_protected, lookup))
}

pub(crate) fn resolve_worker_bins(
    overrides: WorkerOverrides<'_>,
    is_protected: bool,
    data_dir: &Path,
    state_dir: &Path,
) -> WorkerBins {
    let lookup = resolve_worker_lookup_context(is_protected, Some(data_dir), Some(state_dir));
    let ctx = lookup.as_ref();
    WorkerBins {
        uplink: resolve_one(overrides.uplink, "grdr-uplink", is_protected, ctx),
        infer: resolve_one(overrides.infer, "grdr-infer", is_protected, ctx),
        engine: resolve_one(overrides.engine, "grdr-engine", is_protected, ctx),
        updater: resolve_one(overrides.updater, "grdr-updater", is_protected, ctx),
        proxy: resolve_one(overrides.proxy, "grdr-proxy", is_protected, ctx),
    }
}

#[cfg(test)]
mod tests;
