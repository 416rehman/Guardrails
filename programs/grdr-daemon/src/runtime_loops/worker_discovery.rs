// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Canonical sibling, `libexec`, and `self`-slot worker binary discovery.

use std::path::{Path, PathBuf};

use grdr_peer_os::fs_open::is_admin_protected_dir;
use grdr_store_local::fs_hardening::redact_path_label;
use grdr_wire::install_descriptor::{
    DescriptorState, InstallMethod, has_verified_brand_package_identity, read_descriptor_beside,
};
use grdr_wire::install_layout::{
    InstallLayout, UpdateAuthorityKind, install_layout_for, load_brand_install_names,
    resolve_active_slot, resolve_update_authority_with_descriptor, worker_binary_filename,
    worker_search_dirs,
};

use crate::child_args::UpdaterAuthority;
use crate::child_loop::pinned_binary::verify_binary_ancestors_and_file;

pub(crate) struct WorkerLookupContext {
    pub(crate) layout: InstallLayout,
    pub(crate) authority: UpdateAuthorityKind,
    pub(crate) active_slot: Option<String>,
    pub(crate) descriptor: DescriptorState,
    pub(crate) verified_msix: bool,
    pub(crate) admin_protected_exe: bool,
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

impl WorkerLookupContext {
    fn is_msix_package(&self) -> bool {
        self.verified_msix
            && self
                .descriptor
                .descriptor()
                .is_some_and(|descriptor| descriptor.install_method == InstallMethod::Msix)
    }

    /// Trusts an MSIX descriptor only with verified brand package identity, other descriptors
    /// only from an admin/OS-protected directory, and invalid descriptors (failing closed).
    pub(crate) fn updater_authority(&self) -> UpdaterAuthority {
        match self.descriptor {
            DescriptorState::Invalid => UpdaterAuthority::Package(UpdateAuthorityKind::Managed),
            DescriptorState::Present(d) if d.install_method == InstallMethod::Msix => {
                if self.verified_msix {
                    UpdaterAuthority::Package(self.authority)
                } else {
                    UpdaterAuthority::Settings(self.authority)
                }
            }
            DescriptorState::Present(_) if self.admin_protected_exe => {
                UpdaterAuthority::Package(self.authority)
            }
            DescriptorState::Absent | DescriptorState::Present(_) => {
                UpdaterAuthority::Settings(self.authority)
            }
        }
    }
}

fn canonicalize_exe_path(exe_path: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        std::fs::canonicalize(exe_path).unwrap_or_else(|_| exe_path.to_path_buf())
    }
    #[cfg(not(unix))]
    {
        exe_path.to_path_buf()
    }
}

fn current_daemon_exe() -> Option<PathBuf> {
    let raw = std::env::current_exe().ok()?;
    Some(canonicalize_exe_path(&raw))
}

/// Workers are found beside the daemon in an installed layout, in a Protected install, and in an
/// MSIX package, whose folder Windows keeps read-only for the person it is installed for.
pub(crate) fn allows_worker_auto_discovery(
    exe_path: &Path,
    is_protected: bool,
    ctx: &WorkerLookupContext,
) -> bool {
    is_protected
        || ctx.is_msix_package()
        || exe_path
            .parent()
            .is_some_and(|dir| ctx.layout.is_installed_exe_dir(dir))
}

pub(crate) fn resolve_worker_lookup_context_for_exe_with_identity(
    exe_path: Option<&Path>,
    is_protected: bool,
    data_dir: Option<&Path>,
    state_dir: Option<&Path>,
    package_full_name: Option<&str>,
    admin_protected_exe: bool,
) -> Option<WorkerLookupContext> {
    let names = load_brand_install_names()?;
    let layout = install_layout_for(grdr_wire::data_dirs::current_platform(), &names);
    let user_data_dir = (!is_protected).then_some(data_dir).flatten();
    let descriptor = exe_path.map_or(DescriptorState::Absent, read_descriptor_beside);
    if descriptor == DescriptorState::Invalid {
        tracing::error!(
            "the install descriptor beside the daemon is unreadable; its updates stay managed"
        );
    }
    let verified_msix = has_verified_brand_package_identity(package_full_name);
    let trust_descriptor = match descriptor {
        DescriptorState::Invalid => true,
        DescriptorState::Present(d) if d.install_method == InstallMethod::Msix => verified_msix,
        DescriptorState::Present(_) => admin_protected_exe,
        DescriptorState::Absent => false,
    };
    let authority = resolve_update_authority_with_descriptor(
        &layout,
        user_data_dir,
        exe_path,
        state_dir,
        descriptor,
        trust_descriptor,
    );
    let active_slot = if authority == UpdateAuthorityKind::SelfManaged {
        resolve_active_slot(&layout.slots_dir)
    } else {
        None
    };
    Some(WorkerLookupContext {
        layout,
        authority,
        active_slot,
        descriptor,
        verified_msix,
        admin_protected_exe,
    })
}

pub(crate) fn resolve_worker_lookup_context_for_exe(
    exe_path: Option<&Path>,
    is_protected: bool,
    data_dir: Option<&Path>,
    state_dir: Option<&Path>,
) -> Option<WorkerLookupContext> {
    let package_full_name = grdr_peer_os::win_package::current_package_full_name();
    let admin_protected_exe =
        exe_path.is_some_and(|exe| exe.parent().is_some_and(is_admin_protected_dir));
    resolve_worker_lookup_context_for_exe_with_identity(
        exe_path,
        is_protected,
        data_dir,
        state_dir,
        package_full_name.as_deref(),
        admin_protected_exe,
    )
}

pub(crate) fn resolve_effective_update_authority(
    is_protected: bool,
    data_dir: &Path,
    state_dir: &Path,
) -> UpdaterAuthority {
    let exe = current_daemon_exe();
    resolve_worker_lookup_context_for_exe(
        exe.as_deref(),
        is_protected,
        Some(data_dir),
        Some(state_dir),
    )
    .map_or_else(
        || {
            UpdaterAuthority::Settings(UpdateAuthorityKind::default_for(
                grdr_wire::data_dirs::current_platform(),
            ))
        },
        |ctx| ctx.updater_authority(),
    )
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

pub(crate) fn discover_trusted_worker_for_dirs(
    base_name: &str,
    protected: bool,
    data_dir: Option<&Path>,
    state_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let raw_exe = std::env::current_exe().map_err(|e| format!("daemon path unavailable: {e}"))?;
    let exe = canonicalize_exe_path(&raw_exe);
    let Some(lookup) =
        resolve_worker_lookup_context_for_exe(Some(&exe), protected, data_dir, state_dir)
    else {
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

pub(crate) fn discover_trusted_worker_for_state_dir(
    base_name: &str,
    protected: bool,
    state_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    discover_trusted_worker_for_dirs(base_name, protected, None, state_dir)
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

pub(crate) fn resolve_worker_bins_for_exe_with_identity(
    exe_path: Option<&Path>,
    overrides: WorkerOverrides<'_>,
    is_protected: bool,
    data_dir: &Path,
    state_dir: &Path,
    package_full_name: Option<&str>,
    admin_protected_exe: bool,
) -> WorkerBins {
    let canon_exe = exe_path.map(canonicalize_exe_path);
    let exe_ref = canon_exe.as_deref();
    let lookup = resolve_worker_lookup_context_for_exe_with_identity(
        exe_ref,
        is_protected,
        Some(data_dir),
        Some(state_dir),
        package_full_name,
        admin_protected_exe,
    );
    let auto_lookup = lookup.as_ref().filter(|ctx| {
        exe_ref.is_some_and(|exe| allows_worker_auto_discovery(exe, is_protected, ctx))
    });
    WorkerBins {
        uplink: resolve_one(
            overrides.uplink,
            exe_ref,
            "grdr-uplink",
            is_protected,
            auto_lookup,
        ),
        infer: resolve_one(
            overrides.infer,
            exe_ref,
            "grdr-infer",
            is_protected,
            auto_lookup,
        ),
        engine: resolve_one(
            overrides.engine,
            exe_ref,
            "grdr-engine",
            is_protected,
            auto_lookup,
        ),
        updater: resolve_one(
            overrides.updater,
            exe_ref,
            "grdr-updater",
            is_protected,
            auto_lookup,
        ),
        proxy: resolve_one(
            overrides.proxy,
            exe_ref,
            "grdr-proxy",
            is_protected,
            auto_lookup,
        ),
    }
}

pub(crate) fn resolve_worker_bins_for_exe(
    exe_path: Option<&Path>,
    overrides: WorkerOverrides<'_>,
    is_protected: bool,
    data_dir: &Path,
    state_dir: &Path,
) -> WorkerBins {
    let package_full_name = grdr_peer_os::win_package::current_package_full_name();
    let admin_protected_exe =
        exe_path.is_some_and(|exe| exe.parent().is_some_and(is_admin_protected_dir));
    resolve_worker_bins_for_exe_with_identity(
        exe_path,
        overrides,
        is_protected,
        data_dir,
        state_dir,
        package_full_name.as_deref(),
        admin_protected_exe,
    )
}

pub(crate) fn resolve_worker_bins(
    overrides: WorkerOverrides<'_>,
    is_protected: bool,
    data_dir: &Path,
    state_dir: &Path,
) -> WorkerBins {
    let exe = current_daemon_exe();
    resolve_worker_bins_for_exe(exe.as_deref(), overrides, is_protected, data_dir, state_dir)
}

#[cfg(test)]
mod tests;
