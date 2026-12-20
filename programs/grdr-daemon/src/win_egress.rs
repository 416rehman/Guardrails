// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Protected Windows daemon WFP egress controller: installs the persistent blanket block on
//! `NT SERVICE\grdr-daemon` and manages dynamic per-image-path soft permits for declared egress
//! children (`grdr-uplink`, `grdr-proxy`), reconciled across BFE restarts.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use grdr_sandbox_engine::ContainmentMode;
use grdr_sandbox_engine::policy::{
    LinuxNamespaceMode, OsContainmentSpec, PrivilegePolicy, WindowsTokenMode,
};
use grdr_sandbox_engine::spawn::{
    ContainedProcess, WindowsChildLaunchOptions, spawn_contained_piped,
};
use grdr_schema::WindowsNetworkRule;
use grdr_sensor_windows::{
    BfeTransition, BfeWfpEngine, WfpBfeWatch, WfpFenceRegistry, plan_daemon_child_egress_permit,
    plan_service_wfp_filters, sync_persistent_service_wfp_plan,
};
use grdr_wire::windows_identity::{DeclaredWindowsIdentities, WindowsChildRole};

use crate::child_loop::minimal_child_env;
use crate::child_loop::pinned_binary::verify_binary_ancestors_and_file;
use crate::supervisor::ChildRole;

const BFE_WATCH_POLL_MS: u32 = 250;

pub(crate) struct DaemonWfpEgress {
    daemon_service_sid: String,
    persistent_applied: bool,
    registry: Arc<Mutex<WfpFenceRegistry<BfeWfpEngine>>>,
    stop: Arc<AtomicBool>,
    watch_thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for DaemonWfpEgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonWfpEgress")
            .field("daemon_service_sid", &self.daemon_service_sid)
            .field("persistent_applied", &self.persistent_applied)
            .finish_non_exhaustive()
    }
}

pub(crate) struct ChildEgressLease {
    egress: Arc<DaemonWfpEgress>,
    role: WindowsChildRole,
}

pub(crate) struct WindowsSpawnedChild {
    pub(crate) process: ContainedProcess,
    pub(crate) egress_lease: Option<ChildEgressLease>,
}

pub(crate) const fn windows_child_role(role: ChildRole) -> WindowsChildRole {
    match role {
        ChildRole::Engine => WindowsChildRole::Engine,
        ChildRole::Uplink => WindowsChildRole::Uplink,
        ChildRole::Updater => WindowsChildRole::Updater,
    }
}

pub(crate) fn daemon_worker_sandbox_spec(
    session_id: &str,
    work_dir: Option<PathBuf>,
    memory_limit_bytes: u64,
    active_process_limit: u32,
    privilege: PrivilegePolicy,
    unshare_network: bool,
) -> OsContainmentSpec {
    OsContainmentSpec {
        session_id: session_id.to_owned(),
        agent_name: "grdr-daemon".to_owned(),
        mode: ContainmentMode::SanitizedEnv,
        workdir: work_dir,
        writable_paths: Vec::new(),
        read_only_paths: Vec::new(),
        deny_paths: Vec::new(),
        extra_allow_env: vec!["RUST_LOG".to_owned()],
        strip_secret_env: true,
        extra_env: Vec::new(),
        memory_limit_bytes,
        active_process_limit,
        privilege,
        linux_namespace: LinuxNamespaceMode::Direct,
        cgroup_dir: None,
        seccomp_denied_syscalls: Vec::new(),
        max_seccomp_rules: 0,
        unshare_network,
        macos_seatbelt_sbpl: None,
        windows_sandbox_sid: None,
        windows_token: if privilege == PrivilegePolicy::DropAll {
            WindowsTokenMode::Restricted
        } else {
            WindowsTokenMode::StandardJobOnly
        },
    }
}

/// Pins the binary, acquires any manifest-declared WFP child egress lease, and spawns the child
/// under `CreateProcessAsUserW` + `STARTUPINFOEXW` containment before releasing the binary lock.
pub(crate) fn spawn_windows_child(
    role: WindowsChildRole,
    bin_path: &Path,
    args: &[String],
    protected_profile: bool,
    has_helpers: bool,
    sandbox: &OsContainmentSpec,
    egress: Option<&Arc<DaemonWfpEgress>>,
) -> Result<WindowsSpawnedChild, String> {
    let binary = verify_binary_ancestors_and_file(bin_path, protected_profile)?;
    let identities = DeclaredWindowsIdentities::embedded()
        .map_err(|err| format!("load declared Windows identities: {err}"))?;
    let decl = identities
        .daemon_child(role)
        .ok_or_else(|| format!("declared Windows daemon child missing for {role:?}"))?;
    let allow_egress = decl.outbound_network && decl.network != WindowsNetworkRule::None;
    let egress_lease = if protected_profile && allow_egress {
        match egress {
            Some(controller) => controller.acquire_child_permit(role, bin_path)?,
            None => None,
        }
    } else {
        None
    };
    let network_fenced_externally = !allow_egress && egress.is_some_and(|e| e.block_active());
    let win_opts =
        WindowsChildLaunchOptions::from_daemon_child(decl, has_helpers, network_fenced_externally);
    let prog_str = binary.launch_program()?.to_string_lossy().into_owned();
    let process = spawn_contained_piped(&prog_str, args, sandbox, &minimal_child_env(), win_opts)
        .map_err(|err| format!("windows contained spawn for {role:?}: {err}"))?;
    drop(binary);
    Ok(WindowsSpawnedChild {
        process,
        egress_lease,
    })
}

impl Drop for ChildEgressLease {
    fn drop(&mut self) {
        self.egress.release_child(self.role);
    }
}

impl DaemonWfpEgress {
    /// Installs the persistent service-SID block for the declared Protected daemon service and
    /// starts the BFE restart watch thread to keep dynamic child permits reconciled.
    pub(crate) fn activate_protected() -> Result<Self, String> {
        let identities = DeclaredWindowsIdentities::embedded()
            .map_err(|err| format!("load declared Windows identities: {err}"))?;
        let daemon = identities
            .daemon()
            .ok_or_else(|| "declared Windows daemon service missing".to_owned())?;
        let daemon_service_sid = daemon.service_sid.clone();
        let block_plan = plan_service_wfp_filters(std::slice::from_ref(&daemon_service_sid))
            .map_err(|err| format!("plan daemon service WFP block: {err}"))?;
        let applied = sync_persistent_service_wfp_plan(&block_plan)
            .map_err(|err| format!("sync persistent daemon service WFP block: {err}"))?;
        if applied.applied {
            tracing::info!(
                filters = applied.filter_ids.len(),
                service_sid = %daemon_service_sid,
                "installed persistent Windows daemon WFP egress block"
            );
        } else {
            tracing::warn!(
                detail = %applied.detail,
                "persistent Windows daemon WFP egress block not applied"
            );
        }

        let registry = Arc::new(Mutex::new(WfpFenceRegistry::new(BfeWfpEngine)));
        let stop = Arc::new(AtomicBool::new(false));
        let watch_thread = if applied.applied {
            Some(spawn_bfe_watch(Arc::clone(&registry), Arc::clone(&stop))?)
        } else {
            None
        };
        Ok(Self {
            daemon_service_sid,
            persistent_applied: applied.applied,
            registry,
            stop,
            watch_thread,
        })
    }

    pub(crate) const fn block_active(&self) -> bool {
        self.persistent_applied
    }

    /// Installs or replaces the dynamic `ALE_USER_ID + ALE_APP_ID` soft permit for a declared
    /// outbound child binary. Returns a lease that removes the permit when dropped.
    pub(crate) fn acquire_child_permit(
        self: &Arc<Self>,
        role: WindowsChildRole,
        bin_path: &Path,
    ) -> Result<Option<ChildEgressLease>, String> {
        if !self.persistent_applied {
            return Ok(None);
        }
        let plan = plan_daemon_child_egress_permit(&self.daemon_service_sid, role, bin_path)
            .map_err(|err| format!("plan child WFP egress permit for {role:?}: {err}"))?;
        let key = role_key(role);
        let applied = {
            let mut reg = self
                .registry
                .lock()
                .map_err(|_| "daemon WFP registry lock poisoned".to_owned())?;
            if let Err(err) = reg.release(key) {
                tracing::warn!(error = %err, role = %key, "clear prior child WFP permit failed");
            }
            reg.install(key, plan)
                .map_err(|err| format!("install child WFP egress permit for {role:?}: {err}"))?
        };
        if !applied.applied {
            return Err(format!(
                "child WFP egress permit for {role:?} was denied: {}",
                applied.detail
            ));
        }
        Ok(Some(ChildEgressLease {
            egress: Arc::clone(self),
            role,
        }))
    }

    pub(crate) fn release_child(&self, role: WindowsChildRole) {
        let key = role_key(role);
        if let Ok(mut reg) = self.registry.lock()
            && let Err(err) = reg.release(key)
        {
            tracing::warn!(error = %err, role = %key, "release child WFP egress permit failed");
        }
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.watch_thread.take()
            && handle.join().is_err()
        {
            tracing::warn!("WFP BFE watch thread panicked during shutdown");
        }
        self.release_child(WindowsChildRole::Uplink);
        self.release_child(WindowsChildRole::Proxy);
    }
}

impl Drop for DaemonWfpEgress {
    fn drop(&mut self) {
        self.shutdown();
    }
}

const fn role_key(role: WindowsChildRole) -> &'static str {
    match role {
        WindowsChildRole::Engine => "child:engine",
        WindowsChildRole::Uplink => "child:uplink",
        WindowsChildRole::Proxy => "child:proxy",
        WindowsChildRole::Updater => "child:updater",
    }
}

fn spawn_bfe_watch(
    registry: Arc<Mutex<WfpFenceRegistry<BfeWfpEngine>>>,
    stop: Arc<AtomicBool>,
) -> Result<JoinHandle<()>, String> {
    std::thread::Builder::new()
        .name("wfp-bfe-watch".to_owned())
        .spawn(move || {
            let mut watch = match WfpBfeWatch::open() {
                Ok(watch) => watch,
                Err(err) => {
                    tracing::warn!(error = %err, "BFE status watch unavailable");
                    return;
                }
            };
            while !stop.load(Ordering::SeqCst) {
                match watch.wait(BFE_WATCH_POLL_MS) {
                    Ok(Some(BfeTransition::Restarted)) => {
                        if let Ok(mut reg) = registry.lock() {
                            match reg.reconcile() {
                                Ok(report) if !report.failed.is_empty() => {
                                    tracing::warn!(
                                        failed = ?report.failed,
                                        "failed reconciling child WFP egress permits after BFE restart"
                                    );
                                }
                                Ok(report) => {
                                    tracing::info!(
                                        reapplied = ?report.reapplied,
                                        removed = report.removed_filters,
                                        "reconciled child WFP egress permits after BFE restart"
                                    );
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        error = %err,
                                        "WFP reconcile failed after BFE restart"
                                    );
                                }
                            }
                        }
                    }
                    Ok(Some(BfeTransition::Stopped)) => {
                        tracing::warn!("Base Filtering Engine stopped; awaiting restart");
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::warn!(error = %err, "BFE status watch error");
                        std::thread::sleep(std::time::Duration::from_millis(
                            BFE_WATCH_POLL_MS.into(),
                        ));
                    }
                }
            }
        })
        .map_err(|err| format!("spawn wfp-bfe-watch thread: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_keys_are_distinct_and_namespaced() {
        let keys = [
            role_key(WindowsChildRole::Engine),
            role_key(WindowsChildRole::Uplink),
            role_key(WindowsChildRole::Proxy),
            role_key(WindowsChildRole::Updater),
        ];
        for (idx, k) in keys.iter().enumerate() {
            assert!(k.starts_with("child:"));
            assert!(keys.iter().skip(idx.saturating_add(1)).all(|o| o != k));
        }
    }
}
