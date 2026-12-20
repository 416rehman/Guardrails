// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Protected Windows daemon WFP egress controller: installs the persistent blanket block on
//! `NT SERVICE\grdr-daemon` and manages dynamic-session per-image-path TCP/UDP soft permits
//! for declared egress children (`grdr-uplink`, `grdr-proxy`) under a dedicated provider GUID,
//! reconciled across BFE restarts with pinned binary re-verification and monotonic lease tokens.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use grdr_sandbox_engine::ContainmentMode;
use grdr_sandbox_engine::policy::{
    LinuxNamespaceMode, OsContainmentSpec, PrivilegePolicy, WindowsTokenMode,
};
use grdr_sandbox_engine::spawn::{
    ContainedProcess, WindowsChildLaunchOptions, spawn_contained_piped,
};
use grdr_schema::WindowsNetworkRule;
use grdr_sensor_windows::{
    AppliedWfpRules, BfeTransition, ChildPermitWfpEngine, WfpBfeWatch, WfpFenceRegistry,
    plan_daemon_child_egress_permit, plan_service_wfp_filters, sync_persistent_service_wfp_plan,
};
use grdr_wire::windows_identity::{DeclaredWindowsIdentities, WindowsChildRole};

use crate::child_loop::minimal_child_env;
use crate::child_loop::pinned_binary::verify_binary_ancestors_and_file;
use crate::supervisor::ChildRole;

const BFE_WATCH_POLL_MS: u32 = 250;
const RECONCILE_BASE_BACKOFF_MS: u64 = 250;

struct VerifiedChildTarget {
    bin_path: PathBuf,
    protected_profile: bool,
    sha256: [u8; 32],
}

struct ChildPermitState {
    engine: Arc<ChildPermitWfpEngine>,
    registry: WfpFenceRegistry<ArcChildPermitEngine>,
    generations: BTreeMap<WindowsChildRole, u64>,
    verified: BTreeMap<WindowsChildRole, VerifiedChildTarget>,
    next_generation: u64,
}

pub(crate) struct DaemonWfpEgress {
    daemon_service_sid: String,
    persistent_applied: bool,
    state: Arc<Mutex<ChildPermitState>>,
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
    generation: u64,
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
            Some(controller) => {
                let sha256 = binary.sha256_digest()?;
                controller.acquire_child_permit(role, bin_path, protected_profile, sha256)?
            }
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
        self.egress.release_child(self.role, self.generation);
    }
}

fn require_protected_wfp_applied(applied: &AppliedWfpRules) -> Result<(), String> {
    if applied.applied {
        Ok(())
    } else {
        Err(format!(
            "Protected Windows daemon requires active persistent WFP egress block: {}",
            applied.detail
        ))
    }
}

struct ArcChildPermitEngine(Arc<ChildPermitWfpEngine>);

// Implemented via wrapper helper so WfpFenceRegistry holds an owned engine while BFE watch resets it.
impl grdr_sensor_windows::WfpFenceEngine for ArcChildPermitEngine {
    fn session_filter_ids(
        &self,
    ) -> Result<std::collections::BTreeSet<u64>, grdr_sensor_windows::WindowsSensorError> {
        self.0.session_filter_ids()
    }

    fn apply(
        &self,
        plan: &grdr_sensor_windows::WfpSublayerPlan,
    ) -> Result<AppliedWfpRules, grdr_sensor_windows::WindowsSensorError> {
        self.0.apply(plan)
    }

    fn remove(&self, filter_ids: &[u64]) -> Result<usize, grdr_sensor_windows::WindowsSensorError> {
        self.0.remove(filter_ids)
    }
}

impl DaemonWfpEgress {
    /// Installs the persistent service-SID block for the declared Protected daemon service, fails
    /// closed when WFP write access is unavailable, scrubs any orphaned child permit filters, opens
    /// a dynamic WFP session for child permits, and starts the BFE restart watch thread.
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
        require_protected_wfp_applied(&applied)?;
        tracing::info!(
            filters = applied.filter_ids.len(),
            service_sid = %daemon_service_sid,
            "installed persistent Windows daemon WFP egress block"
        );

        let engine = Arc::new(ChildPermitWfpEngine::new());
        if let Err(err) = engine.scrub_stale_child_permits() {
            tracing::warn!(error = %err, "failed scrubbing stale child WFP permits at startup");
        }
        engine
            .reset_dynamic_session()
            .map_err(|err| format!("open dynamic WFP session for child permits: {err}"))?;
        let state = Arc::new(Mutex::new(ChildPermitState {
            engine: Arc::clone(&engine),
            registry: WfpFenceRegistry::new(ArcChildPermitEngine(engine)),
            generations: BTreeMap::new(),
            verified: BTreeMap::new(),
            next_generation: 0,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let watch_thread = Some(spawn_bfe_watch(Arc::clone(&state), Arc::clone(&stop))?);
        Ok(Self {
            daemon_service_sid,
            persistent_applied: true,
            state,
            stop,
            watch_thread,
        })
    }

    pub(crate) const fn block_active(&self) -> bool {
        self.persistent_applied
    }

    /// Installs or replaces the dynamic-session `ALE_USER_ID + ALE_APP_ID` TCP/UDP soft permit
    /// for a declared outbound child binary. Returns a generation-tagged lease.
    pub(crate) fn acquire_child_permit(
        self: &Arc<Self>,
        role: WindowsChildRole,
        bin_path: &Path,
        protected_profile: bool,
        sha256: [u8; 32],
    ) -> Result<Option<ChildEgressLease>, String> {
        if !self.persistent_applied {
            return Ok(None);
        }
        let plan = plan_daemon_child_egress_permit(&self.daemon_service_sid, role, bin_path)
            .map_err(|err| format!("plan child WFP egress permit for {role:?}: {err}"))?;
        let key = role_key(role);
        let generation = {
            let mut st = self
                .state
                .lock()
                .map_err(|_| "daemon WFP state lock poisoned".to_owned())?;
            if let Err(err) = st.registry.release(key) {
                tracing::warn!(error = %err, role = %key, "clear prior child WFP permit failed");
            }
            let applied = st
                .registry
                .install(key, plan)
                .map_err(|err| format!("install child WFP egress permit for {role:?}: {err}"))?;
            if !applied.applied {
                return Err(format!(
                    "child WFP egress permit for {role:?} was denied: {}",
                    applied.detail
                ));
            }
            st.next_generation = st.next_generation.saturating_add(1);
            let generation = st.next_generation;
            st.generations.insert(role, generation);
            st.verified.insert(
                role,
                VerifiedChildTarget {
                    bin_path: bin_path.to_path_buf(),
                    protected_profile,
                    sha256,
                },
            );
            generation
        };
        Ok(Some(ChildEgressLease {
            egress: Arc::clone(self),
            role,
            generation,
        }))
    }

    pub(crate) fn release_child(&self, role: WindowsChildRole, generation: u64) {
        let key = role_key(role);
        if let Ok(mut st) = self.state.lock()
            && should_release_for_generation(st.generations.get(&role).copied(), generation)
        {
            st.generations.remove(&role);
            st.verified.remove(&role);
            if let Err(err) = st.registry.release(key) {
                tracing::warn!(error = %err, role = %key, "release child WFP egress permit failed");
            }
        }
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.watch_thread.take()
            && handle.join().is_err()
        {
            tracing::warn!("WFP BFE watch thread panicked during shutdown");
        }
        if let Ok(mut st) = self.state.lock() {
            for role in [WindowsChildRole::Uplink, WindowsChildRole::Proxy] {
                st.generations.remove(&role);
                st.verified.remove(&role);
                if let Err(err) = st.registry.release(role_key(role)) {
                    tracing::warn!(
                        error = %err,
                        role = %role_key(role),
                        "release child WFP egress permit failed on shutdown"
                    );
                }
            }
        }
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

fn should_release_for_generation(active: Option<u64>, lease_gen: u64) -> bool {
    active == Some(lease_gen)
}

fn prune_unverified_children(st: &mut ChildPermitState) {
    let roles: Vec<WindowsChildRole> = st.verified.keys().copied().collect();
    for role in roles {
        let Some(target) = st.verified.get(&role) else {
            continue;
        };
        let verified_ok =
            verify_binary_ancestors_and_file(&target.bin_path, target.protected_profile)
                .and_then(|bin| bin.sha256_digest())
                .is_ok_and(|digest| digest == target.sha256);
        if !verified_ok {
            tracing::warn!(
                role = %role_key(role),
                "refusing to reapply child WFP egress permit after binary verification failed"
            );
            st.verified.remove(&role);
            st.generations.remove(&role);
            let _ = st.registry.release(role_key(role));
        }
    }
}

fn reconcile_with_retry(state: &Arc<Mutex<ChildPermitState>>, stop: &AtomicBool) {
    let max_attempts = grdr_sensor_windows::windows_sensor_limits()
        .map_or(3, |l| l.wfp_bfe_lag_rearm_max_attempts.max(1));
    for attempt in 0..max_attempts {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let outcome = match state.lock() {
            Ok(mut st) => {
                if let Err(err) = st.engine.reset_dynamic_session() {
                    Err(format!("reset dynamic WFP session: {err}"))
                } else {
                    prune_unverified_children(&mut st);
                    st.registry
                        .reconcile()
                        .map_err(|err| format!("WFP reconcile: {err}"))
                }
            }
            Err(_) => return,
        };
        match outcome {
            Ok(report) if report.failed.is_empty() => {
                tracing::info!(
                    reapplied = ?report.reapplied,
                    removed = report.removed_filters,
                    "reconciled child WFP egress permits after BFE restart"
                );
                return;
            }
            Ok(report) => {
                tracing::warn!(
                    failed = ?report.failed,
                    attempt = attempt.saturating_add(1),
                    "some child WFP egress permits failed reconciliation after BFE restart"
                );
                return;
            }
            Err(err) => {
                let shift = attempt.min(4);
                let delay_ms = RECONCILE_BASE_BACKOFF_MS.saturating_mul(1u64 << shift);
                tracing::warn!(
                    error = %err,
                    attempt = attempt.saturating_add(1),
                    delay_ms,
                    "child WFP reconcile failed after BFE restart; retrying"
                );
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
        }
    }
}

fn spawn_bfe_watch(
    state: Arc<Mutex<ChildPermitState>>,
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
                        reconcile_with_retry(&state, &stop);
                    }
                    Ok(Some(BfeTransition::Stopped)) => {
                        tracing::warn!("Base Filtering Engine stopped; awaiting restart");
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::warn!(error = %err, "BFE status watch error");
                        std::thread::sleep(Duration::from_millis(BFE_WATCH_POLL_MS.into()));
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

    #[test]
    fn protected_activation_fails_closed_when_wfp_not_applied() {
        let denied = AppliedWfpRules {
            applied: false,
            filter_ids: Vec::new(),
            detail: "FwpmEngineOpen0 denied (0x00000005)".into(),
        };
        assert!(require_protected_wfp_applied(&denied).is_err());
        let ok = AppliedWfpRules {
            applied: true,
            filter_ids: vec![1, 2],
            detail: "synced".into(),
        };
        assert!(require_protected_wfp_applied(&ok).is_ok());
    }

    #[test]
    fn lease_generation_prevents_stale_release_from_dropping_newer_permit() {
        assert!(should_release_for_generation(Some(2), 2));
        assert!(!should_release_for_generation(Some(2), 1));
        assert!(!should_release_for_generation(None, 1));
    }
}
