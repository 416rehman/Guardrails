// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Once-per-target OS containment execution on blocked sensor events (`#566`).
//!
//! Stops a blocked session's containment boundary (Windows Job Object, Linux cgroup v2 subtree,
//! or macOS ES process tree) or moves an offending binary into an inert quarantine directory at
//! most once per target, returning P8-safe [`ReceiptResponseAction`] metadata for signing.

use std::collections::{BTreeSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use grdr_model::{ReceiptResponseAction, receipt_target_fingerprint};
use grdr_sensor_macos::{ProcessTreeKey, terminate_es_tree_members};
use grdr_sensor_windows::WinJobObjectHandle;
use grdr_wire::messages::DecideRequestFrame;

use crate::types::DaemonData;

const MAX_EXECUTED_RESPONSE_TARGETS: usize = 4_096;
const QUARANTINE_COPY_CAP_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum SensorResponsePolicy {
    Disabled,
    #[default]
    StopSubtree,
    QuarantineFile {
        quarantine_dir: PathBuf,
    },
    StopSubtreeAndQuarantineFile {
        quarantine_dir: PathBuf,
    },
}

impl SensorResponsePolicy {
    pub(crate) fn from_env(data_dir: &Path) -> Self {
        let mode = std::env::var("GRDR_SENSOR_RESPONSE")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let quarantine_dir = std::env::var_os("GRDR_SENSOR_QUARANTINE_DIR")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| data_dir.join("quarantine"));
        match mode.as_str() {
            "off" | "disabled" => Self::Disabled,
            "quarantine" | "quarantine_file" => Self::QuarantineFile { quarantine_dir },
            "both" | "stop_and_quarantine" => Self::StopSubtreeAndQuarantineFile { quarantine_dir },
            _ => Self::StopSubtree,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum ProcessContainmentTarget {
    WindowsJob {
        session_id: String,
        job_name: String,
        handle: Arc<WinJobObjectHandle>,
    },
    LinuxCgroupV2 {
        cgroup_dir: PathBuf,
        cgroup_root: PathBuf,
    },
    MacOsEsTree {
        session_id: String,
        members: Vec<ProcessTreeKey>,
    },
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SensorContainmentTarget {
    pub(crate) process: Option<ProcessContainmentTarget>,
    pub(crate) executable_path: Option<PathBuf>,
}

pub(crate) trait SensorResponseBackend: Send + Sync + std::fmt::Debug {
    fn stop_windows_job(
        &self,
        session_id: &str,
        job_name: &str,
        handle: &WinJobObjectHandle,
    ) -> Result<(), String>;
    fn stop_linux_cgroup(&self, cgroup_dir: &Path, cgroup_root: &Path) -> Result<(), String>;
    fn stop_macos_es_tree(
        &self,
        session_id: &str,
        members: &[ProcessTreeKey],
    ) -> Result<(), String>;
    fn quarantine_file(&self, source_path: &Path, quarantine_dir: &Path)
    -> Result<PathBuf, String>;
}

#[derive(Debug, Default)]
pub(crate) struct OsSensorResponseBackend;

#[derive(Debug, Clone, Default)]
pub(crate) struct SensorResponseTracker {
    executed: BTreeSet<String>,
    order: VecDeque<String>,
}

impl SensorResponseTracker {
    pub(crate) fn claim_target(&mut self, key: &str) -> bool {
        if self.executed.contains(key) {
            return false;
        }
        if self.order.len() >= MAX_EXECUTED_RESPONSE_TARGETS
            && let Some(oldest) = self.order.pop_front()
        {
            self.executed.remove(&oldest);
        }
        let owned = key.to_owned();
        self.order.push_back(owned.clone());
        self.executed.insert(owned);
        true
    }
}

impl SensorResponseBackend for OsSensorResponseBackend {
    fn stop_windows_job(
        &self,
        _session_id: &str,
        _job_name: &str,
        handle: &WinJobObjectHandle,
    ) -> Result<(), String> {
        handle.terminate(1).map_err(|err| err.to_string())
    }

    fn stop_linux_cgroup(&self, cgroup_dir: &Path, cgroup_root: &Path) -> Result<(), String> {
        grdr_sandbox_engine::linux::stop_cgroup_v2_subtree(cgroup_dir, cgroup_root)
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    fn stop_macos_es_tree(
        &self,
        _session_id: &str,
        members: &[ProcessTreeKey],
    ) -> Result<(), String> {
        terminate_es_tree_members(members)
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    fn quarantine_file(
        &self,
        source_path: &Path,
        quarantine_dir: &Path,
    ) -> Result<PathBuf, String> {
        quarantine_regular_file_inert(source_path, quarantine_dir)
    }
}

pub(crate) fn apply_block_response(
    guard: &mut DaemonData,
    _req: &DecideRequestFrame,
    target: Option<&SensorContainmentTarget>,
) -> Option<ReceiptResponseAction> {
    let target = target?;
    let policy = guard.sensor_response_policy.clone();
    let backend = Arc::clone(&guard.sensor_response_backend);
    match policy {
        SensorResponsePolicy::Disabled => None,
        SensorResponsePolicy::StopSubtree => target
            .process
            .as_ref()
            .map(|proc_target| execute_process_stop(guard, backend.as_ref(), proc_target)),
        SensorResponsePolicy::QuarantineFile { quarantine_dir } => target
            .executable_path
            .as_deref()
            .map(|exe| execute_quarantine(guard, backend.as_ref(), exe, &quarantine_dir)),
        SensorResponsePolicy::StopSubtreeAndQuarantineFile { quarantine_dir } => {
            let stop_rec = target
                .process
                .as_ref()
                .map(|proc_target| execute_process_stop(guard, backend.as_ref(), proc_target));
            let quar_rec = target
                .executable_path
                .as_deref()
                .map(|exe| execute_quarantine(guard, backend.as_ref(), exe, &quarantine_dir));
            match (stop_rec, quar_rec) {
                (Some(s), Some(q)) => Some(combine_actions(&s, &q)),
                (Some(s), None) => Some(s),
                (None, Some(q)) => Some(q),
                (None, None) => None,
            }
        }
    }
}

fn execute_process_stop(
    guard: &mut DaemonData,
    backend: &dyn SensorResponseBackend,
    proc_target: &ProcessContainmentTarget,
) -> ReceiptResponseAction {
    let (action_name, target_key) = match proc_target {
        ProcessContainmentTarget::WindowsJob {
            session_id,
            job_name,
            ..
        } => ("stop-win-job", format!("win_job:{session_id}:{job_name}")),
        ProcessContainmentTarget::LinuxCgroupV2 { cgroup_dir, .. } => {
            ("stop-cgroup-v2", format!("cgroup:{}", cgroup_dir.display()))
        }
        ProcessContainmentTarget::MacOsEsTree { session_id, .. } => {
            ("stop-es-tree", format!("es_tree:{session_id}"))
        }
    };

    let status = if !guard.sensor_response_tracker.claim_target(&target_key) {
        "already-executed".to_owned()
    } else {
        let res = match proc_target {
            ProcessContainmentTarget::WindowsJob {
                session_id,
                job_name,
                handle,
            } => backend.stop_windows_job(session_id, job_name, handle),
            ProcessContainmentTarget::LinuxCgroupV2 {
                cgroup_dir,
                cgroup_root,
            } => backend.stop_linux_cgroup(cgroup_dir, cgroup_root),
            ProcessContainmentTarget::MacOsEsTree {
                session_id,
                members,
            } => backend.stop_macos_es_tree(session_id, members),
        };
        match res {
            Ok(()) => "executed".to_owned(),
            Err(err) => {
                tracing::warn!(action = action_name, error = %err, "sensor block response failed");
                "failed".to_owned()
            }
        }
    };

    ReceiptResponseAction {
        action: action_name.to_owned(),
        target: receipt_target_fingerprint(&target_key),
        status,
    }
}

fn execute_quarantine(
    guard: &mut DaemonData,
    backend: &dyn SensorResponseBackend,
    source_path: &Path,
    quarantine_dir: &Path,
) -> ReceiptResponseAction {
    let normalized = source_path.to_string_lossy();
    let target_key = format!("quarantine:{normalized}");
    let status = if !guard.sensor_response_tracker.claim_target(&target_key) {
        "already-executed".to_owned()
    } else {
        match backend.quarantine_file(source_path, quarantine_dir) {
            Ok(_) => "executed".to_owned(),
            Err(err) => {
                tracing::warn!(error = %err, "sensor quarantine response failed");
                "failed".to_owned()
            }
        }
    };

    ReceiptResponseAction {
        action: "quarantine-file".to_owned(),
        target: receipt_target_fingerprint(&target_key),
        status,
    }
}

fn combine_actions(
    stop: &ReceiptResponseAction,
    quarantine: &ReceiptResponseAction,
) -> ReceiptResponseAction {
    let status = if stop.status == "executed" || quarantine.status == "executed" {
        "executed"
    } else if stop.status == "already-executed" && quarantine.status == "already-executed" {
        "already-executed"
    } else {
        "partial"
    };
    ReceiptResponseAction {
        action: "stop-and-quarantine".to_owned(),
        target: format!("{}+{}", stop.target, quarantine.target),
        status: status.to_owned(),
    }
}

fn quarantine_regular_file_inert(
    source_path: &Path,
    quarantine_dir: &Path,
) -> Result<PathBuf, String> {
    let src_meta = fs::symlink_metadata(source_path)
        .map_err(|err| format!("inspect quarantine source: {err}"))?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_file() {
        return Err("quarantine refuses symlink or non-regular file".to_owned());
    }
    if src_meta.len() > QUARANTINE_COPY_CAP_BYTES {
        return Err("quarantine source exceeds copy bound".to_owned());
    }

    ensure_secure_quarantine_dir(quarantine_dir)?;
    let raw_stem = source_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artefact");
    let safe_stem: String = raw_stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    let dest = quarantine_dir.join(format!(
        "{safe_stem}-{}.quarantined",
        uuid::Uuid::now_v7().simple()
    ));

    if fs::rename(source_path, &dest).is_err() {
        let bytes = read_regular_nofollow_bounded(source_path, src_meta.len())?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        let mut out = opts
            .open(&dest)
            .map_err(|err| format!("create quarantine copy: {err}"))?;
        out.write_all(&bytes)
            .and_then(|()| out.sync_all())
            .map_err(|err| format!("write quarantine copy: {err}"))?;
        fs::remove_file(source_path)
            .map_err(|err| format!("unlink original after quarantine copy: {err}"))?;
    }

    mark_inert(&dest)?;
    Ok(dest)
}

fn ensure_secure_quarantine_dir(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|err| format!("create quarantine dir: {err}"))?;
    }
    let meta = fs::symlink_metadata(dir).map_err(|err| format!("inspect quarantine dir: {err}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err("quarantine directory must not be a symlink".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|err| format!("set quarantine dir mode: {err}"))?;
    }
    Ok(())
}

fn read_regular_nofollow_bounded(path: &Path, expected_len: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts
        .open(path)
        .map_err(|err| format!("open source for quarantine: {err}"))?;
    let meta = file
        .metadata()
        .map_err(|err| format!("stat opened quarantine source: {err}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() != expected_len {
        return Err("quarantine source changed or became symlink".to_owned());
    }
    let mut out = Vec::new();
    file.take(QUARANTINE_COPY_CAP_BYTES.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|err| format!("read quarantine source: {err}"))?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > QUARANTINE_COPY_CAP_BYTES {
        return Err("quarantine source grew past limit".to_owned());
    }
    Ok(out)
}

fn mark_inert(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o000))
            .map_err(|err| format!("strip execute bits on quarantined file: {err}"))?;
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(path)
            .map_err(|err| format!("inspect quarantined file permissions: {err}"))?
            .permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms)
            .map_err(|err| format!("mark quarantined file read-only: {err}"))?;
    }
    Ok(())
}
