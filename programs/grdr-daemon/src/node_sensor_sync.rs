// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

//! Linux kernel node runtime checks and map synchronization helpers: initial PID namespace
//! detection, active BPF LSM check, A3 agent-store inode discovery, CRI session cgroup
//! reconciliation, and eBPF ring drop delta reporting.

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use grdr_sensor_linux::a3_store_watch::default_agent_store_watchlist;
use grdr_sensor_linux::kernel_abi::{ProtectedInodeKey, RING_CHANNEL_COUNT};
use grdr_sensor_linux::kernel_attach::{AttachReport, SkipReason};
use grdr_sensor_linux::kernel_maps::{KernelRings, PolicyMaps};
use grdr_sensor_linux::{LinuxSensor, SensorError};

use crate::sensor_health::{SensorCoverage, SensorReason, SensorReasonCode};

/// Linux `PROC_PID_INIT_INO` (`include/linux/proc_ns.h`). Only processes in the initial PID
/// namespace observe this inode number on `/proc/self/ns/pid`.
const PROC_PID_INIT_INO: u64 = 0xEFFF_FFFC;
const SELF_PID_NS_PATH: &str = "/proc/self/ns/pid";
const SECURITY_LSM_PATH: &str = "/sys/kernel/security/lsm";
const MAX_HOME_DIRS: usize = 256;
const LSM_BPF_PRIMARY: &str = "lsm_bpf";
const LSM_BPF_KERNEL_FLAG: &str = "lsm_bpf_kernel_flag";
const RING_CHANNEL_NAMES: [&str; RING_CHANNEL_COUNT] = [
    "exec_events",
    "file_events",
    "net_events",
    "ipc_events",
    "health_events",
];

pub(crate) const fn is_initial_pid_namespace_ino(ino: u64) -> bool {
    ino == PROC_PID_INIT_INO
}

/// The tgid the kernel programs protect: this daemon, when it runs in the initial PID namespace.
/// Zero means it runs inside a child PID namespace, so neither self-protection nor pid lookups work.
pub(crate) fn protected_tgid() -> u32 {
    let in_initial_namespace = std::fs::metadata(SELF_PID_NS_PATH)
        .is_ok_and(|meta| is_initial_pid_namespace_ino(meta.ino()));
    if in_initial_namespace {
        std::process::id()
    } else {
        0
    }
}

pub(crate) fn lsm_list_has_bpf(contents: &str) -> bool {
    contents.split(',').any(|entry| entry.trim() == "bpf")
}

pub(crate) fn bpf_lsm_active() -> bool {
    std::fs::read_to_string(SECURITY_LSM_PATH).is_ok_and(|contents| lsm_list_has_bpf(&contents))
}

fn sibling_lsm_bpf_variant(program: &str) -> Option<&'static str> {
    match program {
        LSM_BPF_PRIMARY => Some(LSM_BPF_KERNEL_FLAG),
        LSM_BPF_KERNEL_FLAG => Some(LSM_BPF_PRIMARY),
        _ => None,
    }
}

/// Filters out the expected `HookSignatureDiffers` skip on the mutually exclusive `lsm_bpf` /
/// `lsm_bpf_kernel_flag` sibling when the matching variant attached cleanly.
pub(crate) fn unexpected_skipped_programs(report: &AttachReport) -> Vec<String> {
    let attached: BTreeSet<&str> = report.attached().collect();
    report
        .skipped()
        .filter(|&(program, reason)| {
            !(reason == SkipReason::HookSignatureDiffers
                && sibling_lsm_bpf_variant(program)
                    .is_some_and(|sibling| attached.contains(sibling)))
        })
        .map(|(program, reason)| format!("{program}: {reason:?}"))
        .collect()
}

pub(crate) fn kernel_coverage(skipped: &[String], bpf_lsm_is_active: bool) -> SensorCoverage {
    if !skipped.is_empty() {
        let detail = if bpf_lsm_is_active {
            skipped.join(", ")
        } else {
            format!(
                "bpf absent from /sys/kernel/security/lsm; {}",
                skipped.join(", ")
            )
        };
        SensorCoverage::Reduced(SensorReason::with_detail(
            SensorReasonCode::KernelProgramsSkipped,
            &detail,
        ))
    } else if !bpf_lsm_is_active {
        SensorCoverage::Reduced(SensorReason::with_detail(
            SensorReasonCode::BpfLsmInactive,
            "bpf absent from /sys/kernel/security/lsm",
        ))
    } else {
        SensorCoverage::Full
    }
}

fn push_real_dir(dirs: &mut Vec<PathBuf>, candidate: PathBuf) {
    if dirs.len() >= MAX_HOME_DIRS || dirs.contains(&candidate) {
        return;
    }
    if let Ok(meta) = std::fs::symlink_metadata(&candidate)
        && !meta.file_type().is_symlink()
        && meta.is_dir()
    {
        dirs.push(candidate);
    }
}

pub(crate) fn discover_host_home_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    push_real_dir(&mut dirs, PathBuf::from("/root"));
    if let Ok(entries) = std::fs::read_dir(Path::new("/home")) {
        for entry in entries.flatten() {
            if dirs.len() >= MAX_HOME_DIRS {
                break;
            }
            push_real_dir(&mut dirs, entry.path());
        }
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        push_real_dir(&mut dirs, PathBuf::from(home));
    }
    dirs
}

/// Clears stale watched agent-store inodes from `protected_inodes` before registering newly
/// discovered inodes so atomic temp-file + rename saves cannot exhaust the bounded BPF map.
fn reconcile_watched_store_inodes<T>(
    watched: &mut BTreeSet<(u64, u64)>,
    discovered: &[(u64, u64, String)],
    context: &mut T,
    unwatch: impl Fn(&mut T, ProtectedInodeKey) -> Result<(), SensorError>,
    watch: impl Fn(&mut T, ProtectedInodeKey) -> Result<(), SensorError>,
) {
    let live: BTreeSet<(u64, u64)> = discovered.iter().map(|&(dev, ino, _)| (dev, ino)).collect();
    let stale: Vec<(u64, u64)> = watched.difference(&live).copied().collect();
    for (dev, ino) in stale {
        match unwatch(context, ProtectedInodeKey { dev, ino }) {
            Ok(()) => {
                watched.remove(&(dev, ino));
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    dev,
                    ino,
                    "unwatching stale agent-store inode failed"
                );
            }
        }
    }
    for &(dev, ino) in &live {
        if watched.contains(&(dev, ino)) {
            continue;
        }
        match watch(context, ProtectedInodeKey { dev, ino }) {
            Ok(()) => {
                watched.insert((dev, ino));
            }
            Err(err) => {
                tracing::warn!(error = %err, dev, ino, "watching agent-store inode failed");
            }
        }
    }
}

/// Discovers existing agent-store files on the host, reconciles `protected_inodes` watch flags
/// (unwatching stale/replaced inodes before inserting new ones), prunes dead unmanaged agent PIDs,
/// and loads the `(dev, ino) -> full path` table into `LinuxSensor` for A3 infostealer matching.
pub(crate) fn sync_watched_agent_stores(
    maps: &Mutex<PolicyMaps>,
    sensor: &mut LinuxSensor<KernelRings>,
    watched_inodes: &mut BTreeSet<(u64, u64)>,
) {
    let homes = discover_host_home_dirs();
    let discovered = default_agent_store_watchlist().discover_store_inodes(&homes);
    if (!discovered.is_empty() || !watched_inodes.is_empty())
        && let Ok(mut guard) = maps.lock()
    {
        reconcile_watched_store_inodes(
            watched_inodes,
            &discovered,
            &mut *guard,
            PolicyMaps::unwatch_store_inode,
            PolicyMaps::watch_store_inode,
        );
    }
    sensor.prune_dead_agent_pids();
    sensor.sync_watched_store_inodes(discovered);
}

/// Removes exited container cgroups from `session_cgroups` before marking newly active ones so
/// container churn cannot saturate the bounded map, and returns a coverage-gap fault if any active
/// cgroup failed to mark.
pub(crate) fn reconcile_session_cgroups<T>(
    marked: &mut BTreeSet<u64>,
    live: &BTreeSet<u64>,
    context: &mut T,
    unmark: impl Fn(&mut T, u64) -> Result<(), SensorError>,
    mark: impl Fn(&mut T, u64) -> Result<(), SensorError>,
) -> Option<SensorReason> {
    let stale: Vec<u64> = marked.difference(live).copied().collect();
    for cgroup_id in stale {
        match unmark(context, cgroup_id) {
            Ok(()) => {
                marked.remove(&cgroup_id);
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    cgroup_id,
                    "unmarking exited session cgroup failed"
                );
            }
        }
    }
    let mut first_mark_err: Option<String> = None;
    for &cgroup_id in live {
        if marked.contains(&cgroup_id) {
            continue;
        }
        match mark(context, cgroup_id) {
            Ok(()) => {
                marked.insert(cgroup_id);
            }
            Err(err) => {
                tracing::warn!(error = %err, cgroup_id, "marking the session cgroup failed");
                if first_mark_err.is_none() {
                    first_mark_err = Some(err.to_string());
                }
            }
        }
    }
    first_mark_err
        .map(|detail| SensorReason::with_detail(SensorReasonCode::SessionCgroupMarkFailed, &detail))
}

pub(crate) fn check_ring_drop_delta(
    previous: &mut [u64; RING_CHANNEL_COUNT],
    current: [u64; RING_CHANNEL_COUNT],
) -> Option<SensorReason> {
    let mut deltas = Vec::new();
    for (idx, (&prev, &cur)) in previous.iter().zip(current.iter()).enumerate() {
        let delta = cur.saturating_sub(prev);
        if delta > 0 {
            let name = RING_CHANNEL_NAMES.get(idx).copied().unwrap_or("ring");
            deltas.push(format!("{name}=+{delta} (total={cur})"));
        }
    }
    *previous = current;
    if deltas.is_empty() {
        None
    } else {
        Some(SensorReason::with_detail(
            SensorReasonCode::RingBufferDrops,
            &deltas.join(", "),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_pid_namespace_check_matches_only_proc_pid_init_ino() {
        assert!(is_initial_pid_namespace_ino(0xEFFF_FFFC));
        assert!(!is_initial_pid_namespace_ino(0xF000_0001));
        assert!(!is_initial_pid_namespace_ino(1));
        assert!(!is_initial_pid_namespace_ino(0));
    }

    #[test]
    fn inactive_bpf_lsm_reduces_kernel_coverage_even_without_skipped_programs() {
        assert!(lsm_list_has_bpf("lockdown,capability,landlock,bpf"));
        assert!(!lsm_list_has_bpf("lockdown,capability,landlock,apparmor"));
        assert_eq!(kernel_coverage(&[], true), SensorCoverage::Full);

        let SensorCoverage::Reduced(reason) = kernel_coverage(&[], false) else {
            panic!("inactive BPF LSM must reduce kernel coverage");
        };
        assert_eq!(reason.code, SensorReasonCode::BpfLsmInactive);
    }

    #[test]
    fn sibling_lsm_bpf_variant_skip_allows_full_coverage_only_when_other_attached() {
        use grdr_sensor_linux::kernel_attach::{ProgramReport, ProgramState};

        let attached_entry = |name: &str| ProgramReport {
            program: name.to_string(),
            state: ProgramState::Attached {
                pinned_as: PathBuf::from(format!("/sys/fs/bpf/grdr/links/{name}__gen0")),
            },
        };
        let skipped_entry = |name: &str, reason: SkipReason| ProgramReport {
            program: name.to_string(),
            state: ProgramState::Skipped(reason),
        };

        for (attached_name, skipped_name) in [
            (LSM_BPF_PRIMARY, LSM_BPF_KERNEL_FLAG),
            (LSM_BPF_KERNEL_FLAG, LSM_BPF_PRIMARY),
        ] {
            let report = AttachReport {
                generation: 0,
                programs: vec![
                    attached_entry("lsm_file_open"),
                    attached_entry(attached_name),
                    skipped_entry(skipped_name, SkipReason::HookSignatureDiffers),
                ],
            };
            let skipped = unexpected_skipped_programs(&report);
            assert!(skipped.is_empty(), "{skipped:?}");
            assert_eq!(kernel_coverage(&skipped, true), SensorCoverage::Full);
        }

        let both_skipped = AttachReport {
            generation: 0,
            programs: vec![
                attached_entry("lsm_file_open"),
                skipped_entry(LSM_BPF_PRIMARY, SkipReason::HookSignatureDiffers),
                skipped_entry(LSM_BPF_KERNEL_FLAG, SkipReason::HookSignatureDiffers),
            ],
        };
        let dual_skipped = unexpected_skipped_programs(&both_skipped);
        assert_eq!(dual_skipped.len(), 2);
        let SensorCoverage::Reduced(reason) = kernel_coverage(&dual_skipped, true) else {
            panic!("skipping both lsm_bpf variants must reduce coverage");
        };
        assert_eq!(reason.code, SensorReasonCode::KernelProgramsSkipped);

        let genuine_skip = AttachReport {
            generation: 0,
            programs: vec![
                attached_entry(LSM_BPF_PRIMARY),
                skipped_entry(LSM_BPF_KERNEL_FLAG, SkipReason::HookSignatureDiffers),
                skipped_entry("lsm_file_open", SkipReason::HookAbsentFromKernel),
            ],
        };
        let unexpected = unexpected_skipped_programs(&genuine_skip);
        assert_eq!(unexpected, vec!["lsm_file_open: HookAbsentFromKernel"]);
        let SensorCoverage::Reduced(reason) = kernel_coverage(&unexpected, true) else {
            panic!("a genuine hook skip must still reduce coverage");
        };
        assert_eq!(reason.code, SensorReasonCode::KernelProgramsSkipped);
        assert!(reason.detail.contains("lsm_file_open"));
    }

    #[test]
    fn reconcile_session_cgroups_unmarks_exited_before_marking_new_and_reports_faults() {
        let mut marked: BTreeSet<u64> = [10, 20].into_iter().collect();
        let live: BTreeSet<u64> = [20, 30].into_iter().collect();
        let mut ops = Vec::new();
        let fault = reconcile_session_cgroups(
            &mut marked,
            &live,
            &mut ops,
            |ops, cg| {
                ops.push(("unmark", cg));
                Ok(())
            },
            |ops, cg| {
                ops.push(("mark", cg));
                Ok(())
            },
        );
        assert_eq!(fault, None);
        assert_eq!(ops, vec![("unmark", 10), ("mark", 30)]);
        assert_eq!(marked, live);

        let next_live: BTreeSet<u64> = [20, 30, 40].into_iter().collect();
        let fault = reconcile_session_cgroups(
            &mut marked,
            &next_live,
            &mut (),
            |_, _| Ok(()),
            |_, _| {
                Err(SensorError::KernelProbe {
                    path: "session_cgroups".into(),
                    detail: "E2BIG".into(),
                })
            },
        )
        .expect("mark failure must produce a coverage-gap fault");
        assert_eq!(fault.code, SensorReasonCode::SessionCgroupMarkFailed);
        assert!(fault.detail.contains("E2BIG"));
        assert!(!marked.contains(&40));
    }

    #[test]
    fn ring_drop_delta_surfaces_increases_and_clears_when_stable() {
        let mut prev = [0u64; RING_CHANNEL_COUNT];
        assert_eq!(
            check_ring_drop_delta(&mut prev, [0; RING_CHANNEL_COUNT]),
            None
        );

        let fault = check_ring_drop_delta(&mut prev, [0, 3, 0, 1, 0])
            .expect("increased drops must surface a reduced coverage reason");
        assert_eq!(fault.code, SensorReasonCode::RingBufferDrops);
        assert!(fault.detail.contains("file_events=+3 (total=3)"));
        assert!(fault.detail.contains("ipc_events=+1 (total=1)"));

        assert_eq!(check_ring_drop_delta(&mut prev, [0, 3, 0, 1, 0]), None);
    }

    #[test]
    fn reconcile_watched_store_inodes_unwatches_replaced_inodes_before_inserting_new() {
        let mut watched: BTreeSet<(u64, u64)> = [(8, 100), (8, 200)].into_iter().collect();
        let discovered = vec![
            (8, 200, "/home/dev/.codex/auth.json".to_string()),
            (8, 300, "/home/dev/.claude.json".to_string()),
        ];
        let mut ops = Vec::new();
        reconcile_watched_store_inodes(
            &mut watched,
            &discovered,
            &mut ops,
            |ops, key| {
                ops.push(("unwatch", key.dev, key.ino));
                Ok(())
            },
            |ops, key| {
                ops.push(("watch", key.dev, key.ino));
                Ok(())
            },
        );
        assert_eq!(ops, vec![("unwatch", 8, 100), ("watch", 8, 300)]);
        assert_eq!(watched, [(8, 200), (8, 300)].into_iter().collect());

        reconcile_watched_store_inodes(
            &mut watched,
            &[],
            &mut (),
            |_, _| {
                Err(SensorError::KernelProbe {
                    path: "protected_inodes".into(),
                    detail: "EIO".into(),
                })
            },
            |_, _| Ok(()),
        );
        assert_eq!(watched, [(8, 200), (8, 300)].into_iter().collect());
    }
}
