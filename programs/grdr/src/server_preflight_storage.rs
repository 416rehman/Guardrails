// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::time::UNIX_EPOCH;

use uuid::Uuid;

use grdr_ports::ProfileKind;

use crate::fs_safe;
use crate::server_preflight::disk_probes::disk_res;
use crate::server_preflight::probe_types::{PreflightThresholds, ProbeOutcomeKind, RawProbeResult};

const SECS_PER_DAY: i64 = 86_400;
const SECS_PER_HOUR: u64 = 3_600;
const SECS_PER_MINUTE: u64 = 60;

enum BackupRecency {
    NoneFound,
    FutureTimestamp { mtime_s: i64 },
    AgeSeconds(u64),
}

pub fn probe_backup_and_drill(
    profile: ProfileKind,
    backup_dir: Option<&Path>,
    data_dir: Option<&Path>,
    drill_marker: Option<&Path>,
    thresholds: &PreflightThresholds,
    now_unix_s: i64,
) -> Vec<RawProbeResult> {
    let mut out = Vec::new();
    if let Some(dir) = backup_dir {
        if let Err(err) = fs_safe::reject_symlinks_on_existing_prefixes(dir) {
            out.push(disk_res(
                "PF-10",
                "backup_recency",
                ProbeOutcomeKind::Fail,
                format!("Backup directory `{}` rejected: {err}", dir.display()),
                Some("Point --backup-dir at a real, symlink-free directory."),
            ));
            return out;
        }
        match fs::symlink_metadata(dir) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {
                let max_age_s = match profile {
                    ProfileKind::Embedded => thresholds
                        .sqlite_backup_max_age_minutes
                        .saturating_mul(SECS_PER_MINUTE),
                    ProfileKind::Ha | ProfileKind::Distributed => thresholds
                        .backup_max_age_hours
                        .saturating_mul(SECS_PER_HOUR),
                };
                match inspect_newest_backup(dir, now_unix_s) {
                    BackupRecency::FutureTimestamp { mtime_s } => out.push(disk_res(
                        "PF-10",
                        "backup_recency",
                        ProbeOutcomeKind::Fail,
                        format!(
                            "Latest backup in `{}` has future mtime ({mtime_s} > {now_unix_s}).",
                            dir.display()
                        ),
                        Some("Synchronize host clock or verify backup artifact timestamps."),
                    )),
                    BackupRecency::AgeSeconds(age_s) if age_s > max_age_s => out.push(disk_res(
                        "PF-10",
                        "backup_recency",
                        ProbeOutcomeKind::Fail,
                        format!(
                            "Latest backup in `{}` is {age_s}s old (limit {max_age_s}s).",
                            dir.display()
                        ),
                        Some("Run backup job immediately and inspect WAL archiving (RB-05)."),
                    )),
                    BackupRecency::AgeSeconds(age_s) => out.push(disk_res(
                        "PF-10",
                        "backup_recency",
                        ProbeOutcomeKind::Pass,
                        format!(
                            "Latest backup in `{}` is {age_s}s old (limit {max_age_s}s).",
                            dir.display()
                        ),
                        None,
                    )),
                    BackupRecency::NoneFound => out.push(disk_res(
                        "PF-10",
                        "backup_recency",
                        ProbeOutcomeKind::Warn,
                        format!(
                            "No completed backup artifacts found yet in `{}`.",
                            dir.display()
                        ),
                        Some("Execute initial backup and restore drill."),
                    )),
                }
            }
            Ok(_) => out.push(disk_res(
                "PF-10",
                "backup_recency",
                ProbeOutcomeKind::Fail,
                format!(
                    "Backup path `{}` is a symlink or non-directory.",
                    dir.display()
                ),
                Some("Replace symlink with an owned non-symlink backup directory."),
            )),
            Err(err) if err.kind() == ErrorKind::NotFound => out.push(disk_res(
                "PF-10",
                "backup_recency",
                ProbeOutcomeKind::Warn,
                format!("Backup directory `{}` does not exist yet.", dir.display()),
                Some("Initialize backup target before production cutover."),
            )),
            Err(err) => out.push(disk_res(
                "PF-10",
                "backup_recency",
                ProbeOutcomeKind::Fail,
                format!(
                    "Failed inspecting backup directory `{}`: {err}",
                    dir.display()
                ),
                Some("Verify backup directory permissions and filesystem health."),
            )),
        }
    }

    if let Some(explicit) = drill_marker {
        evaluate_explicit_drill_marker(explicit, thresholds, now_unix_s, &mut out);
        return out;
    }

    let discovered = backup_dir
        .map(|d| d.join("restore-drill.json"))
        .filter(|p| fs::symlink_metadata(p).is_ok())
        .or_else(|| {
            data_dir
                .map(|d| d.join("restore-drill.json"))
                .filter(|p| fs::symlink_metadata(p).is_ok())
        });

    if let Some(marker_path) = discovered {
        evaluate_restore_drill_marker(&marker_path, thresholds, now_unix_s, &mut out);
    } else if backup_dir.is_some() {
        out.push(disk_res(
            "PF-11",
            "restore_drill_age",
            ProbeOutcomeKind::Warn,
            "No restore-drill.json record found in backup directory.".into(),
            Some("Run `grdr server restore-drill` before enabling production traffic."),
        ));
    }
    out
}

fn evaluate_explicit_drill_marker(
    path: &Path,
    thresholds: &PreflightThresholds,
    now_unix_s: i64,
    out: &mut Vec<RawProbeResult>,
) {
    match fs::symlink_metadata(path) {
        Ok(_) => evaluate_restore_drill_marker(path, thresholds, now_unix_s, out),
        Err(err) if err.kind() == ErrorKind::NotFound => out.push(disk_res(
            "PF-11",
            "restore_drill_age",
            ProbeOutcomeKind::Fail,
            format!(
                "Specified --restore-drill-marker file `{}` does not exist.",
                path.display()
            ),
            Some("Execute `grdr server restore-drill` and record signed marker."),
        )),
        Err(err) => out.push(disk_res(
            "PF-11",
            "restore_drill_age",
            ProbeOutcomeKind::Fail,
            format!(
                "Failed inspecting --restore-drill-marker `{}`: {err}",
                path.display()
            ),
            Some("Verify permissions on specified --restore-drill-marker."),
        )),
    }
}

fn evaluate_restore_drill_marker(
    path: &Path,
    thresholds: &PreflightThresholds,
    now_unix_s: i64,
    out: &mut Vec<RawProbeResult>,
) {
    let raw = match fs_safe::read_bounded_regular(path, thresholds.max_drill_marker_bytes) {
        Ok(b) => b,
        Err(err) => {
            out.push(disk_res(
                "PF-11",
                "restore_drill_age",
                ProbeOutcomeKind::Fail,
                format!("Failed safely reading `{}`: {err}", path.display()),
                Some("Regenerate restore-drill.json as a bounded regular file."),
            ));
            return;
        }
    };
    let parsed_ts = std::str::from_utf8(&raw)
        .ok()
        .and_then(|txt| serde_json::from_str::<serde_json::Value>(txt).ok())
        .and_then(|val| {
            val.get("completed_at")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .and_then(|s| s.parse::<jiff::Timestamp>().ok())
        .map(|t| t.as_second());

    let Some(completed_s) = parsed_ts else {
        out.push(disk_res(
            "PF-11",
            "restore_drill_age",
            ProbeOutcomeKind::Fail,
            format!(
                "Restore drill marker `{}` has missing, corrupt, or non-RFC3339 completed_at timestamp.",
                path.display()
            ),
            Some("Regenerate restore-drill.json using `grdr server restore-drill`."),
        ));
        return;
    };
    if completed_s > now_unix_s {
        out.push(disk_res(
            "PF-11",
            "restore_drill_age",
            ProbeOutcomeKind::Fail,
            format!(
                "Restore drill marker `{}` completed_at timestamp ({completed_s}) exceeds host clock ({now_unix_s}).",
                path.display()
            ),
            Some("Synchronize clocks or regenerate restore-drill.json with valid UTC timestamp."),
        ));
        return;
    }
    let age_days =
        u64::try_from(now_unix_s.saturating_sub(completed_s) / SECS_PER_DAY).unwrap_or(0);
    if age_days >= thresholds.restore_drill_fail_days {
        out.push(disk_res(
            "PF-11",
            "restore_drill_age",
            ProbeOutcomeKind::Fail,
            format!(
                "Last restore drill is {age_days}d old (>= {}d fail limit).",
                thresholds.restore_drill_fail_days
            ),
            Some("Execute quarterly `grdr server restore-drill`."),
        ));
    } else if age_days >= thresholds.restore_drill_warn_days {
        out.push(disk_res(
            "PF-11",
            "restore_drill_age",
            ProbeOutcomeKind::Warn,
            format!(
                "Last restore drill is {age_days}d old (>= {}d warn limit).",
                thresholds.restore_drill_warn_days
            ),
            Some("Schedule `grdr server restore-drill`."),
        ));
    } else {
        out.push(disk_res(
            "PF-11",
            "restore_drill_age",
            ProbeOutcomeKind::Pass,
            format!("Last restore drill is {age_days}d old."),
            None,
        ));
    }
}

fn inspect_newest_backup(dir: &Path, now_unix_s: i64) -> BackupRecency {
    let Ok(entries) = fs::read_dir(dir) else {
        return BackupRecency::NoneFound;
    };
    let mut newest_s: Option<i64> = None;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') || name_str == "restore-drill.json" {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if let Ok(mod_time) = meta.modified()
            && let Ok(dur) = mod_time.duration_since(UNIX_EPOCH)
            && let Ok(secs) = i64::try_from(dur.as_secs())
        {
            newest_s = Some(match newest_s {
                Some(prev) => prev.max(secs),
                None => secs,
            });
        }
    }
    match newest_s {
        None => BackupRecency::NoneFound,
        Some(s) if s > now_unix_s => BackupRecency::FutureTimestamp { mtime_s: s },
        Some(s) => BackupRecency::AgeSeconds(now_unix_s.abs_diff(s)),
    }
}

pub fn check_directory_writable(
    name: &'static str,
    dir: &Path,
    warn_if_missing: bool,
) -> RawProbeResult {
    if let Err(err) = fs_safe::reject_symlinks_on_existing_prefixes(dir) {
        return disk_res(
            "PF-02",
            name,
            ProbeOutcomeKind::Fail,
            format!("Directory `{}` refused: {err}", dir.display()),
            Some("Use a real symlink-free directory path."),
        );
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return disk_res(
                    "PF-02",
                    name,
                    ProbeOutcomeKind::Fail,
                    format!(
                        "Path `{}` is a symlink or is not a directory.",
                        dir.display()
                    ),
                    Some("Use a regular directory with no symlink/reparse components."),
                );
            }
            probe_directory_write(name, dir)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => RawProbeResult {
            id: "PF-02",
            name,
            kind: if warn_if_missing {
                ProbeOutcomeKind::Pass
            } else {
                ProbeOutcomeKind::Warn
            },
            err_slot: crate::server_preflight::probe_types::ErrCodeSlot::None,
            detail: format!(
                "Directory `{}` does not exist yet and will be initialized on start.",
                dir.display()
            ),
            remedy: None,
        },
        Err(err) => disk_res(
            "PF-02",
            name,
            ProbeOutcomeKind::Fail,
            format!("Failed inspecting directory `{}`: {err}", dir.display()),
            Some("Verify parent directory traversal and read permissions."),
        ),
    }
}

fn probe_directory_write(name: &'static str, dir: &Path) -> RawProbeResult {
    let probe = dir.join(format!(".grdr-preflight-{}", Uuid::now_v7().simple()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = match opts.open(&probe) {
        Ok(f) => f,
        Err(err) => {
            return disk_res(
                "PF-02",
                name,
                ProbeOutcomeKind::Fail,
                format!("Directory `{}` is not writable: {err}", dir.display()),
                Some("Grant directory ownership and write permissions to service user."),
            );
        }
    };
    let write_res = file.write_all(b"probe");
    drop(file);
    let remove_res = fs::remove_file(&probe);
    match (write_res, remove_res) {
        (Ok(()), Ok(())) => disk_res(
            "PF-02",
            name,
            ProbeOutcomeKind::Pass,
            format!("Directory `{}` exists and is writable.", dir.display()),
            None,
        ),
        (Err(write_err), Ok(())) => disk_res(
            "PF-02",
            name,
            ProbeOutcomeKind::Fail,
            format!(
                "Directory `{}` write probe failed: {write_err}",
                dir.display()
            ),
            Some("Verify free disk space and write permissions on directory."),
        ),
        (write_res, Err(rm_err)) => disk_res(
            "PF-02",
            name,
            ProbeOutcomeKind::Fail,
            format!(
                "Directory `{}` probe cleanup failed (`{}`): write={write_res:?}, unlink={rm_err}",
                dir.display(),
                probe.display()
            ),
            Some("Verify directory permissions allow unlinking temporary probe files."),
        ),
    }
}
