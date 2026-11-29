// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::path::Path;

use crate::fs_safe;
use crate::server_preflight::probe_types::{
    ErrCodeSlot, PreflightThresholds, ProbeOutcomeKind, RawProbeResult,
};

pub(super) fn disk_res(
    id: &'static str,
    name: &'static str,
    kind: ProbeOutcomeKind,
    detail: String,
    remedy: Option<&'static str>,
) -> RawProbeResult {
    RawProbeResult {
        id,
        name,
        kind,
        err_slot: if matches!(kind, ProbeOutcomeKind::Pass) {
            ErrCodeSlot::None
        } else {
            ErrCodeSlot::Storage
        },
        detail,
        remedy,
    }
}

pub fn evaluate_disk_headroom_bytes(
    label: &str,
    total_bytes: u64,
    avail_bytes: u64,
    min_pct: u64,
) -> RawProbeResult {
    if total_bytes == 0 {
        return disk_res(
            "PF-12",
            "disk_headroom",
            ProbeOutcomeKind::Fail,
            format!("Unable to compute disk headroom for `{label}` (zero total capacity)."),
            Some("Ensure volume is mounted and readable."),
        );
    }
    let free_pct = u128::from(avail_bytes)
        .saturating_mul(100)
        .checked_div(u128::from(total_bytes))
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);
    if free_pct < min_pct {
        disk_res(
            "PF-12",
            "disk_headroom",
            ProbeOutcomeKind::Fail,
            format!("Disk free space on `{label}` is {free_pct}% (< {min_pct}% required)."),
            Some("Expand volume or prune aged spool/cache segments before running upgrades."),
        )
    } else {
        disk_res(
            "PF-12",
            "disk_headroom",
            ProbeOutcomeKind::Pass,
            format!("Disk free space on `{label}` is {free_pct}% (>= {min_pct}%)."),
            None,
        )
    }
}

pub fn probe_disk_headroom(path: &Path, thresholds: &PreflightThresholds) -> RawProbeResult {
    let label = path.display().to_string();
    if let Err(err) = fs_safe::reject_symlinks_on_existing_prefixes(path) {
        return disk_res(
            "PF-12",
            "disk_headroom",
            ProbeOutcomeKind::Fail,
            format!("Disk headroom path `{label}` rejected: {err}"),
            Some("Provide a non-symlink directory for disk headroom checks."),
        );
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) => {
            let remedy = if err.kind() == std::io::ErrorKind::NotFound {
                "Create directory before running --check-disk preflight."
            } else {
                "Verify directory permissions before running --check-disk preflight."
            };
            return disk_res(
                "PF-12",
                "disk_headroom",
                ProbeOutcomeKind::Fail,
                format!("Cannot inspect disk headroom for `{label}`: {err}"),
                Some(remedy),
            );
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return disk_res(
            "PF-12",
            "disk_headroom",
            ProbeOutcomeKind::Fail,
            format!("Disk headroom target `{label}` must be a real non-symlink directory."),
            Some("Replace symlink or non-directory path with a real directory."),
        );
    }
    match query_fs_bytes(path) {
        Ok((total_bytes, avail_bytes)) => evaluate_disk_headroom_bytes(
            &label,
            total_bytes,
            avail_bytes,
            thresholds.disk_headroom_min_pct,
        ),
        Err(reason) => disk_res(
            "PF-12",
            "disk_headroom",
            ProbeOutcomeKind::Fail,
            format!("Failed querying filesystem headroom for `{label}`: {reason}"),
            Some("Verify volume health and host OS disk query tooling."),
        ),
    }
}

#[cfg(unix)]
fn query_fs_bytes(path: &Path) -> Result<(u64, u64), String> {
    let canon = fs::canonicalize(path).map_err(|e| format!("canonicalize failed: {e}"))?;
    let df_bin = if Path::new("/bin/df").is_file() {
        "/bin/df"
    } else if Path::new("/usr/bin/df").is_file() {
        "/usr/bin/df"
    } else {
        return Err("Neither /bin/df nor /usr/bin/df is present.".into());
    };
    let out = std::process::Command::new(df_bin)
        .arg("-kP")
        .arg("--")
        .arg(&canon)
        .output()
        .map_err(|e| format!("failed executing {df_bin}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{df_bin} exited with status {}", out.status));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let data_line = stdout
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .ok_or_else(|| "empty df -kP output".to_string())?;
    let cols: Vec<&str> = data_line.split_whitespace().collect();
    let total_kb = cols
        .get(1)
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| "missing df total column".to_string())?;
    let avail_kb = cols
        .get(3)
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| "missing df avail column".to_string())?;
    Ok((total_kb.saturating_mul(1024), avail_kb.saturating_mul(1024)))
}

#[cfg(windows)]
fn query_fs_bytes(path: &Path) -> Result<(u64, u64), String> {
    use std::path::{Component, PathBuf, Prefix};

    let abs = std::path::absolute(path).map_err(|e| format!("path resolve failed: {e}"))?;
    let Some(Component::Prefix(prefix_comp)) = abs.components().next() else {
        return Err("Windows path lacks a drive prefix.".into());
    };
    let drive_byte = match prefix_comp.kind() {
        Prefix::Disk(b) | Prefix::VerbatimDisk(b) => b,
        _ => return Err("Windows disk headroom requires a local drive letter.".into()),
    };
    if !drive_byte.is_ascii_alphabetic() {
        return Err("Invalid Windows drive letter byte.".into());
    }
    let drive = format!("{}:", char::from(drive_byte).to_ascii_uppercase());
    let dbytes = drive.as_bytes();
    if dbytes.len() != 2
        || !dbytes.first().is_some_and(u8::is_ascii_alphabetic)
        || dbytes.get(1) != Some(&b':')
    {
        return Err("Invalid validated Windows drive string.".into());
    }
    let sys_root = {
        let raw = std::env::var_os("SystemRoot").filter(|v| !v.is_empty());
        let root_path = raw
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let mut comps = root_path.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Prefix(p)), Some(Component::RootDir))
                if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) => {}
            _ => return Err("SystemRoot must be an absolute local drive path.".into()),
        }
        for comp in comps {
            if matches!(comp, Component::ParentDir) {
                return Err("SystemRoot cannot contain parent traversal.".into());
            }
        }
        root_path
    };
    let ps_exe = sys_root
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    fs_safe::verify_regular_non_reparse(&ps_exe)
        .map_err(|e| format!("powershell executable path rejected: {e}"))?;
    let out = std::process::Command::new(&ps_exe)
        .env("GRDR_PROBE_DRIVE", &drive)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$d=[System.IO.DriveInfo]::new($env:GRDR_PROBE_DRIVE); Write-Output ($d.TotalSize.ToString() + ' ' + $d.AvailableFreeSpace.ToString())",
        ])
        .output()
        .map_err(|e| format!("powershell DriveInfo failed: {e}"))?;
    if !out.status.success() {
        return Err(format!("DriveInfo failed with status {}", out.status));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut parts = text.split_whitespace();
    let total = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| "missing DriveInfo TotalSize".to_string())?;
    let avail = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| "missing DriveInfo AvailableFreeSpace".to_string())?;
    Ok((total, avail))
}
