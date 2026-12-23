// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The running processes with their command lines, for agent discovery to match against the
//! catalogue. Linux and Windows list processes; macOS has no listing here, so a scan there
//! matches on files alone and the table is empty.

use std::time::Duration;

use grdr_model::discovery_probe::ProcessRow;

#[cfg(target_os = "linux")]
const MAX_COMM_BYTES: usize = 128;
#[cfg(target_os = "linux")]
const MAX_STAT_BYTES: usize = 1024;
#[cfg(target_os = "linux")]
const PROC_SCAN_MULTIPLIER: usize = 4;

/// The running processes, at most `cap` of them. Command lines are truncated to
/// `max_cmdline_bytes`, and those that cannot be read within `cmdline_deadline` are left out.
pub fn list(cap: usize, cmdline_deadline: Duration, max_cmdline_bytes: usize) -> Vec<ProcessRow> {
    #[cfg(windows)]
    {
        windows_processes(cap, cmdline_deadline, max_cmdline_bytes)
    }
    #[cfg(target_os = "linux")]
    {
        linux_processes(cap, cmdline_deadline, max_cmdline_bytes)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (cap, cmdline_deadline, max_cmdline_bytes);
        Vec::new()
    }
}

#[cfg(any(windows, target_os = "linux", test))]
fn truncate_utf8(mut text: String, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.truncate(end);
    text
}

#[cfg(windows)]
fn windows_processes(
    cap: usize,
    cmdline_deadline: Duration,
    max_cmdline_bytes: usize,
) -> Vec<ProcessRow> {
    use crate::lineage::CmdlineRead;

    let Ok(entries) = crate::enumerate_windows_processes() else {
        return Vec::new();
    };
    let listed: Vec<_> = entries.into_iter().take(cap).collect();
    let keys: Vec<crate::ProcessKey> = listed
        .iter()
        .filter(|entry| entry.started_100ns != 0)
        .map(|entry| crate::ProcessKey {
            pid: entry.pid,
            started_at_ticks: entry.started_100ns,
        })
        .collect();
    let mut command_line = crate::lineage_probe::cmdline_reader(&keys, cmdline_deadline);
    listed
        .into_iter()
        .map(|entry| {
            let line = match command_line(entry.pid) {
                CmdlineRead::Text(text) => Some(text),
                CmdlineRead::Argv(argv) => Some(argv.join(" ")),
                CmdlineRead::Unsupported | CmdlineRead::Unreadable => None,
            };
            ProcessRow {
                pid: entry.pid,
                parent_pid: entry.parent_pid,
                image_name: entry.image_name,
                executable_path: entry.executable_path,
                command_line: line
                    .filter(|text| !text.trim().is_empty())
                    .map(|text| truncate_utf8(text, max_cmdline_bytes)),
            }
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn linux_processes(
    cap: usize,
    cmdline_deadline: Duration,
    max_cmdline_bytes: usize,
) -> Vec<ProcessRow> {
    use std::path::Path;
    use std::time::Instant;

    if cap == 0 {
        return Vec::new();
    }
    let deadline = Instant::now().checked_add(cmdline_deadline);
    let Ok(listing) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let scan_cap = cap.saturating_mul(PROC_SCAN_MULTIPLIER).max(cap);
    let mut rows = Vec::new();
    for entry in listing.take(scan_cap).filter_map(Result::ok) {
        if rows.len() >= cap {
            break;
        }
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let dir = entry.path();
        let Some(comm_bytes) = read_bounded(&dir.join("comm"), MAX_COMM_BYTES) else {
            continue;
        };
        let image_name = String::from_utf8_lossy(&comm_bytes).trim().to_owned();
        if image_name.is_empty() {
            continue;
        }
        let within_deadline = deadline.is_none_or(|end| Instant::now() < end);
        let cmdline = if within_deadline {
            command_line(Path::new(&dir), max_cmdline_bytes)
        } else {
            None
        };
        rows.push(ProcessRow {
            pid,
            parent_pid: parent_pid(&dir).unwrap_or(0),
            image_name,
            executable_path: std::fs::read_link(dir.join("exe"))
                .ok()
                .map(|path| path.to_string_lossy().into_owned()),
            command_line: cmdline,
        });
    }
    rows
}

#[cfg(target_os = "linux")]
fn read_bounded(path: &std::path::Path, cap: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;

    let file = std::fs::File::open(path).ok()?;
    let limit = u64::try_from(cap).ok()?;
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf).ok()?;
    Some(buf)
}

#[cfg(target_os = "linux")]
fn parent_pid(dir: &std::path::Path) -> Option<u32> {
    let raw = read_bounded(&dir.join("stat"), MAX_STAT_BYTES)?;
    let stat = String::from_utf8_lossy(&raw);
    let after_name = stat.rsplit_once(')')?.1;
    after_name.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(target_os = "linux")]
fn command_line(dir: &std::path::Path, max_bytes: usize) -> Option<String> {
    if max_bytes == 0 {
        return None;
    }
    let raw = read_bounded(&dir.join("cmdline"), max_bytes)?;
    let joined = raw
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    let trimmed = joined.trim();
    (!trimmed.is_empty()).then(|| truncate_utf8(trimmed.to_owned(), max_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_utf8_respects_char_boundaries() {
        assert_eq!(truncate_utf8("hello".to_owned(), 3), "hel");
        assert_eq!(truncate_utf8("aé".to_owned(), 2), "a");
        assert_eq!(truncate_utf8("aé".to_owned(), 3), "aé");
    }

    #[test]
    #[cfg(any(windows, target_os = "linux"))]
    fn lists_this_process_within_the_cap() {
        let deadline = Duration::from_millis(500);
        let rows = list(100_000, deadline, 512);
        let me = std::process::id();
        assert!(rows.iter().any(|row| row.pid == me));
        assert!(list(1, deadline, 512).len() <= 1);
    }
}
