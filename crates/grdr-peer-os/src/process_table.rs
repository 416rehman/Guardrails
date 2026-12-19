// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The running processes with their command lines, for agent discovery to match against the
//! catalogue. Linux and Windows list processes; macOS has no listing here, so a scan there
//! matches on files alone and the table is empty.

use std::time::Duration;

use grdr_model::discovery_probe::ProcessRow;

/// The running processes, at most `cap` of them. Command lines that cannot be read within
/// `cmdline_deadline` are left out of their rows.
pub fn list(cap: usize, cmdline_deadline: Duration) -> Vec<ProcessRow> {
    #[cfg(windows)]
    {
        windows_processes(cap, cmdline_deadline)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = cmdline_deadline;
        linux_processes(cap)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (cap, cmdline_deadline);
        Vec::new()
    }
}

#[cfg(windows)]
fn windows_processes(cap: usize, cmdline_deadline: Duration) -> Vec<ProcessRow> {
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
                command_line: line.filter(|text| !text.trim().is_empty()),
            }
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn linux_processes(cap: usize) -> Vec<ProcessRow> {
    use std::path::Path;

    let Ok(listing) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    listing
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            let dir = entry.path();
            let image_name = std::fs::read_to_string(dir.join("comm"))
                .ok()?
                .trim()
                .to_owned();
            (!image_name.is_empty()).then(|| ProcessRow {
                pid,
                parent_pid: parent_pid(&dir).unwrap_or(0),
                image_name,
                executable_path: std::fs::read_link(dir.join("exe"))
                    .ok()
                    .map(|path| path.to_string_lossy().into_owned()),
                command_line: command_line(Path::new(&dir)),
            })
        })
        .take(cap)
        .collect()
}

#[cfg(target_os = "linux")]
fn parent_pid(dir: &std::path::Path) -> Option<u32> {
    let stat = std::fs::read_to_string(dir.join("stat")).ok()?;
    let after_name = stat.rsplit_once(')')?.1;
    after_name.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(target_os = "linux")]
fn command_line(dir: &std::path::Path) -> Option<String> {
    let raw = std::fs::read(dir.join("cmdline")).ok()?;
    let joined = raw
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    (!joined.trim().is_empty()).then_some(joined)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(any(windows, target_os = "linux"))]
    fn lists_this_process_within_the_cap() {
        let deadline = Duration::from_millis(500);
        let rows = list(100_000, deadline);
        let me = std::process::id();
        assert!(rows.iter().any(|row| row.pid == me));
        assert!(list(1, deadline).len() <= 1);
    }
}
