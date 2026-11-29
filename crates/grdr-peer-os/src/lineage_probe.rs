// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Command-line source for the agent-lineage rule.
//!
//! A command line is attacker-influenced text, so nothing about it is trusted to be well formed.
//! Linux reads `/proc` and Windows asks the kernel for each process, so neither parses a helper's
//! output. macOS has one `ps` call, by absolute path and under a deadline, whose lines are checked
//! against the pids asked for; a pid that appears twice makes the whole answer unusable. A failed,
//! late or unusable query is `Unreadable`, which the rule treats as untrusted, never as an empty
//! answer.

use std::time::Duration;

use crate::lineage::CmdlineRead;

/// A command-line reader for the processes in `pids`, to hand to
/// [`crate::lineage::chain_indicates_agent_or_untrusted`]. On Linux each process is read from
/// `/proc`; on Windows from the kernel; on macOS one trusted helper call answers for all of them.
pub fn cmdline_reader(pids: &[u32], deadline: Duration) -> impl FnMut(u32) -> CmdlineRead + use<> {
    let batch = read_batch(pids, deadline);
    move |pid| batch.read(pid)
}

/// What the platform gives: a per-process source, one helper answer for all, or nothing.
enum Batch {
    #[cfg(any(target_os = "linux", windows))]
    PerProcess,
    #[cfg(any(target_os = "macos", test))]
    Lines(Option<std::collections::BTreeMap<u32, String>>),
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    Unsupported,
}

impl Batch {
    fn read(&self, pid: u32) -> CmdlineRead {
        match self {
            #[cfg(target_os = "linux")]
            Self::PerProcess => crate::lineage::read_proc_cmdline_lower(pid),
            #[cfg(windows)]
            Self::PerProcess => crate::win_cmdline::read_command_line(pid)
                .map_or(CmdlineRead::Unreadable, |line| {
                    CmdlineRead::Text(line.to_ascii_lowercase())
                }),
            #[cfg(any(target_os = "macos", test))]
            Self::Lines(Some(lines)) => lines
                .get(&pid)
                .filter(|line| !line.trim().is_empty())
                .map_or(CmdlineRead::Unreadable, |line| {
                    CmdlineRead::Text(line.to_ascii_lowercase())
                }),
            #[cfg(any(target_os = "macos", test))]
            Self::Lines(None) => CmdlineRead::Unreadable,
            #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
            Self::Unsupported => {
                let _ = pid;
                CmdlineRead::Unsupported
            }
        }
    }
}

#[cfg(any(target_os = "linux", windows))]
fn read_batch(_pids: &[u32], _deadline: Duration) -> Batch {
    Batch::PerProcess
}

#[cfg(target_os = "macos")]
fn read_batch(pids: &[u32], deadline: Duration) -> Batch {
    let list = pids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let lines = run_with_deadline(
        std::path::Path::new("/bin/ps"),
        &["-ww", "-o", "pid=,command=", "-p", &list],
        deadline,
    )
    .and_then(|out| parse_ps_lines(&String::from_utf8_lossy(&out), pids));
    Batch::Lines(lines)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn read_batch(_pids: &[u32], _deadline: Duration) -> Batch {
    Batch::Unsupported
}

/// Runs `program` with `args` and returns its output when it exits successfully before `deadline`.
/// The child is killed when the deadline passes.
#[cfg(target_os = "macos")]
fn run_with_deadline(
    program: &std::path::Path,
    args: &[&str],
    deadline: Duration,
) -> Option<Vec<u8>> {
    use std::io::Read as _;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Instant;

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = tx.send(stdout.read_to_end(&mut buf).map(|_| buf));
    });
    let started = Instant::now();
    let output = match rx.recv_timeout(deadline) {
        Ok(Ok(buf)) => buf,
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success().then_some(output),
            Ok(None) if started.elapsed() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// `pid command` lines. The same rules apply; a command with a newline in it breaks them, which
/// is the point.
#[cfg(any(target_os = "macos", test))]
fn parse_ps_lines(text: &str, wanted: &[u32]) -> Option<std::collections::BTreeMap<u32, String>> {
    let mut map = std::collections::BTreeMap::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let trimmed = line.trim_start();
        let (pid, command) = trimmed.split_once(' ').unwrap_or((trimmed, ""));
        let pid: u32 = pid.parse().ok()?;
        if !wanted.contains(&pid) || map.insert(pid, command.trim().to_owned()).is_some() {
            return None;
        }
    }
    Some(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_forged_duplicate_or_unknown_line_makes_the_answer_unusable() {
        assert!(parse_ps_lines("12 node a.js\n12 node forged\n", &[12]).is_none());
        assert!(parse_ps_lines("12 node a.js\n13 forged\n", &[12]).is_none());
        let ok = parse_ps_lines("  12 node a.js\n", &[12]).unwrap();
        assert_eq!(ok.get(&12).map(String::as_str), Some("node a.js"));
    }

    #[test]
    fn the_platform_reader_returns_this_processs_own_command_line() {
        let mut read = cmdline_reader(&[std::process::id()], Duration::from_secs(20));
        match read(std::process::id()) {
            CmdlineRead::Text(line) => assert!(line.contains("grdr_peer_os"), "{line}"),
            CmdlineRead::Argv(args) => assert!(args.join(" ").contains("grdr_peer_os")),
            other => panic!("expected this process's command line, got {other:?}"),
        }
    }

    #[test]
    fn a_process_that_was_not_asked_for_is_unreadable() {
        if cfg!(any(windows, target_os = "macos")) {
            let mut read = cmdline_reader(&[std::process::id()], Duration::from_secs(20));
            assert_eq!(read(u32::MAX), CmdlineRead::Unreadable);
        }
    }

    #[test]
    fn a_failed_batch_and_a_process_missing_from_it_are_unreadable() {
        assert_eq!(Batch::Lines(None).read(1), CmdlineRead::Unreadable);
        let mut lines = std::collections::BTreeMap::new();
        lines.insert(1, "Node A.js".to_owned());
        lines.insert(2, String::new());
        let batch = Batch::Lines(Some(lines));
        assert_eq!(batch.read(1), CmdlineRead::Text("node a.js".into()));
        assert_eq!(batch.read(2), CmdlineRead::Unreadable);
        assert_eq!(batch.read(3), CmdlineRead::Unreadable);
    }
}
