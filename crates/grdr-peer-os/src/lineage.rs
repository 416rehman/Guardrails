// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The one agent-lineage rule (D-31, 23-24): a caller whose parent chain holds an agent, an
//! unidentifiable process or an unreadable command line, or stops short of an OS root, is
//! treated as agent-controlled. The daemon, the CLI and tests all call
//! [`chain_indicates_agent_or_untrusted`]; each supplies only its own agent catalogue through
//! [`AgentMarkers`].

use std::path::Path;

use crate::{ParentChain, ParentChainNode};

/// Highest pid that is the OS root (init and the kernel thread parent) on Unix hosts.
pub const UNIX_OS_ROOT_PID_MAX: u32 = 2;
/// Windows pids that are the OS root: the idle process and `System`.
pub const WINDOWS_OS_ROOT_PIDS: [u32; 2] = [0, 4];

/// Agent identities a consumer reads from its catalogue; the rule itself holds no agent names.
pub trait AgentMarkers {
    fn is_agent_exe_stem(&self, stem_lower: &str) -> bool;
    fn matches_agent_cmdline(&self, cmdline_lower: &str) -> bool;
}

/// Result of reading a process command line for the marker check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmdlineRead {
    /// This platform has no command-line probe; the exe stem decides alone.
    Unsupported,
    Unreadable,
    Text(String),
}

#[must_use]
pub fn is_os_root_node(idx: usize, chain_len: usize, node: &ParentChainNode) -> bool {
    let is_last = idx.saturating_add(1) == chain_len;
    if cfg!(windows) {
        WINDOWS_OS_ROOT_PIDS.contains(&node.pid)
            || (is_last && node.ppid == 0 && node.started_at_ticks <= 1)
    } else {
        is_last && node.pid <= UNIX_OS_ROOT_PID_MAX
    }
}

/// Lower-cased `/proc/<pid>/cmdline` with NULs as spaces (Linux only).
#[must_use]
pub fn read_proc_cmdline_lower(pid: u32) -> CmdlineRead {
    #[cfg(target_os = "linux")]
    {
        use std::io::Read as _;
        let Ok(mut file) = std::fs::File::open(format!("/proc/{pid}/cmdline")) else {
            return CmdlineRead::Unreadable;
        };
        let mut buf = [0u8; 8192];
        let Ok(n) = file.read(&mut buf) else {
            return CmdlineRead::Unreadable;
        };
        let joined: Vec<u8> = buf
            .get(..n)
            .unwrap_or(&[])
            .iter()
            .map(|&b| if b == 0 { b' ' } else { b })
            .collect();
        CmdlineRead::Text(String::from_utf8_lossy(&joined).to_ascii_lowercase())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        CmdlineRead::Unsupported
    }
}

/// True when the chain is empty, holds an agent, or cannot be fully identified. A chain whose
/// walk ended at an exited ancestor or the depth limit is unattributed: the missing ancestors
/// may have been an agent that launched the caller through a short-lived intermediary.
#[must_use]
pub fn chain_indicates_agent_or_untrusted<M, F>(
    chain: &ParentChain,
    markers: &M,
    read_cmdline: F,
) -> bool
where
    M: AgentMarkers + ?Sized,
    F: FnMut(u32) -> CmdlineRead,
{
    nodes_indicate_agent_or_untrusted(&chain.nodes, markers, read_cmdline) || !chain.reaches_root()
}

fn nodes_indicate_agent_or_untrusted<M, F>(
    chain: &[ParentChainNode],
    markers: &M,
    mut read_cmdline: F,
) -> bool
where
    M: AgentMarkers + ?Sized,
    F: FnMut(u32) -> CmdlineRead,
{
    if chain.is_empty() {
        return true;
    }
    for (idx, node) in chain.iter().enumerate() {
        let os_root = is_os_root_node(idx, chain.len(), node);
        let Some(exe) = node.exe_path.as_deref() else {
            if !os_root {
                return true;
            }
            continue;
        };
        if !os_root && exe.ends_with(" (deleted)") {
            return true;
        }
        let stem = Path::new(exe)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if markers.is_agent_exe_stem(&stem) {
            return true;
        }
        if os_root {
            continue;
        }
        match read_cmdline(node.pid) {
            CmdlineRead::Text(cmdline) if markers.matches_agent_cmdline(&cmdline) => return true,
            CmdlineRead::Unreadable => return true,
            CmdlineRead::Text(_) | CmdlineRead::Unsupported => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ChainEnd;

    struct Markers;

    impl AgentMarkers for Markers {
        fn is_agent_exe_stem(&self, stem_lower: &str) -> bool {
            stem_lower == "claude"
        }
        fn matches_agent_cmdline(&self, cmdline_lower: &str) -> bool {
            cmdline_lower.contains("claude-code")
        }
    }

    fn node(pid: u32, exe: Option<&str>) -> ParentChainNode {
        ParentChainNode {
            pid,
            ppid: 1,
            exe_path: exe.map(str::to_owned),
            started_at_ticks: 100,
        }
    }

    fn untrusted_ending(nodes: &[ParentChainNode], end: ChainEnd, cmdline: CmdlineRead) -> bool {
        let chain = ParentChain {
            nodes: nodes.to_vec(),
            end,
        };
        chain_indicates_agent_or_untrusted(&chain, &Markers, |_| cmdline.clone())
    }

    fn untrusted(nodes: &[ParentChainNode], cmdline: CmdlineRead) -> bool {
        untrusted_ending(nodes, ChainEnd::Root, cmdline)
    }

    #[test]
    fn chains_that_stop_short_of_a_root_are_untrusted() {
        let clean = [node(4242, Some("/usr/bin/bash"))];
        let bash = || CmdlineRead::Text("bash".into());
        assert!(!untrusted_ending(&clean, ChainEnd::Root, bash()));
        assert!(untrusted_ending(
            &clean,
            ChainEnd::ParentExited { ppid: 1200 },
            bash()
        ));
        assert!(untrusted_ending(&clean, ChainEnd::DepthLimit, bash()));
    }

    #[test]
    fn empty_missing_deleted_and_agent_chains_are_untrusted() {
        assert!(untrusted(&[], CmdlineRead::Unsupported));
        assert!(untrusted(&[node(9999, None)], CmdlineRead::Unsupported));
        assert!(untrusted(
            &[node(9999, Some("/usr/bin/bash (deleted)"))],
            CmdlineRead::Unsupported
        ));
        assert!(untrusted(
            &[node(9999, Some("/opt/claude"))],
            CmdlineRead::Unsupported
        ));
    }

    #[test]
    fn cmdline_markers_and_unreadable_cmdlines_decide_hosted_agents() {
        let host = [node(4242, Some("/usr/bin/node"))];
        assert!(untrusted(
            &host,
            CmdlineRead::Text("node claude-code/cli.js".into())
        ));
        assert!(untrusted(&host, CmdlineRead::Unreadable));
        assert!(!untrusted(
            &host,
            CmdlineRead::Text("node server.js".into())
        ));
        assert!(!untrusted(&host, CmdlineRead::Unsupported));
    }

    #[test]
    fn only_the_last_low_pid_node_is_the_os_root() {
        if cfg!(windows) {
            return;
        }
        let chain = [node(4242, Some("/usr/bin/bash")), node(1, None)];
        assert!(!untrusted(&chain, CmdlineRead::Text("bash".into())));
        let misplaced = [node(1, None), node(4242, Some("/usr/bin/bash"))];
        assert!(untrusted(&misplaced, CmdlineRead::Text("bash".into())));
    }
}
