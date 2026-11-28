// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! D-31 / 23-24 process parent-chain and command-line agent lineage verification (`H-1`).

use std::path::Path;
use std::process::ExitCode;

use grdr_agents::AgentCatalogue;
use grdr_peer_os::{OsPeerReader, ParentChainNode, PeerReader};

const MAX_PARENT_CHAIN_DEPTH: usize = 256;

pub(crate) fn is_agent_exe_stem_from_catalogue(stem_lower: &str) -> bool {
    let candidate = stem_lower.trim().to_ascii_lowercase();
    if candidate.is_empty() {
        return false;
    }
    let with_exe = format!("{candidate}.exe");
    let Ok(catalogue) = AgentCatalogue::embedded() else {
        return true;
    };
    catalogue.agents().iter().any(|agent| {
        agent.id.eq_ignore_ascii_case(&candidate)
            || agent
                .aliases
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&candidate))
            || agent
                .routes
                .binaries
                .iter()
                .chain(agent.routes.wsl_harnesses.iter())
                .any(|b| b.eq_ignore_ascii_case(&candidate))
            || agent
                .routes
                .windows_exes
                .iter()
                .any(|w| w.eq_ignore_ascii_case(&candidate) || w.eq_ignore_ascii_case(&with_exe))
    })
}

pub(crate) fn matches_agent_cmdline_from_catalogue(cmdline_lower: &str) -> bool {
    if cmdline_lower.trim().is_empty() {
        return false;
    }
    let Ok(catalogue) = AgentCatalogue::embedded() else {
        return true;
    };
    catalogue.agents().iter().any(|agent| {
        agent
            .routes
            .cmdline_markers
            .iter()
            .chain(agent.routes.npm.iter())
            .chain(agent.routes.pypi.iter())
            .filter(|m| m.trim().len() >= 3)
            .any(|marker| cmdline_lower.contains(&marker.trim().to_ascii_lowercase()))
    })
}

fn is_os_root_node(idx: usize, chain_len: usize, node: &ParentChainNode) -> bool {
    let is_last = idx.saturating_add(1) == chain_len;
    #[cfg(windows)]
    {
        node.pid == 0 || node.pid == 4 || (is_last && node.ppid == 0 && node.started_at_ticks <= 1)
    }
    #[cfg(not(windows))]
    {
        is_last && node.pid <= 2
    }
}

#[cfg(target_os = "linux")]
fn read_platform_cmdline_lower(pid: u32) -> Option<Result<String, ()>> {
    use std::io::Read as _;
    let Ok(mut file) = std::fs::File::open(format!("/proc/{pid}/cmdline")) else {
        return Some(Err(()));
    };
    let mut buf = [0u8; 8192];
    let Ok(n) = file.read(&mut buf) else {
        return Some(Err(()));
    };
    let joined: Vec<u8> = buf
        .get(..n)
        .unwrap_or(&[])
        .iter()
        .map(|&b| if b == 0 { b' ' } else { b })
        .collect();
    Some(Ok(String::from_utf8_lossy(&joined).to_ascii_lowercase()))
}

#[cfg(not(target_os = "linux"))]
fn read_platform_cmdline_lower(_pid: u32) -> Option<Result<String, ()>> {
    None
}

pub(crate) fn ancestor_chain_indicates_agent_with_cmdline<F>(
    chain: &[ParentChainNode],
    mut read_cmdline: F,
) -> bool
where
    F: FnMut(u32) -> Option<Result<String, ()>>,
{
    if chain.is_empty() {
        return true;
    }
    for (idx, node) in chain.iter().enumerate() {
        let os_root = is_os_root_node(idx, chain.len(), node);
        let Some(ref exe) = node.exe_path else {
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
        if is_agent_exe_stem_from_catalogue(&stem) {
            return true;
        }
        if !os_root {
            match read_cmdline(node.pid) {
                Some(Ok(cmdline_lower)) if matches_agent_cmdline_from_catalogue(&cmdline_lower) => {
                    return true;
                }
                Some(Ok(_)) => {}
                Some(Err(())) => return true,
                None => {}
            }
        }
    }
    false
}

pub(crate) fn ancestor_chain_indicates_agent_or_untrusted(chain: &[ParentChainNode]) -> bool {
    ancestor_chain_indicates_agent_with_cmdline(chain, read_platform_cmdline_lower)
}

pub(crate) fn caller_in_agent_lineage() -> bool {
    let reader = OsPeerReader;
    match reader.read_parent_chain(std::process::id(), MAX_PARENT_CHAIN_DEPTH) {
        Ok(chain) => ancestor_chain_indicates_agent_or_untrusted(&chain),
        Err(_) => true,
    }
}

pub(crate) fn refuse_mutating_command_from_agent(command_label: &str) -> Option<ExitCode> {
    if caller_in_agent_lineage() {
        eprintln!("GRDR-CLI-0006: `{command_label}` refused from agent lineage (D-31 / 23-24).");
        return Some(ExitCode::from(4));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lineage_detects_exe_stems_and_hosted_agent_cmdlines() {
        assert!(is_agent_exe_stem_from_catalogue("claude"));
        assert!(is_agent_exe_stem_from_catalogue("antigravity"));
        assert!(!is_agent_exe_stem_from_catalogue("powershell"));

        assert!(ancestor_chain_indicates_agent_or_untrusted(&[]));
        assert!(ancestor_chain_indicates_agent_or_untrusted(&[
            ParentChainNode {
                pid: 9999,
                ppid: 1,
                exe_path: None,
                started_at_ticks: 0,
            }
        ]));
        assert!(ancestor_chain_indicates_agent_or_untrusted(&[
            ParentChainNode {
                pid: 9999,
                ppid: 1,
                exe_path: Some("/usr/bin/bash (deleted)".to_owned()),
                started_at_ticks: 0,
            }
        ]));

        let node_chain = vec![ParentChainNode {
            pid: 4242,
            ppid: 1,
            exe_path: Some("/usr/bin/node".to_owned()),
            started_at_ticks: 100,
        }];
        assert!(ancestor_chain_indicates_agent_with_cmdline(
            &node_chain,
            |_| {
                Some(Ok(
                    "node /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js".to_owned(),
                ))
            }
        ));
        assert!(ancestor_chain_indicates_agent_with_cmdline(
            &node_chain,
            |_| Some(Err(()))
        ));
        assert!(!ancestor_chain_indicates_agent_with_cmdline(
            &[ParentChainNode {
                pid: 4243,
                ppid: 1,
                exe_path: Some("/usr/bin/bash".to_owned()),
                started_at_ticks: 100,
            }],
            |_| Some(Ok("bash -lc ls".to_owned()))
        ));
    }
}
