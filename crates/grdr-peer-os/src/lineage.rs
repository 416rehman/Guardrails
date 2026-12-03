// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The one agent-lineage rule (D-31, 23-24): a caller whose parent chain holds an agent, an
//! unidentifiable process, an unreadable command line, or a tree that stops short of an OS root is
//! treated as agent-controlled. A process only a more privileged account could own (`root`,
//! `SYSTEM`, a service) cannot be opened and is not distrusted for that; the walk goes on past it.
//! The daemon, the CLI and tests all call [`chain_indicates_agent_or_untrusted`]; each supplies only
//! its own agent catalogue through [`AgentMarkers`].

use std::path::Path;

use crate::{ChainEnd, ParentChain, ParentChainNode, TrustBasis};

/// Highest pid that is the OS root (init and the kernel thread parent) on Unix hosts.
pub const UNIX_OS_ROOT_PID_MAX: u32 = 2;
/// Windows pids that are the OS root: the idle process and `System`.
pub const WINDOWS_OS_ROOT_PIDS: [u32; 2] = [0, 4];

/// Agent identities a consumer reads from its catalogue; the rule itself holds no agent names.
pub trait AgentMarkers {
    fn is_agent_exe_stem(&self, stem_lower: &str) -> bool;
    /// The command line, lower-cased with `/` for every separator, carries an agent marker.
    fn matches_agent_cmdline(&self, cmdline_lower: &str) -> bool;
    /// A program that runs a script (`node`, `python`), by lower-cased file stem without a trailing
    /// version (`python3.12` is `python`). The script it
    /// runs is then checked as an agent name too. Consumers without such a list answer false.
    fn is_script_interpreter(&self, _stem_lower: &str) -> bool {
        false
    }
}

/// Result of reading a process command line for the marker check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmdlineRead {
    /// This platform has no command-line probe; the exe stem decides alone.
    Unsupported,
    Unreadable,
    /// One string with the arguments joined the way Windows does (quotes around spaces).
    Text(String),
    /// The arguments as a list, where the platform keeps them apart (Linux `/proc`).
    Argv(Vec<String>),
}

#[must_use]
pub fn is_os_root_node(idx: usize, chain_len: usize, node: &ParentChainNode) -> bool {
    let is_last = idx.saturating_add(1) == chain_len;
    if cfg!(windows) {
        WINDOWS_OS_ROOT_PIDS.contains(&node.pid)
            || (is_last
                && node
                    .exe_path
                    .as_deref()
                    .is_some_and(is_windows_session_root_path))
    } else {
        is_last && node.pid <= UNIX_OS_ROOT_PID_MAX
    }
}

/// True for a Windows session root, identified only by its full path under the Windows directory
/// (`explorer`, `wininit`, `services`, `winlogon`, `smss`). A name anywhere else does not count.
#[must_use]
pub fn is_windows_session_root_path(exe_path: &str) -> bool {
    #[cfg(windows)]
    {
        crate::win_proc::is_trusted_win_root_exe(exe_path)
    }
    #[cfg(not(windows))]
    {
        let _ = exe_path;
        false
    }
}

/// Lower-cased `/proc/<pid>/cmdline`, one list entry per argument (Linux only).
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
        let argv = buf
            .get(..n)
            .unwrap_or(&[])
            .split(|&b| b == 0)
            .filter(|arg| !arg.is_empty())
            .map(|arg| String::from_utf8_lossy(arg).to_ascii_lowercase())
            .collect();
        CmdlineRead::Argv(argv)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        CmdlineRead::Unsupported
    }
}

/// Why a chain is not trusted, for the message the person who was refused reads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LineageFinding {
    #[error("no parent process was found")]
    EmptyChain,
    #[error("an agent environment variable is set")]
    AgentEnvironment,
    #[error("the parent process chain stopped before its root: {0}")]
    WalkStopped(String),
    #[error("process {pid} is an agent")]
    Agent { pid: u32 },
    #[error("process {pid} has no readable executable")]
    UnidentifiedProcess { pid: u32 },
    #[error("process {pid} runs a replaced executable")]
    ReplacedExecutable { pid: u32 },
    #[error("the command line of process {pid} ({image}) could not be read")]
    UnreadableCommandLine { pid: u32, image: String },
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
    chain_finding(chain, markers, read_cmdline).is_some()
}

/// The first reason the chain is not trusted, if there is one.
#[must_use]
pub fn chain_finding<M, F>(
    chain: &ParentChain,
    markers: &M,
    read_cmdline: F,
) -> Option<LineageFinding>
where
    M: AgentMarkers + ?Sized,
    F: FnMut(u32) -> CmdlineRead,
{
    nodes_finding(&chain.nodes, markers, read_cmdline).or_else(|| {
        (!chain.reaches_root()).then(|| LineageFinding::WalkStopped(stopped_reason(chain.end)))
    })
}

fn stopped_reason(end: ChainEnd) -> String {
    match end {
        ChainEnd::Root => "the walk reached its root".to_owned(),
        ChainEnd::ParentExited { ppid } => format!("parent process {ppid} has exited"),
        ChainEnd::DepthLimit => "the walk reached its depth limit".to_owned(),
    }
}

fn nodes_finding<M, F>(
    chain: &[ParentChainNode],
    markers: &M,
    mut read_cmdline: F,
) -> Option<LineageFinding>
where
    M: AgentMarkers + ?Sized,
    F: FnMut(u32) -> CmdlineRead,
{
    if chain.is_empty() {
        return Some(LineageFinding::EmptyChain);
    }
    for (idx, node) in chain.iter().enumerate() {
        let pid = node.pid;
        let os_root = is_os_root_node(idx, chain.len(), node);
        let hidden = matches!(
            node.trust_basis,
            TrustBasis::HiddenByServiceOwner | TrustBasis::VerifiedSystemProcess
        );
        match node.exe_path.as_deref() {
            None if !(os_root || hidden) => {
                return Some(LineageFinding::UnidentifiedProcess { pid });
            }
            None => {}
            Some(exe) => {
                if !(os_root || hidden) && exe.ends_with(" (deleted)") {
                    return Some(LineageFinding::ReplacedExecutable { pid });
                }
                if markers.is_agent_exe_stem(&exe_stem(exe)) {
                    return Some(LineageFinding::Agent { pid });
                }
            }
        }
        if os_root {
            continue;
        }
        let argv = match read_cmdline(pid) {
            CmdlineRead::Unreadable if hidden => continue,
            CmdlineRead::Unreadable => {
                let image = node.exe_path.clone().unwrap_or_default();
                return Some(LineageFinding::UnreadableCommandLine { pid, image });
            }
            CmdlineRead::Unsupported => continue,
            CmdlineRead::Text(text) => split_command_line(&text),
            CmdlineRead::Argv(argv) => argv,
        };
        if argv_indicates_agent(&argv, markers) {
            return Some(LineageFinding::Agent { pid });
        }
    }
    None
}

fn exe_stem(exe: &str) -> String {
    Path::new(exe)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Whether the arguments name an agent: a marker anywhere, the name the process was started as
/// (`argv[0]`, which is how a versioned install is still `claude`) or, when an interpreter runs a
/// script, the script's name.
fn argv_indicates_agent<M: AgentMarkers + ?Sized>(argv: &[String], markers: &M) -> bool {
    let normalised: Vec<String> = argv
        .iter()
        .map(|a| a.to_ascii_lowercase().replace('\\', "/"))
        .collect();
    if markers.matches_agent_cmdline(&normalised.join(" ")) {
        return true;
    }
    let Some(started_as) = normalised.first() else {
        return false;
    };
    let stem = path_stem(started_as);
    if markers.is_agent_exe_stem(&stem) {
        return true;
    }
    markers.is_script_interpreter(stem.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'))
        && normalised
            .iter()
            .skip(1)
            .find(|arg| !arg.starts_with('-'))
            .is_some_and(|script| markers.is_agent_exe_stem(&path_stem(script)))
}

/// The file stem of the last path component, quotes and either separator allowed.
fn path_stem(token: &str) -> String {
    let unquoted = token.trim_matches(['"', '\'']);
    let last = unquoted.rsplit(['/', '\\']).next().unwrap_or(unquoted);
    Path::new(last)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Splits a Windows command line the way `CommandLineToArgvW` does: quotes group, a run of
/// backslashes only counts before a quote.
#[must_use]
pub fn split_command_line(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut in_quotes = false;
    let mut backslashes = 0usize;
    for c in line.chars() {
        match c {
            '\\' => backslashes = backslashes.saturating_add(1),
            '"' => {
                current.extend(std::iter::repeat_n('\\', backslashes / 2));
                if backslashes % 2 == 1 {
                    current.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
                backslashes = 0;
                started = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                current.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                if started {
                    args.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            c => {
                current.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                current.push(c);
                started = true;
            }
        }
    }
    current.extend(std::iter::repeat_n('\\', backslashes));
    if started || !current.is_empty() {
        args.push(current);
    }
    args
}

/// A walk that stopped before its root (a parent that exited, a process that cannot be opened, a
/// reused pid) cannot be trusted: it counts as agent-controlled.
#[must_use]
pub fn walk_finding<M, F>(
    walk: Result<ParentChain, crate::PeerError>,
    markers: &M,
    read_cmdline: F,
) -> Option<LineageFinding>
where
    M: AgentMarkers + ?Sized,
    F: FnMut(u32) -> CmdlineRead,
{
    match walk {
        Ok(chain) => chain_finding(&chain, markers, read_cmdline),
        Err(stopped) => Some(LineageFinding::WalkStopped(stopped.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ChainEnd;

    struct Markers;

    impl AgentMarkers for Markers {
        fn is_agent_exe_stem(&self, stem_lower: &str) -> bool {
            matches!(stem_lower, "claude" | "aider")
        }
        fn matches_agent_cmdline(&self, cmdline_lower: &str) -> bool {
            cmdline_lower.contains("claude-code") || cmdline_lower.contains("@github/copilot")
        }
        fn is_script_interpreter(&self, stem_lower: &str) -> bool {
            matches!(stem_lower, "node" | "python")
        }
    }

    fn node(pid: u32, exe: Option<&str>) -> ParentChainNode {
        ParentChainNode {
            pid,
            ppid: 1,
            exe_path: exe.map(str::to_owned),
            started_at_ticks: 100,
            trust_basis: TrustBasis::Readable,
        }
    }

    fn hidden(pid: u32) -> ParentChainNode {
        ParentChainNode {
            trust_basis: TrustBasis::HiddenByServiceOwner,
            ..node(pid, None)
        }
    }

    fn verified_system(pid: u32, exe: &str) -> ParentChainNode {
        ParentChainNode {
            trust_basis: TrustBasis::VerifiedSystemProcess,
            ..node(pid, Some(exe))
        }
    }

    fn rooted(nodes: &[ParentChainNode]) -> ParentChain {
        ParentChain {
            nodes: nodes.to_vec(),
            end: ChainEnd::Root,
        }
    }

    fn walk_chain(chain: &[ParentChainNode], cmdlines: &[(u32, CmdlineRead)]) -> bool {
        chain_indicates_agent_or_untrusted(&rooted(chain), &Markers, |pid| {
            cmdlines
                .iter()
                .find(|(p, _)| *p == pid)
                .map_or(CmdlineRead::Unreadable, |(_, read)| read.clone())
        })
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

    fn windows_text(chain: &[ParentChainNode], line: &str) -> bool {
        untrusted(chain, CmdlineRead::Text(line.into()))
    }

    #[test]
    fn windows_command_lines_are_split_like_commandlinetoargvw() {
        assert_eq!(
            split_command_line(r#""C:\Program Files\nodejs\node.exe" "C:\app dir\cli.js" --x"#),
            vec![
                r"C:\Program Files\nodejs\node.exe",
                r"C:\app dir\cli.js",
                "--x"
            ]
        );
        assert_eq!(split_command_line(r#"a\\"b c" d"#), vec![r"a\b c", "d"]);
        assert_eq!(split_command_line(r#"a\"b c"#), vec![r#"a"b"#, "c"]);
        assert_eq!(
            split_command_line(r"C:\dir\file.exe arg"),
            vec![r"C:\dir\file.exe", "arg"]
        );
        assert_eq!(split_command_line(r#""" x"#), vec!["", "x"]);
        assert!(split_command_line("   ").is_empty());
    }

    #[test]
    fn a_quoted_path_with_spaces_still_names_the_agent_started_as() {
        let host = [node(
            4242,
            Some(r"C:\Users\dev\AppData\Local\tool\versions\2.1.3"),
        )];
        assert!(windows_text(
            &host,
            r#""C:\Program Files\Claude\claude.exe" --resume"#
        ));
        assert!(!windows_text(
            &host,
            r#""C:\Program Files\nodejs\node.exe" server.js"#
        ));
    }

    #[test]
    fn markers_match_through_backslashes_so_npm_installs_on_windows_are_found() {
        let host = [node(4242, Some(r"C:\Program Files\nodejs\node.exe"))];
        assert!(windows_text(
            &host,
            r"node C:\Users\dev\AppData\Roaming\npm\node_modules\@github\copilot\index.js"
        ));
    }

    #[test]
    fn a_versioned_install_is_found_by_the_name_it_was_started_as() {
        let host = [node(
            4242,
            Some("/home/dev/.local/share/claude/versions/2.1.3"),
        )];
        let by_name = CmdlineRead::Argv(vec!["claude".into(), "--resume".into()]);
        assert!(untrusted(&host, by_name));
        let by_path = CmdlineRead::Argv(vec!["/home/dev/.local/bin/claude".into()]);
        assert!(untrusted(&host, by_path));
        let unrelated = CmdlineRead::Argv(vec!["/usr/bin/vim".into(), "notes".into()]);
        assert!(!untrusted(&host, unrelated));
    }

    #[test]
    fn a_script_run_by_an_interpreter_is_found_by_its_file_name() {
        let host = [node(4242, Some("/usr/bin/python3.12"))];
        let aider = CmdlineRead::Argv(vec![
            "/usr/bin/python3".into(),
            "-u".into(),
            "/home/dev/.local/bin/aider".into(),
        ]);
        assert!(untrusted(&host, aider));
        let build = CmdlineRead::Argv(vec!["python3".into(), "build.py".into()]);
        assert!(!untrusted(&host, build));
        // A name after a program that is not an interpreter is only an argument.
        let grep = [node(4243, Some("/usr/bin/grep"))];
        let search = CmdlineRead::Argv(vec!["grep".into(), "aider".into(), "notes".into()]);
        assert!(!untrusted(&grep, search));
    }

    #[test]
    fn the_linux_argv_list_keeps_arguments_apart() {
        let host = [node(4242, Some("/usr/bin/node"))];
        // One argument that contains spaces is not the name the process was started as.
        let one_arg = CmdlineRead::Argv(vec!["node".into(), "my claude notes.js".into()]);
        assert!(!untrusted(&host, one_arg));
    }

    #[test]
    fn an_early_stopped_walk_is_untrusted() {
        let stopped: Result<ParentChain, crate::PeerError> =
            Err(crate::PeerError::Unverifiable("parent exited".into()));
        assert!(matches!(
            walk_finding(stopped, &Markers, |_| CmdlineRead::Unsupported),
            Some(LineageFinding::WalkStopped(_))
        ));
        let complete = Ok(rooted(&[node(4243, Some("/usr/bin/bash"))]));
        assert_eq!(
            walk_finding(complete, &Markers, |_| CmdlineRead::Unsupported),
            None
        );
    }

    fn bash_read() -> (u32, CmdlineRead) {
        (4300, CmdlineRead::Argv(vec!["bash".into()]))
    }

    #[test]
    fn a_hidden_privileged_ancestor_is_allowed_and_the_walk_goes_on_past_it() {
        let chain = [node(4300, Some("/usr/bin/bash")), hidden(900), hidden(901)];
        assert!(!walk_chain(&chain, &[bash_read()]));
    }

    #[test]
    fn an_unreadable_ancestor_that_is_not_marked_hidden_is_still_untrusted() {
        let same_user = [
            node(4300, Some("/usr/bin/bash")),
            node(900, None),
            hidden(901),
        ];
        assert!(walk_chain(&same_user, &[bash_read()]));
        let unreadable_line = [
            node(4300, Some("/usr/bin/bash")),
            node(900, Some("/usr/bin/sh")),
        ];
        assert!(walk_chain(&unreadable_line, &[bash_read()]));
    }

    #[test]
    fn an_agent_above_a_hidden_privileged_ancestor_is_still_found() {
        let by_name = [
            node(4300, Some("/usr/bin/bash")),
            hidden(900),
            node(800, Some("/opt/claude/claude")),
        ];
        assert!(walk_chain(&by_name, &[bash_read()]));
        let by_command_line = [
            node(4300, Some("/usr/bin/bash")),
            hidden(900),
            node(800, Some("/usr/bin/node")),
        ];
        let claude = (
            800,
            CmdlineRead::Argv(vec!["node".into(), "claude-code/cli.js".into()]),
        );
        assert!(walk_chain(&by_command_line, &[bash_read(), claude]));
    }

    #[test]
    fn an_agent_below_a_hidden_privileged_ancestor_is_found() {
        let chain = [
            node(4300, Some("/usr/bin/bash")),
            node(4200, Some("/home/dev/.local/bin/aider")),
            hidden(900),
        ];
        assert!(walk_chain(&chain, &[bash_read()]));
    }

    #[test]
    fn a_hidden_privileged_ancestor_that_names_an_agent_is_found() {
        let chain = [node(4300, Some("/usr/bin/bash")), hidden(900)];
        let named = (
            900,
            CmdlineRead::Argv(vec!["claude".into(), "--resume".into()]),
        );
        assert!(walk_chain(&chain, &[bash_read(), named]));
        let image = [
            node(4300, Some("/usr/bin/bash")),
            ParentChainNode {
                exe_path: Some("/usr/local/bin/claude".into()),
                ..hidden(900)
            },
        ];
        assert!(walk_chain(&image, &[bash_read()]));
    }

    #[test]
    fn wrappers_between_an_agent_and_the_caller_do_not_hide_it() {
        let chain = [
            node(4300, Some("/usr/bin/bash")),
            node(4301, Some("/usr/bin/timeout")),
            node(4302, Some("/usr/bin/env")),
            hidden(900),
            node(800, Some("/opt/claude/claude")),
        ];
        let wrapper = |name: &str| CmdlineRead::Argv(vec![name.into()]);
        let reads = [
            (4300, wrapper("bash")),
            (4301, wrapper("timeout")),
            (4302, wrapper("env")),
        ];
        assert!(walk_chain(&chain, &reads));
        assert!(!walk_chain(&chain[..4], &reads));
    }

    const SERVICE_HOST: &str = r"C:\Windows\System32\svchost.exe";

    #[test]
    fn a_verified_system_process_with_an_unreadable_command_line_passes() {
        let chain = [
            node(4300, Some("/usr/bin/bash")),
            verified_system(900, SERVICE_HOST),
        ];
        assert!(!walk_chain(&chain, &[bash_read()]));
    }

    #[test]
    fn an_ordinary_process_with_an_unreadable_command_line_is_still_refused() {
        let chain = [
            node(4300, Some("/usr/bin/bash")),
            node(900, Some(SERVICE_HOST)),
        ];
        assert!(walk_chain(&chain, &[bash_read()]));
    }

    #[test]
    fn an_agent_above_or_below_a_verified_system_process_is_still_caught() {
        let above = [
            node(4300, Some("/usr/bin/bash")),
            verified_system(900, SERVICE_HOST),
            node(800, Some("/opt/claude/claude")),
        ];
        assert!(walk_chain(&above, &[bash_read()]));
        let below = [
            node(4300, Some("/usr/bin/bash")),
            node(4200, Some("/home/dev/.local/bin/aider")),
            verified_system(900, SERVICE_HOST),
        ];
        assert!(walk_chain(&below, &[bash_read()]));
    }

    #[test]
    fn a_verified_system_process_is_still_matched_on_its_image_name() {
        let chain = [
            node(4300, Some("/usr/bin/bash")),
            verified_system(900, "/opt/claude/claude"),
        ];
        assert!(walk_chain(&chain, &[bash_read()]));
    }

    #[test]
    fn a_refusal_for_an_unreadable_command_line_names_the_image() {
        let read = |_: u32| CmdlineRead::Unreadable;
        let finding = chain_finding(&rooted(&[node(8, Some("/usr/bin/sh"))]), &Markers, read)
            .expect("refused")
            .to_string();
        assert!(finding.contains("process 8 (/usr/bin/sh)"), "{finding}");
    }

    #[test]
    fn a_refusal_names_the_process_and_the_reason() {
        let read = |_: u32| CmdlineRead::Unreadable;
        assert_eq!(
            chain_finding(&rooted(&[node(7, None)]), &Markers, read),
            Some(LineageFinding::UnidentifiedProcess { pid: 7 })
        );
        assert_eq!(
            chain_finding(&rooted(&[node(8, Some("/usr/bin/sh"))]), &Markers, read),
            Some(LineageFinding::UnreadableCommandLine {
                pid: 8,
                image: "/usr/bin/sh".into()
            })
        );
        assert_eq!(
            chain_finding(&rooted(&[node(9, Some("/opt/claude"))]), &Markers, read),
            Some(LineageFinding::Agent { pid: 9 })
        );
        assert_eq!(
            chain_finding(
                &rooted(&[node(10, Some("/usr/bin/sh (deleted)"))]),
                &Markers,
                read
            ),
            Some(LineageFinding::ReplacedExecutable { pid: 10 })
        );
        assert_eq!(
            chain_finding(&rooted(&[]), &Markers, read),
            Some(LineageFinding::EmptyChain)
        );
    }

    #[test]
    fn a_session_root_is_known_only_by_a_full_path_under_the_windows_directory() {
        assert!(!is_windows_session_root_path("/usr/bin/explorer.exe"));
        assert!(!is_windows_session_root_path(r"C:\Users\dev\explorer.exe"));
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
