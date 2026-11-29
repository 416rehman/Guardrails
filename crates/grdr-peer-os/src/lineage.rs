// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The one agent-lineage rule (D-31, 23-24): a caller whose parent chain holds an agent, an
//! unidentifiable process, an unreadable command line or a tree that stopped before its root is
//! treated as agent-controlled. The
//! daemon, the CLI and tests all call [`chain_indicates_agent_or_untrusted`]; each supplies only
//! its own agent catalogue through [`AgentMarkers`].

use std::path::Path;

use crate::ParentChainNode;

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

/// True when the chain is empty, holds an agent, or cannot be fully identified.
#[must_use]
pub fn chain_indicates_agent_or_untrusted<M, F>(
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
        let argv = match read_cmdline(node.pid) {
            CmdlineRead::Unreadable => return true,
            CmdlineRead::Unsupported => continue,
            CmdlineRead::Text(text) => split_command_line(&text),
            CmdlineRead::Argv(argv) => argv,
        };
        if argv_indicates_agent(&argv, markers) {
            return true;
        }
    }
    false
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
pub fn walk_indicates_agent_or_untrusted<M, F>(
    walk: Result<Vec<ParentChainNode>, crate::PeerError>,
    markers: &M,
    read_cmdline: F,
) -> bool
where
    M: AgentMarkers + ?Sized,
    F: FnMut(u32) -> CmdlineRead,
{
    match walk {
        Ok(chain) => chain_indicates_agent_or_untrusted(&chain, markers, read_cmdline),
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        }
    }

    fn untrusted(chain: &[ParentChainNode], cmdline: CmdlineRead) -> bool {
        chain_indicates_agent_or_untrusted(chain, &Markers, |_| cmdline.clone())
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
        let stopped: Result<Vec<ParentChainNode>, crate::PeerError> =
            Err(crate::PeerError::Unverifiable("parent exited".into()));
        assert!(walk_indicates_agent_or_untrusted(stopped, &Markers, |_| {
            CmdlineRead::Unsupported
        }));
        let complete = Ok(vec![node(4243, Some("/usr/bin/bash"))]);
        assert!(!walk_indicates_agent_or_untrusted(
            complete,
            &Markers,
            |_| { CmdlineRead::Unsupported }
        ));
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
