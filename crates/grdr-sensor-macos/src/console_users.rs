// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Per-console-user home resolution for macOS so a root LaunchDaemon watches
//! signed-in users' agent directories instead of `/var/root`.
//!
//! Usernames exist only inside `LiveConsoleUserProbe` during Directory Services
//! lookup and are dropped immediately (P8).

use std::collections::BTreeSet;
#[cfg(any(target_os = "macos", test))]
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::MacOsSensorError;
use crate::brand::MacOsLimitsSnapshot;
use crate::catalogue::HarnessCatalogue;

#[cfg(target_os = "macos")]
const WHO_BIN: &str = "/usr/bin/who";
#[cfg(target_os = "macos")]
const ID_BIN: &str = "/usr/bin/id";
#[cfg(target_os = "macos")]
const DSCL_BIN: &str = "/usr/bin/dscl";
#[cfg(target_os = "macos")]
const PROBE_POLL_INTERVAL_MS: u64 = 10;
const FALLBACK_MAX_LINES: usize = 512;
const FALLBACK_MAX_USERS: usize = 256;
const MAX_USERNAME_LEN: usize = 255;

const FORBIDDEN_HOME_PREFIXES: &[&str] = &[
    "/var/root",
    "/private/var/root",
    "/var/empty",
    "/private/var/empty",
    "/dev",
    "/var/db",
    "/private/var/db",
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ConsoleUserSession {
    pub uid: u32,
    pub home_dir: PathBuf,
}

pub trait ConsoleUserProbe: Send {
    fn list_console_users(&mut self) -> Result<Vec<ConsoleUserSession>, MacOsSensorError>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LiveConsoleUserProbe;

impl ConsoleUserProbe for LiveConsoleUserProbe {
    fn list_console_users(&mut self) -> Result<Vec<ConsoleUserSession>, MacOsSensorError> {
        enumerate_console_users()
    }
}

/// Drops root, service/system homes, non-absolute paths, control chars, `.`, `..`, and duplicates.
pub fn filter_console_users(users: &[ConsoleUserSession]) -> Vec<ConsoleUserSession> {
    let max_users = MacOsLimitsSnapshot::try_embedded()
        .map(|l| l.max_pending_handoff_paths)
        .unwrap_or(FALLBACK_MAX_USERS);
    let mut out = BTreeSet::new();
    for user in users {
        if user.uid == 0 || !is_valid_console_home(&user.home_dir) {
            continue;
        }
        out.insert(user.clone());
        if out.len() >= max_users {
            break;
        }
    }
    out.into_iter().collect()
}

/// Builds deduplicated watch roots across all valid console users plus optional workspace root.
/// When no valid console user is present, only workspace and absolute system paths are returned.
pub fn resolve_multi_user_watch_roots(
    catalogue: &HarnessCatalogue,
    users: &[ConsoleUserSession],
    workspace_root: Option<&Path>,
) -> Vec<PathBuf> {
    let filtered = filter_console_users(users);
    if filtered.is_empty() {
        return catalogue.resolve_watch_roots(None, workspace_root);
    }
    let mut roots = BTreeSet::new();
    for user in &filtered {
        for root in catalogue.resolve_watch_roots(Some(&user.home_dir), workspace_root) {
            roots.insert(root);
        }
    }
    roots.into_iter().collect()
}

/// Infers the owning agent id for a watched path across all active console-user homes.
pub fn infer_agent_for_users<'a>(
    catalogue: &'a HarnessCatalogue,
    path: &Path,
    user_homes: &[PathBuf],
    workspace_root: Option<&Path>,
) -> Option<&'a str> {
    if user_homes.is_empty() {
        return catalogue.infer_agent_for_watch_path(path, None, workspace_root);
    }
    for home in user_homes {
        if let Some(agent) = catalogue.infer_agent_for_watch_path(path, Some(home), workspace_root)
        {
            return Some(agent);
        }
    }
    None
}

/// Parses unique safe non-root usernames from `/usr/bin/who` output.
pub fn parse_who_usernames(output: &str) -> Vec<String> {
    let (max_lines, max_users) = MacOsLimitsSnapshot::try_embedded()
        .map(|l| (l.max_callback_batch, l.max_pending_handoff_paths))
        .unwrap_or((FALLBACK_MAX_LINES, FALLBACK_MAX_USERS));
    let mut users = BTreeSet::new();
    for line in output.lines().take(max_lines) {
        let Some(name) = line.split_whitespace().next() else {
            continue;
        };
        if is_safe_username(name) {
            users.insert(name.to_string());
            if users.len() >= max_users {
                break;
            }
        }
    }
    users.into_iter().collect()
}

/// Parses `NFSHomeDirectory` from `/usr/bin/dscl . -read /Users/<user> NFSHomeDirectory`,
/// handling both single-line and multiline (space-containing path) output.
pub fn parse_dscl_home_directory(output: &str) -> Option<PathBuf> {
    let max_lines = MacOsLimitsSnapshot::try_embedded()
        .map(|l| l.max_callback_batch)
        .unwrap_or(FALLBACK_MAX_LINES);
    let mut lines = output.lines().take(max_lines);
    while let Some(line) = lines.next() {
        let Some(rest) = line.strip_prefix("NFSHomeDirectory:") else {
            continue;
        };
        let inline = rest.trim();
        let raw = if !inline.is_empty() {
            inline
        } else {
            lines.next().map(str::trim).unwrap_or_default()
        };
        if raw.is_empty() {
            return None;
        }
        let path = PathBuf::from(raw);
        return is_valid_console_home(&path).then_some(path);
    }
    None
}

/// Parses a non-root numeric UID from `/usr/bin/id -u <user>`.
pub fn parse_uid_output(output: &str) -> Option<u32> {
    let uid = output.trim().parse::<u32>().ok()?;
    (uid != 0).then_some(uid)
}

/// Reads at most `max_bytes` from `reader`, failing closed if the stream exceeds the cap.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn read_capped_bytes(
    reader: impl Read,
    max_bytes: usize,
) -> Result<Vec<u8>, MacOsSensorError> {
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| MacOsSensorError::Source(format!("failed reading probe stdout: {err}")))?;
    if buf.len() > max_bytes {
        return Err(MacOsSensorError::Source(format!(
            "probe stdout exceeded {max_bytes} byte cap"
        )));
    }
    Ok(buf)
}

#[cfg(target_os = "macos")]
pub fn enumerate_console_users() -> Result<Vec<ConsoleUserSession>, MacOsSensorError> {
    let limits = MacOsLimitsSnapshot::try_embedded()?;
    let timeout = std::time::Duration::from_millis(limits.ipc_read_timeout_ms.max(100));
    let max_bytes = limits.transcript_chunk_max_bytes;
    let who_out = run_cmd_bounded(WHO_BIN, &[], timeout, max_bytes)?;
    let usernames = parse_who_usernames(&who_out);
    let mut sessions = Vec::new();
    for username in usernames {
        let Some(uid) = run_cmd_bounded(ID_BIN, &["-u", &username], timeout, max_bytes)
            .ok()
            .and_then(|out| parse_uid_output(&out))
        else {
            continue;
        };
        let record_path = format!("/Users/{username}");
        let Some(home_dir) = run_cmd_bounded(
            DSCL_BIN,
            &[".", "-read", &record_path, "NFSHomeDirectory"],
            timeout,
            max_bytes,
        )
        .ok()
        .and_then(|out| parse_dscl_home_directory(&out)) else {
            continue;
        };
        sessions.push(ConsoleUserSession { uid, home_dir });
    }
    Ok(filter_console_users(&sessions))
}

#[cfg(not(target_os = "macos"))]
pub fn enumerate_console_users() -> Result<Vec<ConsoleUserSession>, MacOsSensorError> {
    Ok(Vec::new())
}

#[cfg(target_os = "macos")]
fn run_cmd_bounded(
    program: &str,
    args: &[&str],
    timeout: std::time::Duration,
    max_bytes: usize,
) -> Result<String, MacOsSensorError> {
    let mut child = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|err| {
            MacOsSensorError::Source(format!(
                "failed to execute {program} for console users: {err}"
            ))
        })?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| MacOsSensorError::Source(format!("{program} stdout pipe unavailable")))?;
    let reader = std::thread::spawn(move || read_capped_bytes(stdout, max_bytes));
    let deadline = std::time::Instant::now().checked_add(timeout);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return Err(MacOsSensorError::Source(format!(
                        "{program} timed out after {}ms",
                        timeout.as_millis()
                    )));
                }
                std::thread::sleep(std::time::Duration::from_millis(PROBE_POLL_INTERVAL_MS));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(MacOsSensorError::Source(format!(
                    "failed waiting on {program}: {err}"
                )));
            }
        }
    };
    let bytes = reader
        .join()
        .map_err(|_| MacOsSensorError::Source(format!("{program} reader thread panicked")))??;
    if !status.success() {
        return Err(MacOsSensorError::Source(format!(
            "{program} exited with status {status}"
        )));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn is_safe_username(name: &str) -> bool {
    if name.is_empty()
        || name.len() > MAX_USERNAME_LEN
        || name == "root"
        || name.starts_with('-')
        || name.starts_with('.')
    {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn has_control_chars(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str()
            .as_bytes()
            .iter()
            .any(|b| *b < 0x20 || *b == 0x7f)
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().chars().any(char::is_control)
    }
}

fn path_has_forbidden_prefix(path: &Path, case_insensitive: bool) -> bool {
    let target: Vec<String> = path
        .components()
        .map(|c| {
            let s = c.as_os_str().to_string_lossy();
            if case_insensitive {
                s.to_lowercase()
            } else {
                s.into_owned()
            }
        })
        .collect();
    FORBIDDEN_HOME_PREFIXES.iter().any(|prefix| {
        let pref: Vec<String> = Path::new(prefix)
            .components()
            .map(|c| {
                let s = c.as_os_str().to_string_lossy();
                if case_insensitive {
                    s.to_lowercase()
                } else {
                    s.into_owned()
                }
            })
            .collect();
        target.len() >= pref.len() && target.iter().zip(pref.iter()).all(|(lhs, rhs)| lhs == rhs)
    })
}

fn has_dot_segment(path: &Path) -> bool {
    if path
        .components()
        .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return true;
    }
    // Path::components() normalizes away non-leading `.` segments, so inspect raw segments too.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str()
            .as_bytes()
            .split(|&b| b == b'/')
            .any(|seg| seg == b"." || seg == b"..")
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy()
            .split(['/', '\\'])
            .any(|seg| seg == "." || seg == "..")
    }
}

fn is_valid_console_home(path: &Path) -> bool {
    if path.as_os_str().is_empty() || has_control_chars(path) {
        return false;
    }
    #[cfg(unix)]
    let rooted = path.is_absolute();
    #[cfg(not(unix))]
    let rooted = path.is_absolute() || path.to_string_lossy().starts_with('/');
    if !rooted || path == Path::new("/") {
        return false;
    }
    if has_dot_segment(path) {
        return false;
    }
    let case_insensitive = cfg!(target_os = "macos");
    if path_has_forbidden_prefix(path, case_insensitive) {
        return false;
    }
    if let Ok(resolved) = std::fs::canonicalize(path)
        && (resolved == Path::new("/") || path_has_forbidden_prefix(&resolved, case_insensitive))
    {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn two_console_users_watch_both_homes_and_never_var_root() {
        let catalogue = HarnessCatalogue::embedded();
        let users = vec![
            ConsoleUserSession {
                uid: 0,
                home_dir: PathBuf::from("/var/root"),
            },
            ConsoleUserSession {
                uid: 501,
                home_dir: PathBuf::from("/Users/alice"),
            },
            ConsoleUserSession {
                uid: 502,
                home_dir: PathBuf::from("/Users/bob"),
            },
            ConsoleUserSession {
                uid: 501,
                home_dir: PathBuf::from("/Users/alice"),
            },
            ConsoleUserSession {
                uid: 503,
                home_dir: PathBuf::from("/private/var/root"),
            },
            ConsoleUserSession {
                uid: 504,
                home_dir: PathBuf::from("/var/empty"),
            },
            ConsoleUserSession {
                uid: 505,
                home_dir: PathBuf::from("/"),
            },
            ConsoleUserSession {
                uid: 506,
                home_dir: PathBuf::from("Users/relative"),
            },
            ConsoleUserSession {
                uid: 507,
                home_dir: PathBuf::from("/Users/../var/root"),
            },
            ConsoleUserSession {
                uid: 508,
                home_dir: PathBuf::from("/Users/./alice"),
            },
            ConsoleUserSession {
                uid: 509,
                home_dir: PathBuf::from("/Users/alice\0evil"),
            },
            ConsoleUserSession {
                uid: 510,
                home_dir: PathBuf::from("/Users/alice\nevil"),
            },
            ConsoleUserSession {
                uid: 511,
                home_dir: PathBuf::from("/dev/null"),
            },
            ConsoleUserSession {
                uid: 512,
                home_dir: PathBuf::from("/var/db/daemon"),
            },
            ConsoleUserSession {
                uid: 513,
                home_dir: PathBuf::from("/private/var/db/daemon"),
            },
        ];

        let filtered = filter_console_users(&users);
        assert_eq!(
            filtered,
            vec![
                ConsoleUserSession {
                    uid: 501,
                    home_dir: PathBuf::from("/Users/alice"),
                },
                ConsoleUserSession {
                    uid: 502,
                    home_dir: PathBuf::from("/Users/bob"),
                },
            ]
        );

        let roots = resolve_multi_user_watch_roots(catalogue, &users, None);
        for expected in [
            "/Users/alice/.claude",
            "/Users/alice/.cursor",
            "/Users/bob/.claude",
            "/Users/bob/.cursor",
        ] {
            assert!(
                roots.iter().any(|root| root == Path::new(expected)),
                "missing expected watch root {expected}"
            );
        }
        assert!(roots.iter().all(|root| !root.starts_with("/var/root")));
        assert!(
            roots
                .iter()
                .all(|root| !root.starts_with("/private/var/root"))
        );

        let homes = vec![PathBuf::from("/Users/alice"), PathBuf::from("/Users/bob")];
        assert_eq!(
            infer_agent_for_users(
                catalogue,
                Path::new("/Users/alice/.claude/settings.json"),
                &homes,
                None
            ),
            Some("claude-code")
        );
        assert_eq!(
            infer_agent_for_users(
                catalogue,
                Path::new("/Users/bob/.cursor/hooks.json"),
                &homes,
                None
            ),
            Some("cursor")
        );
    }

    #[test]
    fn forbidden_prefix_check_supports_macos_case_insensitivity() {
        assert!(path_has_forbidden_prefix(Path::new("/VAR/Root"), true));
        assert!(path_has_forbidden_prefix(
            Path::new("/Private/Var/DB/agent"),
            true
        ));
        assert!(path_has_forbidden_prefix(Path::new("/Dev/null"), true));
        assert!(!path_has_forbidden_prefix(Path::new("/var/root2"), true));
        assert!(!path_has_forbidden_prefix(Path::new("/Users/alice"), true));
    }

    #[test]
    fn read_capped_bytes_enforces_stdout_cap() {
        let ok = read_capped_bytes(Cursor::new(b"hello"), 5).expect("exact cap");
        assert_eq!(ok, b"hello");
        assert!(read_capped_bytes(Cursor::new(b"hello!"), 5).is_err());
    }

    #[test]
    fn empty_console_users_never_adds_var_root() {
        let catalogue = HarnessCatalogue::embedded();
        let roots = resolve_multi_user_watch_roots(catalogue, &[], Some(Path::new("/opt/work")));
        assert!(roots.iter().all(|root| !root.starts_with("/var/root")));
        assert!(roots.iter().any(|root| root.starts_with("/opt/work")));
    }

    #[test]
    fn parses_who_id_and_dscl_outputs_safely() {
        let who = "root     console      Dec 20 08:00\n\
                   alice    console      Dec 20 09:00\n\
                   alice    ttys001      Dec 20 09:05\n\
                   -bad     ttys002      Dec 20 09:10\n\
                   bob      ttys003      Dec 20 09:15\n\
                   bad;name ttys004      Dec 20 09:20\n";
        assert_eq!(
            parse_who_usernames(who),
            vec!["alice".to_string(), "bob".to_string()]
        );

        assert_eq!(parse_uid_output("0\n"), None);
        assert_eq!(parse_uid_output("501\n"), Some(501));
        assert_eq!(parse_uid_output("not-a-uid"), None);

        assert_eq!(
            parse_dscl_home_directory("NFSHomeDirectory: /Users/alice\n"),
            Some(PathBuf::from("/Users/alice"))
        );
        assert_eq!(
            parse_dscl_home_directory("NFSHomeDirectory:\n /Users/First Last\n"),
            Some(PathBuf::from("/Users/First Last"))
        );
        assert_eq!(
            parse_dscl_home_directory("NFSHomeDirectory: /var/root\n"),
            None
        );
        assert_eq!(
            parse_dscl_home_directory("NFSHomeDirectory: /var/root2\n"),
            Some(PathBuf::from("/var/root2"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_pointing_into_forbidden_system_dir() {
        let base = std::env::temp_dir().join(format!("grdr-user-sym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("base");
        let link = base.join("fake-home");
        if std::os::unix::fs::symlink("/dev", &link).is_ok() {
            assert!(!is_valid_console_home(&link));
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
