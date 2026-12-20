// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Per-console-user home resolution for macOS so a root LaunchDaemon watches
//! signed-in users' agent directories instead of `/var/root`.
//!
//! Usernames exist only inside `LiveConsoleUserProbe` during Directory Services
//! lookup and are dropped immediately (P8).

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::MacOsSensorError;
use crate::catalogue::HarnessCatalogue;

#[cfg(target_os = "macos")]
const WHO_BIN: &str = "/usr/bin/who";
#[cfg(target_os = "macos")]
const ID_BIN: &str = "/usr/bin/id";
#[cfg(target_os = "macos")]
const DSCL_BIN: &str = "/usr/bin/dscl";
const MAX_CONSOLE_USER_LINES: usize = 512;
const MAX_CONSOLE_USERS: usize = 64;
const MAX_USERNAME_LEN: usize = 255;

const FORBIDDEN_HOME_PREFIXES: &[&str] = &[
    "/var/root",
    "/private/var/root",
    "/var/empty",
    "/private/var/empty",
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

/// Drops root, service/system homes, non-absolute paths, and duplicates.
pub fn filter_console_users(users: &[ConsoleUserSession]) -> Vec<ConsoleUserSession> {
    let mut out = BTreeSet::new();
    for user in users {
        if user.uid == 0 || !is_valid_console_home(&user.home_dir) {
            continue;
        }
        out.insert(user.clone());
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
    let mut users = BTreeSet::new();
    for line in output.lines().take(MAX_CONSOLE_USER_LINES) {
        let Some(name) = line.split_whitespace().next() else {
            continue;
        };
        if is_safe_username(name) {
            users.insert(name.to_string());
            if users.len() >= MAX_CONSOLE_USERS {
                break;
            }
        }
    }
    users.into_iter().collect()
}

/// Parses `NFSHomeDirectory` from `/usr/bin/dscl . -read /Users/<user> NFSHomeDirectory`,
/// handling both single-line and multiline (space-containing path) output.
pub fn parse_dscl_home_directory(output: &str) -> Option<PathBuf> {
    let mut lines = output.lines().take(MAX_CONSOLE_USER_LINES);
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

#[cfg(target_os = "macos")]
pub fn enumerate_console_users() -> Result<Vec<ConsoleUserSession>, MacOsSensorError> {
    let who_out = run_cmd(WHO_BIN, &[])?;
    let usernames = parse_who_usernames(&who_out);
    let mut sessions = Vec::new();
    for username in usernames {
        let Some(uid) = run_cmd(ID_BIN, &["-u", &username])
            .ok()
            .and_then(|out| parse_uid_output(&out))
        else {
            continue;
        };
        let record_path = format!("/Users/{username}");
        let Some(home_dir) = run_cmd(DSCL_BIN, &[".", "-read", &record_path, "NFSHomeDirectory"])
            .ok()
            .and_then(|out| parse_dscl_home_directory(&out))
        else {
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
fn run_cmd(program: &str, args: &[&str]) -> Result<String, MacOsSensorError> {
    let output = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .map_err(|err| {
            MacOsSensorError::Source(format!(
                "failed to execute {program} for console users: {err}"
            ))
        })?;
    if !output.status.success() {
        return Err(MacOsSensorError::Source(format!(
            "{program} exited with status {}",
            output.status
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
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

fn is_valid_console_home(path: &Path) -> bool {
    #[cfg(unix)]
    let rooted = path.is_absolute();
    #[cfg(not(unix))]
    let rooted = path.is_absolute() || path.to_string_lossy().starts_with('/');
    if !rooted {
        return false;
    }
    if path == Path::new("/") {
        return false;
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return false;
    }
    !FORBIDDEN_HOME_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(Path::new(prefix)))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(
            roots.iter().all(|root| !root.starts_with("/var/root")),
            "watch roots must never include /var/root"
        );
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
}
