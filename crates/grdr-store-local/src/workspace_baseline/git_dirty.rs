// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Identifies workspace files that git cannot restore (modified, staged, and untracked non-ignored
//! paths) so the eager fallback copies only those at session start (docs/design/16 section 9).
//! Spawns `git` from trusted system directories with sanitized environment/config and bounded
//! streaming output and wall-clock timeout.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::paths::{path_key, validate_baseline_rel_path};
use super::scan::MAX_SCAN_DEPTH;
use crate::fs_hardening::{is_symlink_or_reparse, read_bounded_nofollow};

const GIT_STATUS_TIMEOUT: Duration = Duration::from_secs(5);
const GIT_POLL_INTERVAL: Duration = Duration::from_millis(5);
const MAX_GIT_CONFIG_BYTES: usize = 262_144;
const STREAM_CHUNK_BYTES: usize = 8_192;
const NULL_DEVICE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

/// Result of inspecting `root` as a git work tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GitStatusOutcome {
    /// Valid git work tree with no unsafe config directives; contains normalized dirty keys.
    GitWorkTree(BTreeSet<String>),
    /// No real git repository covers `root`.
    NotAGitRepo,
    /// A git repository may cover `root`, but status could not be obtained safely within bounds.
    UnavailableOrUnsafe,
}

enum GitMarker {
    Repo,
    None,
    Unsafe,
}

struct StreamParser {
    keys: BTreeSet<String>,
    pending: Vec<u8>,
    expecting_orig: bool,
    total_bytes: u64,
    max_bytes: u64,
}

impl StreamParser {
    fn new(max_bytes: u64) -> Self {
        Self {
            keys: BTreeSet::new(),
            pending: Vec::new(),
            expecting_orig: false,
            total_bytes: 0,
            max_bytes,
        }
    }

    fn push_chunk(&mut self, chunk: &[u8]) -> bool {
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        if self.total_bytes > self.max_bytes {
            return false;
        }
        let mut rest = chunk;
        while let Some(pos) = rest.iter().position(|&b| b == 0) {
            if let Some(before) = rest.get(..pos) {
                if self.pending.is_empty() {
                    self.process_field(before);
                } else {
                    self.pending.extend_from_slice(before);
                    let field = std::mem::take(&mut self.pending);
                    self.process_field(&field);
                }
            }
            rest = rest.get(pos.saturating_add(1)..).unwrap_or(&[]);
        }
        if !rest.is_empty() {
            self.pending.extend_from_slice(rest);
        }
        true
    }

    fn finish(mut self) -> BTreeSet<String> {
        if !self.pending.is_empty() {
            let field = std::mem::take(&mut self.pending);
            self.process_field(&field);
        }
        self.keys
    }

    fn process_field(&mut self, field: &[u8]) {
        if self.expecting_orig {
            insert_valid_key(&mut self.keys, field);
            self.expecting_orig = false;
            return;
        }
        if field.len() < 4 {
            return;
        }
        let (Some(&x), Some(&y), Some(&sep)) = (field.first(), field.get(1), field.get(2)) else {
            return;
        };
        if sep != b' ' {
            return;
        }
        // Per git-status(1) porcelain v1 -z, only the X column marks rename/copy with a paired orig path.
        let is_rename_or_copy = matches!(x, b'R' | b'C');
        if (x == b'!' && y == b'!') || (x == b' ' && y == b' ') {
            self.expecting_orig = is_rename_or_copy;
            return;
        }
        if let Some(path_bytes) = field.get(3..) {
            insert_valid_key(&mut self.keys, path_bytes);
        }
        self.expecting_orig = is_rename_or_copy;
    }
}

/// Inspects `root` and, when a safe git work tree is present, streams
/// `git status --porcelain=v1 -z --untracked-files=all --no-optional-locks`.
pub(crate) fn git_unrecoverable_keys(root: &Path, max_output_bytes: u64) -> GitStatusOutcome {
    match inspect_git_marker(root) {
        GitMarker::None => return GitStatusOutcome::NotAGitRepo,
        GitMarker::Unsafe => return GitStatusOutcome::UnavailableOrUnsafe,
        GitMarker::Repo => {}
    }
    let Some(git_bin) = resolve_trusted_git() else {
        return GitStatusOutcome::UnavailableOrUnsafe;
    };
    let mut cmd = Command::new(git_bin);
    sanitize_git_env(&mut cmd);
    cmd.arg("-C")
        .arg(root)
        .arg("--no-optional-locks")
        .args(["-c", "core.fsmonitor=false"])
        .arg("-c")
        .arg(format!("core.hooksPath={NULL_DEVICE}"))
        .args([
            "-c",
            "status.submoduleSummary=false",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "core.pager=cat",
            "-c",
            "core.quotepath=false",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
        ]);
    match run_bounded_command(cmd, max_output_bytes, GIT_STATUS_TIMEOUT) {
        Some(keys) => GitStatusOutcome::GitWorkTree(keys),
        None => GitStatusOutcome::UnavailableOrUnsafe,
    }
}

fn sanitize_git_env(cmd: &mut Command) {
    sanitize_git_env_from(cmd, std::env::vars_os());
}

fn sanitize_git_env_from(
    cmd: &mut Command,
    vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) {
    for (key, _) in vars {
        let is_git = key
            .to_str()
            .is_some_and(|s| s.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("git_")));
        if is_git {
            cmd.env_remove(key);
        }
    }
    cmd.env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", NULL_DEVICE)
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
}

#[cfg(unix)]
fn resolve_trusted_git() -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    for candidate in ["/usr/bin/git", "/bin/git", "/usr/local/bin/git"] {
        let path = Path::new(candidate);
        let Ok(meta) = fs::symlink_metadata(path) else {
            continue;
        };
        let mode = meta.mode();
        if !is_symlink_or_reparse(&meta)
            && meta.is_file()
            && meta.uid() == 0
            && (mode & 0o022) == 0
            && (mode & 0o111) != 0
        {
            return Some(path.to_path_buf());
        }
    }
    None
}

#[cfg(windows)]
fn resolve_trusted_git() -> Option<PathBuf> {
    let drive = std::env::var("SystemDrive")
        .ok()
        .filter(|d| {
            let b = d.as_bytes();
            b.len() == 2
                && b.first().is_some_and(u8::is_ascii_alphabetic)
                && b.get(1) == Some(&b':')
        })
        .unwrap_or_else(|| "C:".to_owned());
    let candidates = [
        format!(r"{drive}\Program Files\Git\cmd\git.exe"),
        format!(r"{drive}\Program Files\Git\mingw64\bin\git.exe"),
        format!(r"{drive}\Program Files (x86)\Git\cmd\git.exe"),
    ];
    for candidate in candidates {
        let path = PathBuf::from(candidate);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !is_symlink_or_reparse(&meta) && meta.is_file() {
            return Some(path);
        }
    }
    None
}

#[cfg(not(any(unix, windows)))]
fn resolve_trusted_git() -> Option<PathBuf> {
    None
}

fn inspect_git_marker(root: &Path) -> GitMarker {
    let mut current = Some(root);
    let mut steps: usize = 0;
    while let Some(dir) = current {
        steps = steps.saturating_add(1);
        if steps > MAX_SCAN_DEPTH {
            return GitMarker::Unsafe;
        }
        let candidate = dir.join(".git");
        match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return GitMarker::Unsafe;
                }
                return inspect_git_dir(&candidate);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                current = dir.parent();
            }
            Err(_) => return GitMarker::Unsafe,
        }
    }
    GitMarker::None
}

fn inspect_git_dir(git_dir: &Path) -> GitMarker {
    match fs::symlink_metadata(git_dir.join("commondir")) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        _ => return GitMarker::Unsafe,
    }
    let head_ok = match fs::symlink_metadata(git_dir.join("HEAD")) {
        Ok(meta) if !is_symlink_or_reparse(&meta) && meta.is_file() => true,
        Ok(_) => return GitMarker::Unsafe,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(_) => return GitMarker::Unsafe,
    };
    let objects_ok = match fs::symlink_metadata(git_dir.join("objects")) {
        Ok(meta) if !is_symlink_or_reparse(&meta) && meta.is_dir() => true,
        Ok(_) => return GitMarker::Unsafe,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(_) => return GitMarker::Unsafe,
    };
    if !head_ok || !objects_ok {
        return GitMarker::None;
    }
    for name in ["config", "config.worktree"] {
        if !git_config_is_safe(&git_dir.join(name)) {
            return GitMarker::Unsafe;
        }
    }
    GitMarker::Repo
}

fn git_config_is_safe(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => true,
        Err(_) => false,
        Ok(meta) if is_symlink_or_reparse(&meta) || !meta.is_file() => false,
        Ok(_) => {
            let Ok(bytes) = read_bounded_nofollow(path, MAX_GIT_CONFIG_BYTES) else {
                return false;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                return false;
            };
            !has_unsafe_git_config(text)
        }
    }
}

/// Rejects git config files containing `filter`, `include`, `includeIf`, or `core.worktree`.
fn has_unsafe_git_config(text: &str) -> bool {
    let mut section = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(after_open) = line.strip_prefix('[') {
            let name_end = after_open
                .find(|c: char| c.is_whitespace() || c == '"' || c == ']')
                .unwrap_or(after_open.len());
            let name = after_open
                .get(..name_end)
                .unwrap_or("")
                .to_ascii_lowercase();
            if name.is_empty() || matches!(name.as_str(), "filter" | "include" | "includeif") {
                return true;
            }
            section = name;
            continue;
        }
        if section == "core"
            && let Some((key, _)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("worktree")
        {
            return true;
        }
    }
    false
}

fn run_bounded_command(
    mut cmd: Command,
    max_output_bytes: u64,
    timeout: Duration,
) -> Option<BTreeSet<String>> {
    let deadline = Instant::now().checked_add(timeout)?;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let parsed = read_porcelain_z_bounded(stdout, max_output_bytes);
        let _ = tx.send(parsed);
    });
    let keys = match rx.recv_timeout(timeout) {
        Ok(Some(keys)) => keys,
        Ok(None) | Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success().then_some(keys),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                thread::sleep(GIT_POLL_INTERVAL);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn read_porcelain_z_bounded<R: Read>(
    mut reader: R,
    max_output_bytes: u64,
) -> Option<BTreeSet<String>> {
    let mut parser = StreamParser::new(max_output_bytes);
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Some(parser.finish()),
            Ok(n) => {
                let chunk = buf.get(..n)?;
                if !parser.push_chunk(chunk) {
                    drop(reader);
                    return None;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
}

/// Parses `git status --porcelain=v1 -z` output into validated, case-normalized path keys.
#[cfg(test)]
pub(crate) fn parse_porcelain_z(bytes: &[u8]) -> BTreeSet<String> {
    let mut parser = StreamParser::new(u64::MAX);
    let _ = parser.push_chunk(bytes);
    parser.finish()
}

fn insert_valid_key(keys: &mut BTreeSet<String>, path_bytes: &[u8]) {
    let Ok(path) = std::str::from_utf8(path_bytes) else {
        return;
    };
    if validate_baseline_rel_path(path).is_ok() {
        keys.insert(path_key(path));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn porcelain_z_extracts_modified_staged_untracked_and_renames_only() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b" M src/modified.rs\0");
        raw.extend_from_slice(b"M  src/staged.rs\0");
        raw.extend_from_slice(b"?? notes/new file.txt\0");
        raw.extend_from_slice(b"R  src/after.rs\0src/before.rs\0");
        raw.extend_from_slice(b" C src/not_a_y_copy.rs\0");
        raw.extend_from_slice(b"!! target/debug/app\0");
        raw.extend_from_slice(b"   src/clean.rs\0");

        let parsed = parse_porcelain_z(&raw);
        assert!(parsed.contains(&path_key("src/modified.rs")));
        assert!(parsed.contains(&path_key("src/staged.rs")));
        assert!(parsed.contains(&path_key("notes/new file.txt")));
        assert!(parsed.contains(&path_key("src/after.rs")));
        assert!(parsed.contains(&path_key("src/before.rs")));
        assert!(parsed.contains(&path_key("src/not_a_y_copy.rs")));
        assert!(!parsed.contains(&path_key("target/debug/app")));
        assert!(!parsed.contains(&path_key("src/clean.rs")));
        assert_eq!(parsed.len(), 6);
    }

    #[test]
    fn unsafe_git_config_is_rejected() {
        assert!(has_unsafe_git_config("[filter \"lfs\"]\n\tclean = evil\n"));
        assert!(has_unsafe_git_config("[INCLUDE]\n\tpath = /tmp/x\n"));
        assert!(has_unsafe_git_config(
            "[includeIf \"gitdir:x\"]\n\tpath = y\n"
        ));
        assert!(has_unsafe_git_config("[core]\n\tworktree = /tmp/outside\n"));
        assert!(!has_unsafe_git_config(
            "[core]\n\trepositoryformatversion = 0\n"
        ));
    }

    #[test]
    fn sanitize_git_env_strips_git_dir_and_pins_hardened_vars() {
        let mut cmd = Command::new("git");
        sanitize_git_env_from(
            &mut cmd,
            [
                ("GIT_DIR".into(), "/tmp/evil".into()),
                ("git_work_tree".into(), "/tmp/evil".into()),
                ("PATH".into(), "/usr/bin".into()),
            ],
        );
        let envs: Vec<_> = cmd.get_envs().collect();
        assert!(envs.iter().any(|(k, v)| *k == "GIT_DIR" && v.is_none()));
        assert!(
            envs.iter()
                .any(|(k, v)| *k == "git_work_tree" && v.is_none())
        );
        assert!(
            envs.iter()
                .any(|(k, v)| *k == "GIT_CONFIG_NOSYSTEM" && *v == Some("1".as_ref()))
        );
        assert!(
            envs.iter()
                .any(|(k, v)| *k == "GIT_CONFIG_GLOBAL" && *v == Some(NULL_DEVICE.as_ref()))
        );
        assert!(!envs.iter().any(|(k, _)| *k == "PATH"));
    }

    #[test]
    fn bounded_command_kills_and_reaps_oversized_stdout_without_deadlock() {
        let Some(git_bin) = resolve_trusted_git() else {
            return;
        };
        let mut cmd = Command::new(git_bin);
        cmd.arg("--help");
        let start = Instant::now();
        let out = run_bounded_command(cmd, 64, Duration::from_secs(5));
        assert!(out.is_none());
        assert!(start.elapsed() < Duration::from_secs(3));
    }
}
