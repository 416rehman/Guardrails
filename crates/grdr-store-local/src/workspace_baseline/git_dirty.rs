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
use crate::fs_hardening::{is_symlink_or_reparse, open_nofollow_read};

const GIT_STATUS_TIMEOUT: Duration = Duration::from_secs(5);
const GIT_POLL_INTERVAL: Duration = Duration::from_millis(5);
const MAX_GIT_CONFIG_BYTES: u64 = 262_144;
const MAX_GIT_CONFIG_LIST_BYTES: u64 = 262_144;
const STREAM_CHUNK_BYTES: usize = 8_192;
const NULL_DEVICE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };
const SAFE_CONFIG_CWD: &str = if cfg!(windows) { r"C:\" } else { "/" };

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

trait FieldSink: Send + 'static {
    type Output: Send + 'static;
    fn push_field(&mut self, field: &[u8]) -> bool;
    fn finish(self) -> Option<Self::Output>;
}

struct StreamReader<S> {
    sink: S,
    pending: Vec<u8>,
    total_bytes: u64,
    max_bytes: u64,
}

impl<S: FieldSink> StreamReader<S> {
    fn new(sink: S, max_bytes: u64) -> Self {
        Self {
            sink,
            pending: Vec::new(),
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
            let Some(before) = rest.get(..pos) else {
                return false;
            };
            let ok = if self.pending.is_empty() {
                self.sink.push_field(before)
            } else {
                self.pending.extend_from_slice(before);
                let field = std::mem::take(&mut self.pending);
                self.sink.push_field(&field)
            };
            if !ok {
                return false;
            }
            rest = rest.get(pos.saturating_add(1)..).unwrap_or(&[]);
        }
        if !rest.is_empty() {
            self.pending.extend_from_slice(rest);
        }
        true
    }

    fn finish(mut self) -> Option<S::Output> {
        if !self.pending.is_empty() {
            let field = std::mem::take(&mut self.pending);
            if !self.sink.push_field(&field) {
                return None;
            }
        }
        self.sink.finish()
    }
}

struct PorcelainSink {
    keys: BTreeSet<String>,
    expecting_orig: bool,
}

impl PorcelainSink {
    fn new() -> Self {
        Self {
            keys: BTreeSet::new(),
            expecting_orig: false,
        }
    }
}

impl FieldSink for PorcelainSink {
    type Output = BTreeSet<String>;

    fn push_field(&mut self, field: &[u8]) -> bool {
        if self.expecting_orig {
            insert_valid_key(&mut self.keys, field);
            self.expecting_orig = false;
            return true;
        }
        if field.len() < 4 {
            return true;
        }
        let (Some(&x), Some(&y), Some(&sep)) = (field.first(), field.get(1), field.get(2)) else {
            return true;
        };
        if sep != b' ' {
            return true;
        }
        // Per git-status(1) porcelain v1 -z, only the X column marks rename/copy with a paired orig path.
        let is_rename_or_copy = matches!(x, b'R' | b'C');
        if (x == b'!' && y == b'!') || (x == b' ' && y == b' ') {
            self.expecting_orig = is_rename_or_copy;
            return true;
        }
        if let Some(path_bytes) = field.get(3..) {
            insert_valid_key(&mut self.keys, path_bytes);
        }
        self.expecting_orig = is_rename_or_copy;
        true
    }

    fn finish(self) -> Option<Self::Output> {
        Some(self.keys)
    }
}

struct ConfigSafetySink {
    unsafe_found: bool,
}

impl FieldSink for ConfigSafetySink {
    type Output = bool;

    fn push_field(&mut self, field: &[u8]) -> bool {
        let key_bytes = field.split(|&b| b == b'\n').next().unwrap_or(field);
        let Ok(key) = std::str::from_utf8(key_bytes) else {
            self.unsafe_found = true;
            return false;
        };
        let lower = key.to_ascii_lowercase();
        if lower.starts_with("filter.")
            || lower.starts_with("include.")
            || lower.starts_with("includeif.")
            || lower == "core.worktree"
        {
            self.unsafe_found = true;
            return false;
        }
        true
    }

    fn finish(self) -> Option<Self::Output> {
        Some(!self.unsafe_found)
    }
}

/// Inspects `root` and, when a safe git work tree is present, streams
/// `git status --porcelain=v1 -z --untracked-files=all --no-optional-locks`.
pub(crate) fn git_unrecoverable_keys(root: &Path, max_output_bytes: u64) -> GitStatusOutcome {
    let git_bin = resolve_trusted_git();
    match inspect_git_marker(root, git_bin.as_deref()) {
        GitMarker::None => return GitStatusOutcome::NotAGitRepo,
        GitMarker::Unsafe => return GitStatusOutcome::UnavailableOrUnsafe,
        GitMarker::Repo => {}
    }
    let Some(git_bin) = git_bin else {
        return GitStatusOutcome::UnavailableOrUnsafe;
    };
    let mut cmd = base_git_command(&git_bin);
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
    match run_bounded_command(
        cmd,
        None,
        PorcelainSink::new(),
        max_output_bytes,
        GIT_STATUS_TIMEOUT,
    ) {
        Some(keys) => GitStatusOutcome::GitWorkTree(keys),
        None => GitStatusOutcome::UnavailableOrUnsafe,
    }
}

fn base_git_command(git_bin: &Path) -> Command {
    let mut cmd = Command::new(git_bin);
    sanitize_git_env_from(&mut cmd, std::env::vars_os());
    cmd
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
    for candidate in ["/usr/bin/git", "/bin/git"] {
        let path = Path::new(candidate);
        let Some(parent) = path.parent() else {
            continue;
        };
        let (Ok(parent_meta), Ok(meta)) =
            (fs::symlink_metadata(parent), fs::symlink_metadata(path))
        else {
            continue;
        };
        let parent_safe = !is_symlink_or_reparse(&parent_meta)
            && parent_meta.is_dir()
            && parent_meta.uid() == 0
            && (parent_meta.mode() & 0o022) == 0;
        let bin_safe = !is_symlink_or_reparse(&meta)
            && meta.is_file()
            && meta.uid() == 0
            && (meta.mode() & 0o022) == 0
            && (meta.mode() & 0o111) != 0;
        if parent_safe && bin_safe {
            return Some(path.to_path_buf());
        }
    }
    None
}

#[cfg(windows)]
fn resolve_trusted_git() -> Option<PathBuf> {
    use crate::fs_hardening::ensure_ancestors_safe;
    // Do not read inherited SystemDrive/ProgramFiles env vars; probe only fixed system paths.
    let candidates = [
        r"C:\Program Files\Git\mingw64\bin\git.exe",
        r"C:\Program Files\Git\cmd\git.exe",
        r"C:\Program Files (x86)\Git\mingw64\bin\git.exe",
        r"C:\Program Files (x86)\Git\cmd\git.exe",
    ];
    for candidate in candidates {
        let path = Path::new(candidate);
        if ensure_ancestors_safe(path).is_err() {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(path) else {
            continue;
        };
        if !is_symlink_or_reparse(&meta) && meta.is_file() {
            return Some(path.to_path_buf());
        }
    }
    None
}

#[cfg(not(any(unix, windows)))]
fn resolve_trusted_git() -> Option<PathBuf> {
    None
}

fn inspect_git_marker(root: &Path, git_bin: Option<&Path>) -> GitMarker {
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
                return inspect_git_dir(&candidate, git_bin);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                current = dir.parent();
            }
            Err(_) => return GitMarker::Unsafe,
        }
    }
    GitMarker::None
}

fn inspect_git_dir(git_dir: &Path, git_bin: Option<&Path>) -> GitMarker {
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
    let Some(git_bin) = git_bin else {
        return GitMarker::Unsafe;
    };
    for name in ["config", "config.worktree"] {
        if !git_config_is_safe(git_bin, &git_dir.join(name)) {
            return GitMarker::Unsafe;
        }
    }
    GitMarker::Repo
}

/// Validates a repo config file via `git config --file - --no-includes --list -z` reading from
/// an `open_nofollow_read` descriptor so there is no path TOCTOU, no `\\?\` path issue on Windows,
/// and no hand-rolled INI parser differential.
fn git_config_is_safe(git_bin: &Path, path: &Path) -> bool {
    let file = match open_nofollow_read(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if is_symlink_or_reparse(&meta) || !meta.is_file() || meta.len() > MAX_GIT_CONFIG_BYTES {
        return false;
    }
    let mut cmd = base_git_command(git_bin);
    cmd.current_dir(SAFE_CONFIG_CWD)
        .env("GIT_CEILING_DIRECTORIES", SAFE_CONFIG_CWD)
        .args(["config", "--file", "-", "--no-includes", "--list", "-z"]);
    run_bounded_command(
        cmd,
        Some(file),
        ConfigSafetySink {
            unsafe_found: false,
        },
        MAX_GIT_CONFIG_LIST_BYTES,
        GIT_STATUS_TIMEOUT,
    )
    .unwrap_or(false)
}

fn run_bounded_command<S: FieldSink>(
    mut cmd: Command,
    stdin_file: Option<fs::File>,
    sink: S,
    max_output_bytes: u64,
    timeout: Duration,
) -> Option<S::Output> {
    let deadline = Instant::now().checked_add(timeout)?;
    let stdin = match stdin_file {
        Some(file) => Stdio::from(file),
        None => Stdio::null(),
    };
    let mut child = cmd
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let parsed = read_stream_bounded(stdout, sink, max_output_bytes);
        let _ = tx.send(parsed);
    });
    let output = match rx.recv_timeout(timeout) {
        Ok(Some(output)) => output,
        Ok(None) | Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success().then_some(output),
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

fn read_stream_bounded<R: Read, S: FieldSink>(
    mut reader: R,
    sink: S,
    max_output_bytes: u64,
) -> Option<S::Output> {
    let mut stream = StreamReader::new(sink, max_output_bytes);
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return stream.finish(),
            Ok(n) => {
                let chunk = buf.get(..n)?;
                if !stream.push_chunk(chunk) {
                    drop(reader);
                    return None;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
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

    fn parse_porcelain_z(bytes: &[u8]) -> BTreeSet<String> {
        let mut reader = StreamReader::new(PorcelainSink::new(), u64::MAX);
        assert!(reader.push_chunk(bytes));
        reader.finish().unwrap_or_default()
    }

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
    fn git_config_parser_rejects_all_bypass_payloads() {
        let Some(git_bin) = resolve_trusted_git() else {
            return;
        };
        let base = std::env::temp_dir().join(format!("grdr-wb-cfg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        assert!(fs::create_dir_all(&base).is_ok());

        let payloads = [
            "\u{feff}[filter \"x\"]\n\tclean = evil\n",
            "[filter.x]\n\tclean = evil\n",
            "[foo][filter \"x\"]\n\tclean = evil\n",
            "[core] worktree = /tmp/outside\n",
            "[INCLUDE]\n\tpath = /tmp/x\n",
            "[includeIf \"gitdir:x\"]\n\tpath = y\n",
        ];
        for (idx, body) in payloads.iter().enumerate() {
            let cfg_path = base.join(format!("bad-{idx}.cfg"));
            assert!(fs::write(&cfg_path, body).is_ok());
            assert!(
                !git_config_is_safe(&git_bin, &cfg_path),
                "case {idx}: {body:?}"
            );
        }
        let ok_path = base.join("ok.cfg");
        assert!(fs::write(&ok_path, "[core]\n\trepositoryformatversion = 0\n").is_ok());
        assert!(git_config_is_safe(&git_bin, &ok_path));
        let _ = fs::remove_dir_all(&base);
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
        let out = run_bounded_command(cmd, None, PorcelainSink::new(), 64, Duration::from_secs(5));
        assert!(out.is_none());
        assert!(start.elapsed() < Duration::from_secs(3));
    }
}
