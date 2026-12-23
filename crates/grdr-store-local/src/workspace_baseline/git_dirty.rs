// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Identifies workspace files that git cannot restore (modified, staged, and untracked non-ignored
//! paths) so the eager fallback copies only those at session start (docs/design/16 section 9).

use std::collections::BTreeSet;
use std::path::{Component, Path};

use super::bounded_cmd::{FieldSink, run_bounded_command};
use super::git_safety::{
    GIT_STATUS_TIMEOUT, GitMarker, NULL_DEVICE, base_git_command, inspect_git_marker,
    resolve_trusted_git, strip_windows_verbatim,
};
use super::paths::{path_eq, path_key, validate_baseline_rel_path};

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

struct PorcelainSink {
    keys: BTreeSet<String>,
    prefix_segments: Vec<String>,
    max_keys: usize,
    expecting_orig: bool,
}

impl PorcelainSink {
    fn new(prefix_segments: Vec<String>, max_keys: usize) -> Self {
        Self {
            keys: BTreeSet::new(),
            prefix_segments,
            max_keys,
            expecting_orig: false,
        }
    }

    fn record_path(&mut self, path_bytes: &[u8]) -> bool {
        let Ok(raw_path) = std::str::from_utf8(path_bytes) else {
            return true;
        };
        let Some(rel) = strip_prefix_segments(raw_path, &self.prefix_segments) else {
            return true;
        };
        if validate_baseline_rel_path(&rel).is_err() {
            return true;
        }
        let key = path_key(&rel);
        if self.keys.contains(&key) {
            return true;
        }
        if self.keys.len() >= self.max_keys {
            return false;
        }
        self.keys.insert(key);
        true
    }
}

impl FieldSink for PorcelainSink {
    type Output = BTreeSet<String>;

    fn push_field(&mut self, field: &[u8]) -> bool {
        if self.expecting_orig {
            self.expecting_orig = false;
            return self.record_path(field);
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
        let ok = match field.get(3..) {
            Some(path_bytes) => self.record_path(path_bytes),
            None => true,
        };
        self.expecting_orig = is_rename_or_copy;
        ok
    }

    fn finish(self) -> Option<Self::Output> {
        Some(self.keys)
    }
}

/// Inspects `root` and, when a safe git work tree is present, streams
/// `git status --porcelain=v1 -z --untracked-files=all --ignore-submodules=all --no-optional-locks -- .`.
pub(crate) fn git_unrecoverable_keys(
    root: &Path,
    max_output_bytes: u64,
    files_max: u32,
) -> GitStatusOutcome {
    let git_bin = resolve_trusted_git();
    let top_level = match inspect_git_marker(root, git_bin.as_deref()) {
        GitMarker::None => return GitStatusOutcome::NotAGitRepo,
        GitMarker::Unsafe => return GitStatusOutcome::UnavailableOrUnsafe,
        GitMarker::Repo { top_level } => top_level,
    };
    let Some(prefix_segments) = repo_prefix_segments(root, &top_level) else {
        return GitStatusOutcome::UnavailableOrUnsafe;
    };
    let Some(git_bin) = git_bin else {
        return GitStatusOutcome::UnavailableOrUnsafe;
    };
    let max_keys = usize::try_from(files_max)
        .unwrap_or(usize::MAX)
        .saturating_mul(2);
    let git_root = strip_windows_verbatim(root);
    let mut cmd = base_git_command(&git_bin);
    cmd.arg("-C")
        .arg(git_root)
        .arg("--no-optional-locks")
        .args(["-c", "core.fsmonitor=false"])
        .arg("-c")
        .arg(format!("core.hooksPath={NULL_DEVICE}"))
        .arg("-c")
        .arg(format!("core.attributesFile={NULL_DEVICE}"))
        .arg("-c")
        .arg(format!("core.excludesFile={NULL_DEVICE}"))
        .args([
            "-c",
            "protocol.allow=never",
            "-c",
            "status.submoduleSummary=false",
            "-c",
            "diff.ignoreSubmodules=all",
            "-c",
            "submodule.recurse=false",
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
            "--ignore-submodules=all",
            "--",
            ".",
        ]);
    match run_bounded_command(
        cmd,
        None,
        PorcelainSink::new(prefix_segments, max_keys),
        max_output_bytes,
        GIT_STATUS_TIMEOUT,
    ) {
        Some(keys) => GitStatusOutcome::GitWorkTree(keys),
        None => GitStatusOutcome::UnavailableOrUnsafe,
    }
}

fn repo_prefix_segments(root: &Path, top_level: &Path) -> Option<Vec<String>> {
    let rel = root.strip_prefix(top_level).ok()?;
    let mut segments = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => segments.push(part.to_str()?.to_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(segments)
}

fn strip_prefix_segments(raw_path: &str, prefix_segments: &[String]) -> Option<String> {
    if prefix_segments.is_empty() {
        return Some(raw_path.to_owned());
    }
    let mut rest = raw_path.split('/');
    for expected in prefix_segments {
        let actual = rest.next()?;
        if !path_eq(actual, expected) {
            return None;
        }
    }
    let remaining: Vec<&str> = rest.collect();
    if remaining.is_empty() {
        return None;
    }
    Some(remaining.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace_baseline::bounded_cmd::{MAX_STREAM_FIELD_BYTES, StreamReader};
    use std::process::Command;
    use std::time::{Duration, Instant};

    fn parse_porcelain_z(
        bytes: &[u8],
        prefix: &[&str],
        max_keys: usize,
    ) -> Option<BTreeSet<String>> {
        let prefix_segments = prefix.iter().map(|s| (*s).to_owned()).collect();
        let mut reader = StreamReader::new(
            PorcelainSink::new(prefix_segments, max_keys),
            u64::MAX,
            MAX_STREAM_FIELD_BYTES,
        );
        if !reader.push_chunk(bytes) {
            return None;
        }
        reader.finish()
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

        let parsed = parse_porcelain_z(&raw, &[], 64).unwrap_or_default();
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
    fn porcelain_z_strips_subdirectory_prefix_and_drops_outside_paths() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b" M sub/dir/modified.txt\0");
        raw.extend_from_slice(b"R  sub/dir/after.txt\0other/before.txt\0");
        raw.extend_from_slice(b"?? sibling/file.txt\0");

        let parsed = parse_porcelain_z(&raw, &["sub", "dir"], 64).unwrap_or_default();
        assert!(parsed.contains(&path_key("modified.txt")));
        assert!(parsed.contains(&path_key("after.txt")));
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn porcelain_z_enforces_max_keys_cap() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"?? a.txt\0?? b.txt\0?? c.txt\0");
        assert!(parse_porcelain_z(&raw, &[], 2).is_none());
    }

    #[test]
    fn bounded_command_kills_and_reaps_oversized_stdout_without_deadlock() {
        let Some(git_bin) = resolve_trusted_git() else {
            return;
        };
        let mut cmd = Command::new(git_bin);
        cmd.arg("--help");
        let start = Instant::now();
        let out = run_bounded_command(
            cmd,
            None,
            PorcelainSink::new(Vec::new(), 64),
            64,
            Duration::from_secs(30),
        );
        assert!(out.is_none());
        assert!(start.elapsed() < Duration::from_secs(15));
    }
}
