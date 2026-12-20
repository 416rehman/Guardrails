// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Identifies workspace files that git cannot restore (modified, staged, and untracked non-ignored
//! paths) so the eager fallback copies only those at session start (docs/design/16 section 9).

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

use super::paths::{path_key, validate_baseline_rel_path};

/// Queries `git status --porcelain=v1 -z --untracked-files=all --no-optional-locks` inside `root`
/// and returns normalized path keys (`path_key`) for modified, staged, and untracked non-ignored
/// files. Returns `None` when `root` is not a git work tree, `git` is unavailable, or output
/// exceeds `max_output_bytes`.
pub(crate) fn git_unrecoverable_keys(
    root: &Path,
    max_output_bytes: u64,
) -> Option<BTreeSet<String>> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("--no-optional-locks")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.quotepath=false",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
        ])
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let cap = max_output_bytes.saturating_add(1);
    let mut raw = Vec::new();
    let read_ok = stdout.by_ref().take(cap).read_to_end(&mut raw).is_ok();
    let status_ok = child.wait().is_ok_and(|s| s.success());
    if !read_ok || !status_ok || u64::try_from(raw.len()).unwrap_or(u64::MAX) > max_output_bytes {
        return None;
    }
    Some(parse_porcelain_z(&raw))
}

/// Parses `git status --porcelain=v1 -z` output into validated, case-normalized path keys.
pub(crate) fn parse_porcelain_z(bytes: &[u8]) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let mut fields = bytes.split(|&b| b == 0);
    while let Some(field) = fields.next() {
        if field.len() < 4 {
            continue;
        }
        let Some(&x) = field.first() else {
            continue;
        };
        let Some(&y) = field.get(1) else {
            continue;
        };
        let Some(&sep) = field.get(2) else {
            continue;
        };
        if sep != b' ' {
            continue;
        }
        let is_rename_or_copy = matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C');
        let orig_field = if is_rename_or_copy {
            fields.next()
        } else {
            None
        };
        // Skip ignored entries (`!!`).
        if x == b'!' && y == b'!' {
            continue;
        }
        if x == b' ' && y == b' ' {
            continue;
        }
        if let Some(path_bytes) = field.get(3..) {
            insert_valid_key(&mut keys, path_bytes);
        }
        if let Some(orig_bytes) = orig_field {
            insert_valid_key(&mut keys, orig_bytes);
        }
    }
    keys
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
        raw.extend_from_slice(b"!! target/debug/app\0");
        raw.extend_from_slice(b"   src/clean.rs\0");

        let parsed = parse_porcelain_z(&raw);
        assert!(parsed.contains(&path_key("src/modified.rs")));
        assert!(parsed.contains(&path_key("src/staged.rs")));
        assert!(parsed.contains(&path_key("notes/new file.txt")));
        assert!(parsed.contains(&path_key("src/after.rs")));
        assert!(parsed.contains(&path_key("src/before.rs")));
        assert!(!parsed.contains(&path_key("target/debug/app")));
        assert!(!parsed.contains(&path_key("src/clean.rs")));
        assert_eq!(parsed.len(), 5);
    }
}
