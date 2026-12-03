// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::SensorError;
use crate::fs_safe::read_nofollow_bounded_utf8;
use crate::limits::{linux_sensor, sensor_limit};

const EMBEDDED_LOCATORS_YAML: &str =
    include_str!("../../../packs/credential-locator/lists/locators.yaml");

static DEFAULT_AGENT_STORE_WATCH: LazyLock<AgentStoreWatchList> =
    LazyLock::new(|| AgentStoreWatchList::from_locators_yaml(EMBEDDED_LOCATORS_YAML));

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentStoreWatchList {
    store_globs: Vec<String>,
}

impl AgentStoreWatchList {
    pub fn from_locators_yaml(yaml: &str) -> Self {
        let mut store_globs = Vec::new();
        let mut in_agent_store = false;
        let mut in_globs = false;

        for raw in yaml.lines() {
            let trimmed = raw.trim();
            if trimmed.starts_with("- id:") {
                in_agent_store = false;
                in_globs = false;
                continue;
            }
            if let Some(kind) = trimmed.strip_prefix("store_kind:") {
                in_agent_store = kind.trim() == "agent_store";
                in_globs = false;
                continue;
            }
            if trimmed == "path_globs:" {
                in_globs = in_agent_store;
                continue;
            }
            if in_globs {
                if let Some(item) = trimmed.strip_prefix("- ") {
                    let clean = item.trim().trim_matches(['"', '\'']).replace('\\', "/");
                    if let Some(normalized) = normalize_watch_pattern(&clean)
                        && !store_globs.contains(&normalized)
                    {
                        store_globs.push(normalized);
                    }
                } else if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    in_globs = false;
                }
            }
        }
        Self { store_globs }
    }

    pub fn from_packs_dir(packs_dir: &Path) -> Result<Self, SensorError> {
        let path = packs_dir.join("credential-locator/lists/locators.yaml");
        let yaml = read_nofollow_bounded_utf8(&path, catalogue_read_limit(), "credential-locator")?;
        Ok(Self::from_locators_yaml(&yaml))
    }

    pub fn patterns(&self) -> &[String] {
        &self.store_globs
    }

    pub fn matches_path(&self, raw_path: &str) -> bool {
        let Some(path_norm) = normalize_lexical_path(raw_path) else {
            return false;
        };
        self.store_globs
            .iter()
            .any(|pat| match_store_pattern(pat, &path_norm))
    }

    /// Resolves existing regular agent-store files under `home_dirs` without traversing symlinks
    /// or magic links on any path component, verifying ownership matches the home directory UID.
    pub fn discover_store_inodes(&self, home_dirs: &[PathBuf]) -> Vec<(u64, u64, String)> {
        let cap = max_watched_inodes();
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for home in home_dirs {
            let Some(expected_uid) = expected_home_uid(home) else {
                continue;
            };
            for pat in &self.store_globs {
                if out.len() >= cap {
                    return out;
                }
                let rel = pat.trim_start_matches('/');
                if rel.is_empty() || rel.split('/').any(|seg| seg == "..") {
                    continue;
                }
                let candidate = home.join(rel);
                if let Some((dev, ino)) = resolve_store_inode(home, rel, &candidate, expected_uid)
                    && ino != 0
                    && seen.insert((dev, ino))
                {
                    out.push((dev, ino, candidate.to_string_lossy().into_owned()));
                }
            }
        }
        out
    }
}

pub fn default_agent_store_watchlist() -> &'static AgentStoreWatchList {
    &DEFAULT_AGENT_STORE_WATCH
}

pub(crate) fn max_watched_inodes() -> usize {
    sensor_limit(|limits| limits.protected_inodes_max_entries) as usize
}

pub(crate) fn catalogue_read_limit() -> u64 {
    linux_sensor().map_or(0, |limits| limits.catalogue_file_max_bytes)
}

#[cfg(target_os = "linux")]
fn expected_home_uid(home: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    let fd = crate::kernel_trust::open_no_symlinks(
        home,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
    )
    .ok()?;
    let meta = std::fs::File::from(fd).metadata().ok()?;
    if !meta.is_dir() {
        return None;
    }
    let uid = meta.uid();
    if home == Path::new("/root") && uid != 0 {
        return None;
    }
    Some(uid)
}

#[cfg(not(target_os = "linux"))]
fn expected_home_uid(home: &Path) -> Option<u32> {
    let meta = std::fs::symlink_metadata(home).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = meta.uid();
        if home == Path::new("/root") && uid != 0 {
            return None;
        }
        Some(uid)
    }
    #[cfg(not(unix))]
    {
        Some(0)
    }
}

#[cfg(target_os = "linux")]
fn resolve_store_inode(
    _home: &Path,
    _rel: &str,
    candidate: &Path,
    expected_uid: u32,
) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let fd =
        crate::kernel_trust::open_no_symlinks(candidate, libc::O_PATH | libc::O_CLOEXEC).ok()?;
    let meta = std::fs::File::from(fd).metadata().ok()?;
    if !meta.is_file() || meta.uid() != expected_uid {
        return None;
    }
    kernel_dev_ino(&meta)
}

#[cfg(not(target_os = "linux"))]
fn resolve_store_inode(
    home: &Path,
    rel: &str,
    candidate: &Path,
    expected_uid: u32,
) -> Option<(u64, u64)> {
    let mut cur = home.to_path_buf();
    for part in Path::new(rel).components() {
        cur.push(part);
        let meta = std::fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
    }
    let meta = std::fs::symlink_metadata(candidate).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != expected_uid {
            return None;
        }
    }
    #[cfg(not(unix))]
    let _ = expected_uid;
    kernel_dev_ino(&meta)
}

fn kernel_dev_ino(meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((crate::kernel_abi::kernel_dev(meta.dev()), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

fn normalize_watch_pattern(raw: &str) -> Option<String> {
    if raw.contains('%') || raw.contains('*') {
        return None;
    }
    let suffix = raw
        .strip_prefix("~/")
        .or_else(|| raw.strip_prefix('/'))
        .unwrap_or(raw)
        .trim();
    if suffix.is_empty() || suffix.split('/').any(|seg| seg == "..") {
        return None;
    }
    Some(format!("/{suffix}"))
}

fn normalize_lexical_path(raw: &str) -> Option<String> {
    let clean = raw.trim().replace('\\', "/");
    if clean.is_empty() {
        return None;
    }
    let abs = clean.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in clean.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() {
                    parts.pop();
                } else if !abs {
                    return None;
                }
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return abs.then(|| "/".into());
    }
    let joined = parts.join("/");
    if abs {
        Some(format!("/{joined}"))
    } else {
        Some(joined)
    }
}

fn match_store_pattern(suffix: &str, path_norm: &str) -> bool {
    path_norm == suffix || path_norm.ends_with(suffix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchlist_rejects_parent_traversal_patterns() {
        let yaml = r#"
- id: evil
  store_kind: agent_store
  path_globs:
    - "~/../etc/shadow"
    - "~/.claude.json"
"#;
        let watch = AgentStoreWatchList::from_locators_yaml(yaml);
        assert_eq!(watch.patterns(), &["/.claude.json"]);
        assert!(watch.matches_path("/home/dev/.claude.json"));
        assert!(!watch.matches_path("/etc/shadow"));
    }

    #[cfg(unix)]
    #[test]
    fn discover_store_inodes_rejects_intermediate_and_leaf_symlinks() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("grdr-a3-sym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let home = base.join("home");
        let outside = base.join("outside");
        std::fs::create_dir_all(&home).expect("create home");
        std::fs::create_dir_all(&outside).expect("create outside");

        let real_store = home.join(".claude.json");
        std::fs::write(&real_store, b"{}").expect("write real store");

        let outside_cred = outside.join(".credentials.json");
        std::fs::write(&outside_cred, b"secret").expect("write outside cred");
        symlink(&outside, home.join(".claude")).expect("symlink intermediate dir");

        let watch = default_agent_store_watchlist();
        let found = watch.discover_store_inodes(std::slice::from_ref(&home));
        assert_eq!(found.len(), 1, "found={found:?}");
        assert!(found[0].2.ends_with("/.claude.json"));

        std::fs::remove_file(&real_store).expect("remove real store");
        symlink(&outside_cred, &real_store).expect("symlink leaf");
        let found_after = watch.discover_store_inodes(std::slice::from_ref(&home));
        assert!(found_after.is_empty(), "leaf symlink must be rejected");

        let _ = std::fs::remove_dir_all(&base);
    }
}
