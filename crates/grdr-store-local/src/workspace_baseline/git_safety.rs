// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Safe git discovery, strict config allow-listing, and sanitized env/path handling
//! (docs/design/16 section 9).

#[cfg(any(windows, test))]
use std::borrow::Cow;
use std::fs;
use std::io;
#[cfg(windows)]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::bounded_cmd::{FieldSink, run_bounded_command};
use super::scan::MAX_SCAN_DEPTH;
use crate::fs_hardening::{is_symlink_or_reparse, open_nofollow_read};

pub(super) const GIT_STATUS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_GIT_CONFIG_BYTES: u64 = 262_144;
const MAX_GIT_CONFIG_LIST_BYTES: u64 = 262_144;
pub(super) const NULL_DEVICE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

pub(super) enum GitMarker {
    Repo { top_level: PathBuf },
    None,
    Unsafe,
}

struct ConfigSafetySink {
    unsafe_found: bool,
}

impl FieldSink for ConfigSafetySink {
    type Output = bool;

    fn push_field(&mut self, field: &[u8]) -> bool {
        let (key_bytes, value_bytes) = match field.iter().position(|&b| b == b'\n') {
            Some(pos) => (
                field.get(..pos).unwrap_or(field),
                field.get(pos.saturating_add(1)..),
            ),
            None => (field, None),
        };
        let Ok(key) = std::str::from_utf8(key_bytes) else {
            self.unsafe_found = true;
            return false;
        };
        if !is_allowed_config_entry(&key.to_ascii_lowercase(), value_bytes) {
            self.unsafe_found = true;
            return false;
        }
        true
    }

    fn finish(self) -> Option<Self::Output> {
        Some(!self.unsafe_found)
    }
}

fn is_allowed_config_entry(key: &str, value: Option<&[u8]>) -> bool {
    if key == "core.repositoryformatversion" {
        return value == Some(b"0");
    }
    if matches!(
        key,
        "core.filemode"
            | "core.bare"
            | "core.logallrefupdates"
            | "core.symlinks"
            | "core.ignorecase"
            | "core.autocrlf"
            | "core.eol"
            | "core.safecrlf"
            | "core.quotepath"
            | "core.precomposeunicode"
            | "core.longpaths"
            | "core.fscache"
            | "core.protectntfs"
            | "core.protecthfs"
            | "core.hidedotfiles"
            | "core.sharedrepository"
            | "core.compression"
            | "core.loosecompression"
            | "user.name"
            | "user.email"
            | "init.defaultbranch"
            | "color.ui"
            | "pull.rebase"
            | "push.default"
            | "push.autosetupremote"
            | "fetch.prune"
            | "gc.auto"
    ) {
        return true;
    }
    if let Some(rest) = key.strip_prefix("remote.") {
        return rest
            .rsplit_once('.')
            .is_some_and(|(_, subkey)| matches!(subkey, "url" | "fetch" | "pushurl" | "tagopt"));
    }
    if let Some(rest) = key.strip_prefix("branch.") {
        return rest.rsplit_once('.').is_some_and(|(_, subkey)| {
            matches!(
                subkey,
                "remote" | "merge" | "pushremote" | "rebase" | "description"
            )
        });
    }
    false
}

pub(super) fn base_git_command(git_bin: &Path) -> Command {
    let mut cmd = Command::new(git_bin);
    sanitize_git_env_from(&mut cmd, std::env::vars_os());
    cmd.env("PATH", trusted_git_path_env(git_bin));
    cmd
}

pub(super) fn sanitize_git_env_from(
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
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
}

#[cfg(unix)]
fn trusted_git_path_env(_git_bin: &Path) -> std::ffi::OsString {
    std::ffi::OsString::from("/usr/bin:/bin")
}

#[cfg(windows)]
fn trusted_git_path_env(git_bin: &Path) -> std::ffi::OsString {
    git_bin
        .parent()
        .map(|parent| strip_windows_verbatim(parent).into_os_string())
        .unwrap_or_default()
}

#[cfg(not(any(unix, windows)))]
fn trusted_git_path_env(_git_bin: &Path) -> std::ffi::OsString {
    std::ffi::OsString::new()
}

pub(super) fn strip_windows_verbatim(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(text) = path.to_str() {
            return PathBuf::from(strip_windows_verbatim_str(text).into_owned());
        }
    }
    path.to_path_buf()
}

#[cfg(any(windows, test))]
fn strip_windows_verbatim_str(text: &str) -> Cow<'_, str> {
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return Cow::Owned(format!(r"\\{rest}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\")
        && has_ascii_drive_prefix(rest)
    {
        return Cow::Owned(rest.to_owned());
    }
    Cow::Borrowed(text)
}

#[cfg(any(windows, test))]
fn has_ascii_drive_prefix(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && bytes.get(2).is_some_and(|&b| b == b'\\' || b == b'/')
}

pub(super) fn safe_config_cwd(git_bin: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        let _ = git_bin;
        PathBuf::from("/")
    }
    #[cfg(windows)]
    {
        drive_root_of(git_bin)
            .or_else(|| drive_root_of(&std::env::temp_dir()))
            .unwrap_or_else(|| PathBuf::from(r"C:\"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = git_bin;
        PathBuf::from("/")
    }
}

#[cfg(windows)]
fn drive_root_of(path: &Path) -> Option<PathBuf> {
    let clean = strip_windows_verbatim(path);
    let mut comps = clean.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Prefix(prefix)), Some(Component::RootDir)) => {
            let mut root = PathBuf::new();
            root.push(prefix.as_os_str());
            root.push(Component::RootDir.as_os_str());
            Some(root)
        }
        _ => None,
    }
}

#[cfg(unix)]
pub(super) fn is_trusted_root_binary(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(parent) = path.parent() else {
        return false;
    };
    let (Ok(parent_meta), Ok(meta)) = (fs::symlink_metadata(parent), fs::symlink_metadata(path))
    else {
        return false;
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
    parent_safe && bin_safe
}

#[cfg(unix)]
pub(super) fn resolve_trusted_git() -> Option<PathBuf> {
    for candidate in ["/usr/bin/git", "/bin/git"] {
        let path = Path::new(candidate);
        if is_trusted_root_binary(path) {
            return Some(path.to_path_buf());
        }
    }
    None
}

#[cfg(windows)]
pub(super) fn resolve_trusted_git() -> Option<PathBuf> {
    use crate::fs_hardening::ensure_ancestors_safe;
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
pub(super) fn resolve_trusted_git() -> Option<PathBuf> {
    None
}

pub(super) fn inspect_git_marker(root: &Path, git_bin: Option<&Path>) -> GitMarker {
    #[cfg(unix)]
    let root_uid = {
        use std::os::unix::fs::MetadataExt;
        match fs::symlink_metadata(root) {
            Ok(meta) => meta.uid(),
            Err(_) => return GitMarker::Unsafe,
        }
    };
    let mut current = Some(root);
    let mut steps: usize = 0;
    while let Some(dir) = current {
        steps = steps.saturating_add(1);
        if steps > MAX_SCAN_DEPTH {
            return GitMarker::Unsafe;
        }
        let is_ancestor = dir != root;
        #[cfg(unix)]
        if is_ancestor {
            use std::os::unix::fs::MetadataExt;
            let Ok(dir_meta) = fs::symlink_metadata(dir) else {
                return GitMarker::Unsafe;
            };
            if should_stop_ancestor_walk(dir_meta.mode()) {
                return GitMarker::None;
            }
        }
        let candidate = dir.join(".git");
        match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return GitMarker::Unsafe;
                }
                #[cfg(unix)]
                if is_ancestor {
                    use std::os::unix::fs::MetadataExt;
                    if !is_trusted_ancestor_owner(meta.uid(), root_uid) {
                        return GitMarker::Unsafe;
                    }
                }
                let _ = is_ancestor;
                return match inspect_git_dir(&candidate, git_bin) {
                    GitMarker::Repo { .. } => GitMarker::Repo {
                        top_level: dir.to_path_buf(),
                    },
                    other => other,
                };
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                current = dir.parent();
            }
            Err(_) => return GitMarker::Unsafe,
        }
    }
    GitMarker::None
}

#[cfg(any(unix, test))]
fn should_stop_ancestor_walk(mode: u32) -> bool {
    (mode & 0o002) != 0
}

#[cfg(any(unix, test))]
fn is_trusted_ancestor_owner(git_uid: u32, root_uid: u32) -> bool {
    git_uid == 0 || git_uid == root_uid
}

fn inspect_git_dir(git_dir: &Path, git_bin: Option<&Path>) -> GitMarker {
    for forbidden in [
        git_dir.join("commondir"),
        git_dir.join("modules"),
        git_dir.join("objects").join("info").join("alternates"),
        git_dir.join("objects").join("info").join("http-alternates"),
    ] {
        match fs::symlink_metadata(forbidden) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            _ => return GitMarker::Unsafe,
        }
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
    GitMarker::Repo {
        top_level: PathBuf::new(),
    }
}

/// Validates a repo config file from an `open_nofollow_read` descriptor via
/// `git config --file - --no-includes --list -z`. `git status` still re-opens `.git/config` by
/// path because git has no fd-pinning flag for repo config; `GIT_CONFIG_NOSYSTEM=1`,
/// `GIT_CONFIG_GLOBAL`, `GIT_NO_LAZY_FETCH=1`, and `-c` overrides narrow the remaining window.
pub(super) fn git_config_is_safe(git_bin: &Path, path: &Path) -> bool {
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
    let cwd = safe_config_cwd(git_bin);
    let mut cmd = base_git_command(git_bin);
    cmd.current_dir(&cwd)
        .env("GIT_CEILING_DIRECTORIES", &cwd)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_windows_verbatim_handles_drive_and_unc_paths() {
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\C:\repo\sub"),
            r"C:\repo\sub"
        );
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\UNC\server\share\repo"),
            r"\\server\share\repo"
        );
        assert_eq!(strip_windows_verbatim_str(r"C:\repo\sub"), r"C:\repo\sub");
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\Volume{abc}\"),
            r"\\?\Volume{abc}\"
        );
    }

    #[test]
    fn git_config_allowlist_rejects_dangerous_keys_and_format_v1() {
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
            "[core]\n\trepositoryformatversion = 1\n",
            "[core]\n\tworktree = /tmp/outside\n",
            "[core]\n\tattributesfile = /tmp/attrs\n",
            "[core]\n\texcludesfile = /tmp/excl\n",
            "[core]\n\tsshcommand = evil\n",
            "[core]\n\taskpass = evil\n",
            "[core]\n\talternaterefscommand = evil\n",
            "[extensions]\n\tworktreeconfig = true\n",
            "[remote \"origin\"]\n\tpromisor = true\n",
            "[diff \"x\"]\n\ttextconv = evil\n",
            "[submodule \"x\"]\n\tpath = sub\n",
            "[pager]\n\tstatus = evil\n",
            "[protocol]\n\tallow = always\n",
            "[credential]\n\thelper = evil\n",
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
        assert!(
            fs::write(
                &ok_path,
                "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = https://example.invalid/repo.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n"
            )
            .is_ok()
        );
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
        assert!(
            envs.iter()
                .any(|(k, v)| *k == "GIT_NO_LAZY_FETCH" && *v == Some("1".as_ref()))
        );
        assert!(!envs.iter().any(|(k, _)| *k == "PATH"));
    }

    #[test]
    fn ancestor_walk_stops_at_world_writable_dir_and_checks_owner() {
        assert!(should_stop_ancestor_walk(0o1777));
        assert!(should_stop_ancestor_walk(0o0777));
        assert!(!should_stop_ancestor_walk(0o0755));
        assert!(!should_stop_ancestor_walk(0o0700));
        assert!(is_trusted_ancestor_owner(0, 1000));
        assert!(is_trusted_ancestor_owner(1000, 1000));
        assert!(!is_trusted_ancestor_owner(1001, 1000));
    }

    #[cfg(unix)]
    #[test]
    fn inspect_git_marker_stops_before_world_writable_parent() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("grdr-wb-anc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        assert!(fs::create_dir_all(base.join(".git").join("objects")).is_ok());
        assert!(fs::write(base.join(".git").join("HEAD"), b"ref: refs/heads/main\n").is_ok());
        assert!(fs::create_dir_all(&ws).is_ok());
        assert!(fs::set_permissions(&base, fs::Permissions::from_mode(0o1777)).is_ok());
        let git_bin = resolve_trusted_git();
        assert!(matches!(
            inspect_git_marker(&ws, git_bin.as_deref()),
            GitMarker::None
        ));
        let _ = fs::remove_dir_all(&base);
    }
}
