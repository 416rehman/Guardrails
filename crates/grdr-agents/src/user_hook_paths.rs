// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

use grdr_crypto::sha256_hex;
use grdr_peer_os::fs_open::{check_no_ancestor_symlinks, open_nofollow_dir, verify_open_dir_trust};

use crate::catalogue::{AgentCatalogue, AgentManifest};
use crate::install::HookTargetKind;
use crate::install_entries::safe_join_home;

const UNIX_DISALLOWED_TEMP_PREFIXES: &[&str] = &["/tmp", "/var/tmp", "/private/tmp", "/dev/shm"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserHookEnvOverrides {
    values: BTreeMap<String, OsString>,
}

pub(crate) struct UserHookPaths<'a> {
    manifest: &'a AgentManifest,
    override_path: Option<PathBuf>,
}

impl UserHookEnvOverrides {
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn from_process_env(catalogue: &AgentCatalogue) -> Self {
        let mut values = BTreeMap::new();
        for manifest in catalogue.agents() {
            if let Some(key) = manifest.hook.config_dir_env.as_deref()
                && !values.contains_key(key)
                && let Some(val) = std::env::var_os(key)
            {
                values.insert(key.to_owned(), val);
            }
        }
        Self { values }
    }

    #[must_use]
    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<OsString>,
    {
        let values = pairs
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        Self { values }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&OsStr> {
        self.values.get(key).map(OsString::as_os_str)
    }
}

impl<'a> UserHookPaths<'a> {
    pub(crate) fn resolve(
        manifest: &'a AgentManifest,
        overrides: &UserHookEnvOverrides,
    ) -> Result<Self, String> {
        let override_path = manifest
            .hook
            .config_dir_env
            .as_deref()
            .and_then(|key| overrides.get(key))
            .map(|raw| validate_override_dir(manifest, raw))
            .transpose()?
            .flatten();
        Ok(Self {
            manifest,
            override_path,
        })
    }

    pub(crate) fn override_path(&self) -> Option<&Path> {
        self.override_path.as_deref()
    }

    pub(crate) fn config(&self, home: &Path) -> Result<PathBuf, String> {
        if let Some(path) = &self.override_path {
            return Ok(path.clone());
        }
        safe_join_home(home, &self.manifest.hook.config_rel)
    }

    pub(crate) fn status_candidates(&self, home: &Path) -> Result<Vec<PathBuf>, String> {
        let mut paths = vec![self.config(home)?];
        if self.override_path.is_none() {
            for rel in &self.manifest.routes.config_paths {
                if !rel.starts_with('$')
                    && rel != &self.manifest.hook.config_rel
                    && rel.ends_with(".json")
                {
                    paths.push(safe_join_home(home, rel)?);
                }
            }
        }
        Ok(paths)
    }

    pub(crate) fn journal(&self, state_dir: &Path) -> PathBuf {
        let base = HookTargetKind::from_manifest(self.manifest).journal_path(state_dir);
        let Some(path) = &self.override_path else {
            return base;
        };
        let digest = sha256_hex(path.as_os_str().as_encoded_bytes());
        let mut name = base
            .file_stem()
            .unwrap_or(OsStr::new("hook-backup"))
            .to_owned();
        name.push("-");
        name.push(digest);
        name.push(".json");
        base.with_file_name(name)
    }
}

fn validate_override_dir(manifest: &AgentManifest, raw: &OsStr) -> Result<Option<PathBuf>, String> {
    let text = raw.to_str().ok_or_else(|| {
        "GRDR-AGENTS-0001: hook config directory override must be valid UTF-8".to_owned()
    })?;
    if text.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(
            "GRDR-AGENTS-0001: hook config directory override contains control characters"
                .to_owned(),
        );
    }
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let dir = Path::new(trimmed);
    if !dir.is_absolute()
        || dir
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
    {
        return Err(
            "GRDR-AGENTS-0001: hook config directory override must be an absolute path without `.` or `..`"
                .to_owned(),
        );
    }
    #[cfg(unix)]
    if UNIX_DISALLOWED_TEMP_PREFIXES.iter().any(|prefix| {
        trimmed == *prefix
            || trimmed
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }) {
        return Err(
            "GRDR-AGENTS-0001: hook config directory override cannot live under a shared temp directory"
                .to_owned(),
        );
    }
    #[cfg(not(unix))]
    let _ = UNIX_DISALLOWED_TEMP_PREFIXES;

    check_no_ancestor_symlinks(dir).map_err(|err| format!("GRDR-AGENTS-0001: {err}"))?;
    let anchor = deepest_existing_dir(dir)?;
    let handle = open_nofollow_dir(&anchor).map_err(|err| format!("GRDR-AGENTS-0001: {err}"))?;
    verify_open_dir_trust(&handle, &anchor, false)
        .map_err(|err| format!("GRDR-AGENTS-0001: {err}"))?;

    let file = Path::new(&manifest.hook.config_rel)
        .file_name()
        .ok_or_else(|| "GRDR-AGENTS-0001: missing hook config filename".to_owned())?;
    Ok(Some(dir.join(file)))
}

fn deepest_existing_dir(dir: &Path) -> Result<PathBuf, String> {
    for candidate in dir.ancestors() {
        if candidate.as_os_str().is_empty() {
            continue;
        }
        match std::fs::symlink_metadata(candidate) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(format!(
                        "GRDR-AGENTS-0001: hook config override ancestor {} is not a directory",
                        candidate.display()
                    ));
                }
                return Ok(candidate.to_path_buf());
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(format!(
                    "GRDR-AGENTS-0001: cannot inspect hook config override directory: {err}"
                ));
            }
        }
    }
    Err("GRDR-AGENTS-0001: hook config override has no existing ancestor directory".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::AgentCatalogue;

    fn trusted_test_root() -> PathBuf {
        let base = if cfg!(windows) {
            ["LOCALAPPDATA", "USERPROFILE"]
                .into_iter()
                .filter_map(std::env::var_os)
                .map(PathBuf::from)
                .find(|candidate| {
                    candidate.is_absolute()
                        && check_no_ancestor_symlinks(candidate).is_ok()
                        && open_nofollow_dir(candidate)
                            .and_then(|dir| verify_open_dir_trust(&dir, candidate, false))
                            .is_ok()
                })
                .unwrap_or_else(std::env::temp_dir)
        } else {
            let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("target");
            std::fs::canonicalize(&dir).unwrap_or(dir)
        };
        base.join(format!("grdr-hook-paths-{}", uuid::Uuid::now_v7()))
    }

    #[test]
    fn vendor_config_overrides_isolate_files_and_backup_journals() {
        let catalogue = AgentCatalogue::embedded().unwrap();
        let home = trusted_test_root();
        let override_dir = home.join("configured-agent-directory");
        let state = home.join("state");
        std::fs::create_dir_all(&override_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&override_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        for (agent, variable, filename) in [
            ("claude-code", "CLAUDE_CONFIG_DIR", "settings.json"),
            ("codex", "CODEX_HOME", "hooks.json"),
        ] {
            let manifest = catalogue.resolve(agent).unwrap();
            let default = UserHookPaths::resolve(manifest, &UserHookEnvOverrides::none()).unwrap();
            let overrides =
                UserHookEnvOverrides::from_pairs([(variable, override_dir.as_os_str())]);
            let redirected = UserHookPaths::resolve(manifest, &overrides).unwrap();
            assert_eq!(
                redirected.config(&home).unwrap(),
                override_dir.join(filename)
            );
            assert_eq!(
                redirected.status_candidates(&home).unwrap(),
                vec![override_dir.join(filename)]
            );
            assert_ne!(default.journal(&state), redirected.journal(&state));
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn vendor_config_overrides_reject_relative_traversal_and_control_chars() {
        let catalogue = AgentCatalogue::embedded().unwrap();
        let manifest = catalogue.resolve("claude-code").unwrap();
        let bad_values = [
            "relative/path",
            "./local-dir",
            "../escape",
            "/abs/with/../traversal",
            "C:\\dir\\..\\escape",
            "/abs/with\nnewline",
            "/abs/with\0nul",
        ];
        for bad in bad_values {
            let overrides = UserHookEnvOverrides::from_pairs([("CLAUDE_CONFIG_DIR", bad)]);
            assert!(
                UserHookPaths::resolve(manifest, &overrides).is_err(),
                "must reject override {bad:?}"
            );
        }
        let whitespace_only = UserHookEnvOverrides::from_pairs([("CLAUDE_CONFIG_DIR", "   ")]);
        let resolved = UserHookPaths::resolve(manifest, &whitespace_only).unwrap();
        assert!(resolved.override_path().is_none());
    }
}
