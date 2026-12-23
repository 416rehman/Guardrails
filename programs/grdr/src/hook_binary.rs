// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Finds the installed `grdr-hook` program and returns its absolute path, so the command written
//! into an agent's settings never depends on `PATH` at the moment the agent runs it.

use std::env;
use std::path::{Path, PathBuf, absolute};

const HOOK_PROGRAM: &str = "grdr-hook";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum HookBinaryError {
    #[error(
        "GRDR-CLI-0007: The `grdr-hook` program could not be found, so your agents cannot be set up. Reinstall it, or pass the program's full path with --command."
    )]
    NotFound,
    #[error(
        "GRDR-CLI-0007: `{0}` is not a `grdr-hook` program that can be used. Pass the full path of the installed program with --command."
    )]
    NotAProgram(String),
}

/// Where to look: an explicit request from the person, then the folder `grdr` itself runs from,
/// then the folders on `PATH`.
pub(crate) struct HookBinarySearch {
    pub requested: Option<String>,
    pub sibling_dir: Option<PathBuf>,
    pub path_dirs: Vec<PathBuf>,
}

impl HookBinarySearch {
    pub(crate) fn from_environment(requested: Option<&str>) -> Self {
        Self {
            requested: requested.map(str::to_owned),
            sibling_dir: env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(Path::to_path_buf)),
            path_dirs: env::var_os("PATH")
                .map(|paths| env::split_paths(&paths).collect())
                .unwrap_or_default(),
        }
    }

    pub(crate) fn resolve(&self) -> Result<String, HookBinaryError> {
        let found = match self.requested.as_deref() {
            Some(request) => self.resolve_request(request)?,
            None => self.find_installed().ok_or(HookBinaryError::NotFound)?,
        };
        let full = absolute(&found)
            .map_err(|_| HookBinaryError::NotAProgram(found.display().to_string()))?;
        full.into_os_string()
            .into_string()
            .map_err(|_| HookBinaryError::NotAProgram(found.display().to_string()))
    }

    fn resolve_request(&self, request: &str) -> Result<PathBuf, HookBinaryError> {
        let path = Path::new(request);
        if path.components().count() > 1 {
            return if path.is_file() {
                Ok(path.to_path_buf())
            } else {
                Err(HookBinaryError::NotAProgram(request.to_owned()))
            };
        }
        self.search_dirs(request)
            .ok_or_else(|| HookBinaryError::NotAProgram(request.to_owned()))
    }

    fn find_installed(&self) -> Option<PathBuf> {
        self.search_dirs(HOOK_PROGRAM)
    }

    fn search_dirs(&self, name: &str) -> Option<PathBuf> {
        let file_name = format!("{name}{}", env::consts::EXE_SUFFIX);
        self.sibling_dir
            .iter()
            .chain(&self.path_dirs)
            .map(|dir| dir.join(&file_name))
            .find(|candidate| candidate.is_file())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program_in(dir: &Path) -> PathBuf {
        let path = dir.join(format!("grdr-hook{}", env::consts::EXE_SUFFIX));
        std::fs::write(&path, b"").unwrap();
        path
    }

    fn scratch() -> PathBuf {
        let dir = env::temp_dir().join(format!("grdr-hook-bin-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn search(
        requested: Option<&str>,
        sibling: Option<&Path>,
        path_dirs: &[&Path],
    ) -> HookBinarySearch {
        HookBinarySearch {
            requested: requested.map(str::to_owned),
            sibling_dir: sibling.map(Path::to_path_buf),
            path_dirs: path_dirs.iter().map(|dir| dir.to_path_buf()).collect(),
        }
    }

    #[test]
    fn the_program_next_to_grdr_wins_and_is_written_as_an_absolute_path() {
        let beside = scratch();
        let on_path = scratch();
        let expected = program_in(&beside);
        program_in(&on_path);
        let found = search(None, Some(&beside), &[&on_path]).resolve().unwrap();
        assert_eq!(Path::new(&found), expected);
        assert!(Path::new(&found).is_absolute());
    }

    #[test]
    fn a_program_only_on_path_is_found_and_made_absolute() {
        let on_path = scratch();
        let expected = program_in(&on_path);
        let found = search(None, None, &[&on_path]).resolve().unwrap();
        assert_eq!(Path::new(&found), expected);
    }

    #[test]
    fn a_missing_program_is_a_coded_error_not_a_bare_name() {
        let empty = scratch();
        let err = search(None, Some(&empty), &[&empty]).resolve().unwrap_err();
        assert_eq!(err, HookBinaryError::NotFound);
        assert!(err.to_string().starts_with("GRDR-CLI-0007:"), "{err}");
    }

    #[test]
    fn an_explicit_path_must_be_a_file() {
        let dir = scratch();
        let program = program_in(&dir);
        let given = program.to_str().unwrap();
        assert_eq!(
            Path::new(&search(Some(given), None, &[]).resolve().unwrap()),
            program
        );
        let missing = dir.join("nope");
        let err = search(Some(missing.to_str().unwrap()), None, &[])
            .resolve()
            .unwrap_err();
        assert!(matches!(err, HookBinaryError::NotAProgram(_)), "{err}");
    }

    #[test]
    fn an_explicit_bare_name_is_searched_for_and_never_written_bare() {
        let dir = scratch();
        let program = program_in(&dir);
        let found = search(Some(HOOK_PROGRAM), Some(&dir), &[])
            .resolve()
            .unwrap();
        assert_eq!(Path::new(&found), program);
        let err = search(Some("other-hook"), Some(&dir), &[])
            .resolve()
            .unwrap_err();
        assert!(matches!(err, HookBinaryError::NotAProgram(_)), "{err}");
    }
}
