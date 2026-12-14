// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Shared data and state paths for endpoint programs.

use std::path::PathBuf;

use grdr_schema::BrandDataDirs;

use crate::endpoint::PlatformKind;
use crate::peer_auth::Profile;

const STATE_LEAF: &str = "state";
/// The updater's folder in the service state directory: slot files, journals and its key.
pub const UPDATER_STATE_LEAF: &str = "updater-slots";
const DATA_DIR_ENV: &str = "GRDR_DATA_DIR";
const STATE_DIR_ENV: &str = "GRDR_STATE_DIR";
const LINUX_PROTECTED_ROOT: &str = "/var/lib";
const MACOS_PROTECTED_ROOT: &str = "/Library/Application Support";
const MACOS_USER_REL: [&str; 2] = ["Library", "Application Support"];
const WINDOWS_PROTECTED_ROOT: &str = r"C:\ProgramData";
const WINDOWS_USER_LEAF: &str = "data";
const UNIX_USER_ROOT: [&str; 2] = [".local", "state"];
const UNIX_USER_LEAF: &str = "data";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirEnv {
    pub home: Option<PathBuf>,
    pub local_app_data: Option<PathBuf>,
    pub program_data: Option<PathBuf>,
    pub data_dir_override: Option<PathBuf>,
    pub state_dir_override: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataDirs {
    pub data_dir: PathBuf,
    pub state_dir: PathBuf,
}

impl DataDirs {
    /// The state directory is always `state` under the data directory unless it is overridden.
    #[must_use]
    pub fn under(data_dir: PathBuf) -> Self {
        Self {
            state_dir: data_dir.join(STATE_LEAF),
            data_dir,
        }
    }
}

impl DirEnv {
    #[must_use]
    pub fn from_process() -> Self {
        let var = |name: &str| {
            std::env::var_os(name)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        Self {
            home: var("HOME"),
            local_app_data: var("LOCALAPPDATA"),
            program_data: var("ProgramData"),
            data_dir_override: var(DATA_DIR_ENV),
            state_dir_override: var(STATE_DIR_ENV),
        }
    }
}

#[must_use]
pub fn current_platform() -> PlatformKind {
    if cfg!(windows) {
        PlatformKind::Windows
    } else if cfg!(target_os = "macos") {
        PlatformKind::MacOs
    } else {
        PlatformKind::Linux
    }
}

/// The directory names of the built-in brand manifest, or `None` when it cannot be read.
#[must_use]
pub fn brand_data_dirs() -> Option<BrandDataDirs> {
    grdr_schema::brand::embedded()
        .ok()
        .map(grdr_schema::BrandManifest::data_dirs)
}

/// The directories for `profile` on this machine, or `None` when the brand manifest names none.
#[must_use]
pub fn data_dirs(profile: Profile) -> Option<DataDirs> {
    let names = brand_data_dirs()?;
    Some(resolve_data_dirs(
        profile,
        current_platform(),
        &DirEnv::from_process(),
        &names,
    ))
}

/// The state directory for `profile`, or an empty path when the brand manifest names none, which
/// every directory check refuses.
#[must_use]
pub fn state_dir(profile: Profile) -> PathBuf {
    data_dirs(profile)
        .map(|dirs| dirs.state_dir)
        .unwrap_or_default()
}

/// The updater's state folder for `profile`, under [`state_dir`].
#[must_use]
pub fn updater_state_root(profile: Profile) -> PathBuf {
    state_dir(profile).join(UPDATER_STATE_LEAF)
}

/// The protected profile ignores the environment: its directories are fixed and root-owned. The
/// user profile honours `GRDR_DATA_DIR` and `GRDR_STATE_DIR`, then the per-user location.
#[must_use]
pub fn resolve_data_dirs(
    profile: Profile,
    platform: PlatformKind,
    env: &DirEnv,
    names: &BrandDataDirs,
) -> DataDirs {
    if profile == Profile::Protected {
        return DataDirs::under(protected_data_dir(platform, names));
    }
    let data_dir = env
        .data_dir_override
        .clone()
        .or_else(|| user_data_dir(platform, env, names))
        .unwrap_or_else(|| protected_data_dir(platform, names));
    let state_dir = env
        .state_dir_override
        .clone()
        .unwrap_or_else(|| data_dir.join(STATE_LEAF));
    DataDirs {
        data_dir,
        state_dir,
    }
}

pub(crate) fn protected_data_dir_for(platform: PlatformKind, names: &BrandDataDirs) -> PathBuf {
    protected_data_dir(platform, names)
}

fn protected_data_dir(platform: PlatformKind, names: &BrandDataDirs) -> PathBuf {
    match platform {
        PlatformKind::Linux => PathBuf::from(LINUX_PROTECTED_ROOT).join(&names.namespace),
        PlatformKind::MacOs => PathBuf::from(MACOS_PROTECTED_ROOT).join(&names.namespace),
        PlatformKind::Windows => {
            PathBuf::from(WINDOWS_PROTECTED_ROOT).join(&names.windows_data_dir)
        }
    }
}

fn user_data_dir(platform: PlatformKind, env: &DirEnv, names: &BrandDataDirs) -> Option<PathBuf> {
    match platform {
        PlatformKind::Windows => {
            let root = env
                .local_app_data
                .clone()
                .or_else(|| env.program_data.clone())?;
            Some(root.join(&names.windows_data_dir).join(WINDOWS_USER_LEAF))
        }
        PlatformKind::Linux => {
            let [state_root, state_leaf] = UNIX_USER_ROOT;
            Some(
                env.home
                    .as_ref()?
                    .join(state_root)
                    .join(state_leaf)
                    .join(&names.namespace)
                    .join(UNIX_USER_LEAF),
            )
        }
        PlatformKind::MacOs => {
            let [lib_dir, support_dir] = MACOS_USER_REL;
            Some(
                env.home
                    .as_ref()?
                    .join(lib_dir)
                    .join(support_dir)
                    .join(&names.namespace),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn names() -> BrandDataDirs {
        BrandDataDirs {
            namespace: "grdr".to_owned(),
            windows_data_dir: "grdrwin".to_owned(),
        }
    }

    fn env() -> DirEnv {
        DirEnv {
            home: Some(PathBuf::from("/home/ada")),
            local_app_data: Some(PathBuf::from(r"C:\Users\ada\AppData\Local")),
            program_data: Some(PathBuf::from(r"D:\PD")),
            data_dir_override: None,
            state_dir_override: None,
        }
    }

    fn resolve(profile: Profile, platform: PlatformKind, env: &DirEnv) -> DataDirs {
        resolve_data_dirs(profile, platform, env, &names())
    }

    #[test]
    fn protected_directories_are_fixed_and_ignore_the_environment() {
        let hostile = DirEnv {
            data_dir_override: Some(PathBuf::from("/tmp/evil")),
            state_dir_override: Some(PathBuf::from("/tmp/evil-state")),
            ..env()
        };
        for (platform, data) in [
            (PlatformKind::Linux, PathBuf::from("/var/lib/grdr")),
            (
                PlatformKind::MacOs,
                PathBuf::from("/Library/Application Support/grdr"),
            ),
            (
                PlatformKind::Windows,
                PathBuf::from(r"C:\ProgramData").join("grdrwin"),
            ),
        ] {
            let dirs = resolve(Profile::Protected, platform, &hostile);
            assert_eq!(dirs.state_dir, data.join("state"));
            assert_eq!(dirs.data_dir, data);
        }
    }

    #[test]
    fn user_directories_follow_the_per_user_location() {
        let unix = resolve(Profile::User, PlatformKind::Linux, &env());
        assert_eq!(unix.data_dir, Path::new("/home/ada/.local/state/grdr/data"));
        assert_eq!(unix.state_dir, unix.data_dir.join("state"));
        let mac = resolve(Profile::User, PlatformKind::MacOs, &env());
        assert_eq!(
            mac.data_dir,
            Path::new("/home/ada/Library/Application Support/grdr")
        );
        assert_eq!(mac.state_dir, mac.data_dir.join("state"));
        let win = resolve(Profile::User, PlatformKind::Windows, &env());
        assert_eq!(
            win.data_dir,
            Path::new(r"C:\Users\ada\AppData\Local")
                .join("grdrwin")
                .join("data")
        );
    }

    #[test]
    fn user_overrides_apply_independently_and_a_missing_home_falls_back_to_the_system_path() {
        let overridden = DirEnv {
            data_dir_override: Some(PathBuf::from("/srv/data")),
            ..env()
        };
        let dirs = resolve(Profile::User, PlatformKind::Linux, &overridden);
        assert_eq!(dirs.data_dir, Path::new("/srv/data"));
        assert_eq!(dirs.state_dir, Path::new("/srv/data/state"));
        let split = DirEnv {
            state_dir_override: Some(PathBuf::from("/srv/state")),
            ..overridden
        };
        let dirs = resolve(Profile::User, PlatformKind::Linux, &split);
        assert_eq!(dirs.state_dir, Path::new("/srv/state"));

        let homeless = resolve(Profile::User, PlatformKind::Linux, &DirEnv::default());
        assert_eq!(homeless.data_dir, Path::new("/var/lib/grdr"));
    }

    #[test]
    fn the_embedded_brand_gives_the_same_directories_the_daemon_uses() {
        let dirs = data_dirs(Profile::Protected).expect("brand names the directories");
        assert!(dirs.state_dir.ends_with("state"));
        assert!(dirs.data_dir.to_string_lossy().contains("grdr"));
    }
}
