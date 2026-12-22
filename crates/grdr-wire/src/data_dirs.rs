// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Shared data and state paths for endpoint programs.

use std::path::PathBuf;

#[cfg(feature = "json-envelope")]
use grdr_model::InstallProfile;
use grdr_model::enrolment::INSTALL_MODE_RECORD_FILE;
#[cfg(feature = "json-envelope")]
use grdr_model::enrolment::InstallModeRecord;
use grdr_schema::BrandDataDirs;

use crate::endpoint::PlatformKind;
use crate::peer_auth::Profile;

const STATE_LEAF: &str = "state";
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

/// Service-owned install-mode record path for `profile`, or `None` when brand metadata omits dirs.
#[must_use]
pub fn install_mode_record_path(profile: Profile) -> Option<PathBuf> {
    data_dirs(profile).map(|dirs| dirs.state_dir.join(INSTALL_MODE_RECORD_FILE))
}

#[cfg(feature = "json-envelope")]
pub fn parse_install_mode_record(bytes: &[u8]) -> Result<InstallModeRecord, String> {
    let record: InstallModeRecord =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid install-mode record: {e}"))?;
    record.validate().map_err(str::to_owned)?;
    Ok(record)
}

#[cfg(feature = "json-envelope")]
pub fn encode_install_mode_record(record: &InstallModeRecord) -> Result<Vec<u8>, String> {
    record.validate().map_err(str::to_owned)?;
    serde_json::to_vec_pretty(record).map_err(|e| format!("serialize install-mode record: {e}"))
}

#[cfg(feature = "json-envelope")]
#[must_use]
pub fn install_profile_from_status_payload(payload: &[u8]) -> Option<InstallProfile> {
    if payload.is_empty() {
        return None;
    }
    let doc: serde_json::Value = serde_json::from_slice(payload).ok()?;
    let raw = doc.get("install_profile").and_then(|v| v.as_str())?;
    raw.parse::<InstallProfile>().ok()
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

/// Returns the configured maximum size for `install-mode.json` markers from `limits.toml`.
pub fn install_mode_max_bytes() -> Result<u64, crate::frame::IpcFrameError> {
    Ok(crate::limits::embedded_limits()?.install_mode_max_bytes)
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

/// Resolves the active install profile from the Protected service-owned `install-mode.json`
/// record or, when absent, a platform service/socket presence check.
#[cfg(feature = "json-envelope")]
pub fn resolve_service_install_profile<R, P>(
    platform: crate::endpoint::PlatformKind,
    mut read_protected_file: R,
    mut probe_service_or_socket: P,
) -> InstallProfile
where
    R: FnMut(&std::path::Path) -> Option<Vec<u8>>,
    P: FnMut(&str, Option<&std::path::Path>) -> bool,
{
    let Some(path) = install_mode_record_path(Profile::Protected) else {
        return InstallProfile::Protected;
    };
    if let Some(bytes) = read_protected_file(&path)
        && let Ok(record) = parse_install_mode_record(&bytes)
        && record.install_profile == InstallProfile::Protected
    {
        return InstallProfile::Protected;
    }
    let Ok(brand) = grdr_schema::brand::embedded() else {
        return InstallProfile::Protected;
    };
    let Ok(ep) = crate::endpoint::resolve_endpoint(
        crate::messages::EndpointServiceKind::Local,
        Profile::Protected,
        &crate::endpoint::EndpointOverrides::default(),
        platform,
    ) else {
        return InstallProfile::Protected;
    };
    if probe_service_or_socket(
        &brand.os_identity.windows_daemon_service,
        ep.unix_path.as_deref(),
    ) {
        return InstallProfile::Protected;
    }
    InstallProfile::User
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
        let mode_path = install_mode_record_path(Profile::Protected).expect("mode record path");
        assert!(mode_path.ends_with(INSTALL_MODE_RECORD_FILE));
    }

    #[cfg(feature = "json-envelope")]
    #[test]
    fn install_mode_record_and_status_payload_helpers_round_trip() {
        let record = InstallModeRecord {
            schema_version: grdr_model::enrolment::INSTALL_MODE_SCHEMA_VERSION.to_owned(),
            install_profile: InstallProfile::Protected,
            device_id: "dev_1".to_owned(),
            daemon_version: "0.1.0".to_owned(),
            updated_at: jiff::Timestamp::UNIX_EPOCH,
        };
        let bytes = encode_install_mode_record(&record).expect("encode");
        let decoded = parse_install_mode_record(&bytes).expect("decode");
        assert_eq!(decoded, record);

        let payload = br#"{"install_profile":"protected","epoch":1}"#;
        assert_eq!(
            install_profile_from_status_payload(payload),
            Some(InstallProfile::Protected)
        );
        assert_eq!(
            install_profile_from_status_payload(br#"{"install_profile":"user"}"#),
            Some(InstallProfile::User)
        );
        assert_eq!(
            install_profile_from_status_payload(br#"{"install_profile":"other"}"#),
            None
        );
    }

    #[cfg(feature = "json-envelope")]
    #[test]
    fn resolve_service_install_profile_prefers_trusted_record_then_service_probe() {
        let protected_bytes = encode_install_mode_record(&InstallModeRecord {
            schema_version: grdr_model::enrolment::INSTALL_MODE_SCHEMA_VERSION.to_owned(),
            install_profile: InstallProfile::Protected,
            device_id: "dev-1".to_owned(),
            daemon_version: "0.1.0".to_owned(),
            updated_at: jiff::Timestamp::UNIX_EPOCH,
        })
        .expect("encode");

        let from_record = resolve_service_install_profile(
            crate::endpoint::PlatformKind::Linux,
            |_| Some(protected_bytes.clone()),
            |_, _| false,
        );
        assert_eq!(from_record, InstallProfile::Protected);

        let downgraded_bytes = encode_install_mode_record(&InstallModeRecord {
            schema_version: grdr_model::enrolment::INSTALL_MODE_SCHEMA_VERSION.to_owned(),
            install_profile: InstallProfile::User,
            device_id: "dev-2".to_owned(),
            daemon_version: "0.1.0".to_owned(),
            updated_at: jiff::Timestamp::UNIX_EPOCH,
        })
        .expect("encode user");
        let from_probe_fallback = resolve_service_install_profile(
            crate::endpoint::PlatformKind::Windows,
            |_| Some(downgraded_bytes.clone()),
            |svc, _| !svc.is_empty(),
        );
        assert_eq!(from_probe_fallback, InstallProfile::Protected);

        let default_user = resolve_service_install_profile(
            crate::endpoint::PlatformKind::Linux,
            |_| Some(b"not-json".to_vec()),
            |_, _| false,
        );
        assert_eq!(default_user, InstallProfile::User);
    }
}
