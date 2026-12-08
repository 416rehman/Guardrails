// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared starting-defaults loader across all binaries (`contracts/defaults.toml`).

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use grdr_model::enrolment::CaptureLevel;
use grdr_model::{InstallProfile, Mode};
use grdr_schema::brand::brand_identity;
use grdr_schema::brand_dirs::brand_data_dirs;
pub use grdr_schema::defaults::{
    BaselineDefaults, CaptureDefaults, DefaultLayerKind, DefaultsConfig, DefaultsError,
    DefaultsLayerInput, DeploymentKeyDefaults, EMBEDDED_DEFAULTS_TOML, InstallDefaults,
    NetworkDefaults, OptionsCatalog, PrivacyDefaults, ResolvedDefaults, RetentionDefaults,
    SelectOptionSpec, ValueSource, load_embedded_defaults, resolve_defaults,
};
use grdr_schema::limits::load_embedded_limits;

pub const CODE_DEFAULTS_UNREADABLE: &str = "GRDR-CFG-0041";
pub const ENV_DISTRIBUTION_DEFAULTS_FILE: &str = "GRDR_DISTRIBUTION_DEFAULTS_FILE";
pub const ENV_ORGANISATION_DEFAULTS_FILE: &str = "GRDR_ORGANISATION_DEFAULTS_FILE";
pub const ENV_INSTALL_DEFAULTS_FILE: &str = "GRDR_DEFAULTS_FILE";
pub const ENV_INSTALL_FILE: &str = "GRDR_INSTALL_FILE";

const INSTALL_MANIFEST_NAME: &str = "install.toml";
const DISTRIBUTION_DEFAULTS_NAME: &str = "distribution-defaults.toml";

#[derive(Debug, Clone, Default)]
pub struct DefaultsLoadPaths<'a> {
    pub distribution_file: Option<&'a Path>,
    pub organisation_file: Option<&'a Path>,
    pub install_file: Option<&'a Path>,
    pub state_dir: Option<&'a Path>,
    pub discover_system: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DefaultsLoadError {
    #[error("{CODE_DEFAULTS_UNREADABLE}: cannot read defaults layer `{path}`: {detail}")]
    Io { path: String, detail: String },
    #[error("{0}")]
    Schema(#[from] DefaultsError),
    #[error("{CODE_DEFAULTS_UNREADABLE}: invalid operational limits for defaults loader: {0}")]
    Limits(String),
}

impl DefaultsLoadError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Io { .. } | Self::Limits(_) => CODE_DEFAULTS_UNREADABLE,
            Self::Schema(_) => grdr_schema::defaults::CODE_DEFAULTS_INVALID,
        }
    }
}

/// Loads `contracts/defaults.toml` with optional system, distribution, organisation, and install overrides.
pub fn load_effective_defaults() -> Result<ResolvedDefaults, DefaultsLoadError> {
    load_effective_defaults_for_state_dir(None)
}

/// Loads effective starting defaults, probing `<state_dir>/install.toml` when given.
pub fn load_effective_defaults_for_state_dir(
    state_dir: Option<&Path>,
) -> Result<ResolvedDefaults, DefaultsLoadError> {
    load_effective_defaults_from(
        &|name| std::env::var(name).ok(),
        &DefaultsLoadPaths {
            distribution_file: None,
            organisation_file: None,
            install_file: None,
            state_dir,
            discover_system: true,
        },
    )
}

/// Loads effective starting defaults with explicit paths, environment lookup, and system discovery flag.
pub fn load_effective_defaults_from(
    env: &dyn Fn(&str) -> Option<String>,
    paths: &DefaultsLoadPaths<'_>,
) -> Result<ResolvedDefaults, DefaultsLoadError> {
    let max_bytes = max_defaults_file_bytes()?;

    let mut owned_layers: Vec<(DefaultLayerKind, String, String, bool)> = Vec::new();

    if let Some((path, required)) = resolve_distribution_path(paths, env)
        && let Some(text) = read_layer_file(&path, max_bytes, required)?
    {
        owned_layers.push((
            DefaultLayerKind::Distribution,
            path.display().to_string(),
            text,
            false,
        ));
    }

    if let Some((path, required)) = resolve_organisation_path(paths, env)
        && let Some(text) = read_layer_file(&path, max_bytes, required)?
    {
        owned_layers.push((
            DefaultLayerKind::Organisation,
            path.display().to_string(),
            text,
            false,
        ));
    }

    if let Some((path, required)) = resolve_install_path(paths, env)
        && let Some(text) = read_layer_file(&path, max_bytes, required)?
    {
        let allow_extras = path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(INSTALL_MANIFEST_NAME));
        owned_layers.push((
            DefaultLayerKind::Install,
            path.display().to_string(),
            text,
            allow_extras,
        ));
    }

    let inputs: Vec<DefaultsLayerInput<'_>> = owned_layers
        .iter()
        .map(
            |(kind, label, src, allow_install_extras)| DefaultsLayerInput {
                kind: *kind,
                label: label.as_str(),
                src: src.as_str(),
                allow_install_extras: *allow_install_extras,
            },
        )
        .collect();

    Ok(resolve_defaults(EMBEDDED_DEFAULTS_TOML, &inputs)?)
}

/// Converts the canonical install profile string from `ResolvedDefaults` into [`InstallProfile`].
pub fn parse_install_profile(raw: &str) -> Result<InstallProfile, DefaultsLoadError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "user" => Ok(InstallProfile::User),
        "protected" => Ok(InstallProfile::Protected),
        other => Err(DefaultsLoadError::Schema(DefaultsError::InvalidValue {
            key: "install.profile".into(),
            reason: format!("unsupported install profile `{other}`"),
        })),
    }
}

/// Converts the canonical endpoint capture level string into [`CaptureLevel`].
pub fn parse_endpoint_capture_level(raw: &str) -> Result<CaptureLevel, DefaultsLoadError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "metadata" => Ok(CaptureLevel::Metadata),
        "structural" => Ok(CaptureLevel::Structural),
        other => Err(DefaultsLoadError::Schema(DefaultsError::InvalidValue {
            key: "capture.endpoint_level".into(),
            reason: format!("unsupported endpoint capture level `{other}`"),
        })),
    }
}

/// Converts a rule detection mode string (`off|watch|ask|block`) into [`Mode`].
pub fn parse_detect_mode(raw: &str) -> Result<Mode, DefaultsLoadError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" => Ok(Mode::Off),
        "watch" => Ok(Mode::Watch),
        "ask" => Ok(Mode::Ask),
        "block" => Ok(Mode::Block),
        other => Err(DefaultsLoadError::Schema(DefaultsError::InvalidValue {
            key: "baseline.detect_mode".into(),
            reason: format!("unsupported detect mode `{other}`"),
        })),
    }
}

fn max_defaults_file_bytes() -> Result<u64, DefaultsLoadError> {
    let lim = load_embedded_limits().map_err(|e| DefaultsLoadError::Limits(e.to_string()))?;
    Ok(lim.server.operator.boot_file_max_bytes)
}

fn non_empty_env_path(env: &dyn Fn(&str) -> Option<String>, key: &str) -> Option<PathBuf> {
    env(key)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn resolve_distribution_path(
    paths: &DefaultsLoadPaths<'_>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Option<(PathBuf, bool)> {
    if let Some(p) = paths.distribution_file {
        return Some((p.to_path_buf(), true));
    }
    if let Some(p) = non_empty_env_path(env, ENV_DISTRIBUTION_DEFAULTS_FILE) {
        return Some((p, true));
    }
    if !paths.discover_system {
        return None;
    }
    system_config_dirs()
        .into_iter()
        .map(|d| d.join(DISTRIBUTION_DEFAULTS_NAME))
        .find(|p| p.exists())
        .map(|p| (p, false))
}

fn resolve_organisation_path(
    paths: &DefaultsLoadPaths<'_>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Option<(PathBuf, bool)> {
    if let Some(p) = paths.organisation_file {
        return Some((p.to_path_buf(), true));
    }
    non_empty_env_path(env, ENV_ORGANISATION_DEFAULTS_FILE).map(|p| (p, true))
}

fn resolve_install_path(
    paths: &DefaultsLoadPaths<'_>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Option<(PathBuf, bool)> {
    if let Some(p) = paths.install_file {
        return Some((p.to_path_buf(), true));
    }
    if let Some(p) = non_empty_env_path(env, ENV_INSTALL_DEFAULTS_FILE) {
        return Some((p, true));
    }
    if let Some(p) = non_empty_env_path(env, ENV_INSTALL_FILE) {
        return Some((p, true));
    }
    if let Some(dir) = paths.state_dir {
        let candidate = dir.join(INSTALL_MANIFEST_NAME);
        if candidate.exists() {
            return Some((candidate, false));
        }
    }
    if !paths.discover_system {
        return None;
    }
    system_config_dirs()
        .into_iter()
        .map(|d| d.join(INSTALL_MANIFEST_NAME))
        .find(|p| p.exists())
        .map(|p| (p, false))
}

fn system_config_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let ns = brand_identity().namespace;
    let win_dir =
        brand_data_dirs().map_or_else(|| "Guardrails".to_string(), |d| d.windows_data_dir);
    #[cfg(windows)]
    {
        dirs.push(PathBuf::from(r"C:\ProgramData").join(&win_dir));
    }
    #[cfg(target_os = "macos")]
    {
        dirs.push(PathBuf::from("/Library/Application Support").join(&ns));
    }
    #[cfg(target_os = "linux")]
    {
        dirs.push(PathBuf::from("/etc").join(&ns));
    }
    let _ = (ns, win_dir);
    dirs
}

fn read_layer_file(
    path: &Path,
    max_bytes: u64,
    required: bool,
) -> Result<Option<String>, DefaultsLoadError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if !required && err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(DefaultsLoadError::Io {
                path: path.display().to_string(),
                detail: err.to_string(),
            });
        }
    };
    if meta.file_type().is_symlink() || is_reparse_point(&meta) || !meta.is_file() {
        return Err(DefaultsLoadError::Io {
            path: path.display().to_string(),
            detail: "defaults file must be a regular non-symlink file".into(),
        });
    }
    if meta.len() > max_bytes {
        return Err(DefaultsLoadError::Io {
            path: path.display().to_string(),
            detail: format!("file size {} exceeds limit {max_bytes}", meta.len()),
        });
    }
    let file = File::open(path).map_err(|err| DefaultsLoadError::Io {
        path: path.display().to_string(),
        detail: err.to_string(),
    })?;
    let mut limited = file.take(max_bytes.saturating_add(1));
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .map_err(|err| DefaultsLoadError::Io {
            path: path.display().to_string(),
            detail: err.to_string(),
        })?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(DefaultsLoadError::Io {
            path: path.display().to_string(),
            detail: format!("file exceeds limit {max_bytes}"),
        });
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|err| DefaultsLoadError::Io {
            path: path.display().to_string(),
            detail: format!("defaults file is not valid UTF-8: {err}"),
        })
}

fn is_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_explicit_override_fails_and_valid_override_applies() {
        let env_missing = |k: &str| {
            if k == ENV_INSTALL_DEFAULTS_FILE {
                Some("/nonexistent/guardrails-defaults-override.toml".to_owned())
            } else {
                None
            }
        };
        let err = load_effective_defaults_from(
            &env_missing,
            &DefaultsLoadPaths {
                discover_system: false,
                ..DefaultsLoadPaths::default()
            },
        );
        assert!(matches!(err, Err(DefaultsLoadError::Io { .. })));

        let tmp = std::env::temp_dir().join(format!("grdr-wire-defaults-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let override_path = tmp.join("defaults.toml");
        fs::write(
            &override_path,
            "[install]\nprofile = \"protected\"\n[retention]\ndecision_days = 730\n",
        )
        .unwrap();
        let path_str = override_path.display().to_string();
        let env_ok = move |k: &str| {
            if k == ENV_INSTALL_DEFAULTS_FILE {
                Some(path_str.clone())
            } else {
                None
            }
        };
        let loaded = load_effective_defaults_from(
            &env_ok,
            &DefaultsLoadPaths {
                discover_system: false,
                ..DefaultsLoadPaths::default()
            },
        )
        .unwrap();
        assert_eq!(loaded.config.install.profile, "protected");
        assert_eq!(loaded.config.retention.decision_days, 730);
        assert_eq!(loaded.source_of("install.profile"), ValueSource::Install);
        assert_eq!(
            loaded.source_of("retention.decision_days"),
            ValueSource::Install
        );
        let _ = fs::remove_dir_all(&tmp);
    }
}
