// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The one place the daemon reads the settings an administrator manages. From lowest to highest
//! precedence: the MSI's registry value, `install.toml`, the `config.d/*.toml` drop-ins in file
//! name order (both through `grdr_wire::install_settings`), the `GRDR_UPDATE_AUTHORITY`
//! environment variable where the install profile lets it win, and the administrator's Windows
//! policy (`UpdateAuthority` under `HKLM\SOFTWARE\Policies\<product>`, the value `guardrails.admx` offers), which nothing overrides.

use std::path::Path;

use grdr_model::{InstallProfile, UpdateAuthority};
use grdr_peer_os::win_registry::{
    WindowsPolicy, read_windows_policy, read_windows_update_authority,
};
use grdr_wire::install_settings::{
    InstallSettings, ResolvedUpdateEnvironment, resolve_update_environment_with_dist_keyring,
};

const ENV_UPDATE_AUTHORITY: &str = "GRDR_UPDATE_AUTHORITY";

/// The update environment plus the two authority sources the updater launch needs to tell apart
/// from the platform default.
pub(crate) struct ManagedUpdateEnvironment {
    pub(crate) resolved: ResolvedUpdateEnvironment,
    /// The value the MSI wrote at install time.
    pub(crate) registry_authority: Option<UpdateAuthority>,
    /// `GRDR_UPDATE_AUTHORITY`, as set.
    pub(crate) env_authority: Option<String>,
}

pub(crate) fn resolve_managed_update_environment(
    profile: InstallProfile,
    data_dir: &Path,
    state_dir: &Path,
    dist_pgp_keyring_path: Option<&str>,
) -> ManagedUpdateEnvironment {
    resolve_with(
        profile,
        data_dir,
        state_dir,
        dist_pgp_keyring_path,
        read_windows_update_authority(),
        &read_windows_policy(),
    )
}

fn resolve_with(
    profile: InstallProfile,
    data_dir: &Path,
    state_dir: &Path,
    dist_pgp_keyring_path: Option<&str>,
    registry_authority: Option<UpdateAuthority>,
    policy: &WindowsPolicy,
) -> ManagedUpdateEnvironment {
    let env_authority = std::env::var(ENV_UPDATE_AUTHORITY).ok();
    let mut resolved = resolve_update_environment_with_dist_keyring(
        profile,
        data_dir,
        Some(state_dir),
        registry_authority,
        env_authority.as_deref(),
        dist_pgp_keyring_path,
    );
    resolved.settings = resolved.settings.overlaid_with(policy_settings(policy));
    if let Some(authority) = policy.update_authority {
        resolved.authority = authority;
    }
    ManagedUpdateEnvironment {
        resolved,
        registry_authority,
        env_authority,
    }
}

fn policy_settings(policy: &WindowsPolicy) -> InstallSettings {
    InstallSettings {
        update_authority: policy.update_authority,
        ..InstallSettings::default()
    }
}

#[cfg(test)]
#[path = "managed_config_tests.rs"]
mod tests;
