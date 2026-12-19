// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Startup profile, directory resolution, and protected override guards for `grdr-daemon`.

use std::path::PathBuf;

use grdr_model::InstallProfile;
use grdr_wire::data_dirs::{DataDirs, data_dirs};
use grdr_wire::peer_auth::Profile;

use crate::cli_args::{Args, CliProfile, DaemonError};

const fn profiles(profile: CliProfile) -> (InstallProfile, Profile) {
    match profile {
        CliProfile::Protected => (InstallProfile::Protected, Profile::Protected),
        CliProfile::User => (InstallProfile::User, Profile::User),
    }
}

pub(crate) fn resolve_profile(args: &Args) -> Result<(InstallProfile, Profile), DaemonError> {
    if let Some(p) = args.profile {
        return Ok(profiles(p));
    }
    let defaults =
        grdr_wire::defaults::load_effective_defaults_for_state_dir(args.state_dir.as_deref())
            .map_err(|e| DaemonError::InitFailed(e.to_string()))?;
    let install_profile =
        grdr_wire::defaults::parse_install_profile(&defaults.config.install.profile)
            .map_err(|e| DaemonError::InitFailed(e.to_string()))?;
    let profile = match install_profile {
        InstallProfile::Protected => Profile::Protected,
        InstallProfile::User => Profile::User,
    };
    Ok((install_profile, profile))
}

pub(crate) fn resolve_dirs(
    args: &Args,
    profile: Profile,
) -> Result<(PathBuf, PathBuf), DaemonError> {
    let defaults = data_dirs(profile).ok_or_else(|| {
        DaemonError::InitFailed("brand manifest names no data directory".to_string())
    })?;
    let (data_dir, default_state_dir) = match args.data_dir.clone() {
        Some(dir) => {
            let under = DataDirs::under(dir);
            (under.data_dir, under.state_dir)
        }
        None => (defaults.data_dir, defaults.state_dir),
    };
    let state_dir = args.state_dir.clone().unwrap_or(default_state_dir);
    Ok((data_dir, state_dir))
}

pub(crate) fn has_protected_override(args: &Args) -> bool {
    args.decide_endpoint.is_some()
        || args.local_endpoint.is_some()
        || args.sensor_ingest_endpoint.is_some()
        || args.engine_bin.is_some()
        || args.uplink_bin.is_some()
        || args.updater_bin.is_some()
        || args.proxy_bin.is_some()
        || args.proxy_http_port.is_some()
        || args.proxy_tunnel_port.is_some()
        || args.proxy_control_endpoint.is_some()
        || args.infer_bin.is_some()
        || args.server.is_some()
        || args.deployment_id.is_some()
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[test]
    fn has_protected_override_rejects_proxy_overrides() {
        let base = Args::parse_from(["grdr-daemon", "--profile", "protected"]);
        assert!(!has_protected_override(&base));

        for flag_args in [
            ["grdr-daemon", "--proxy-http-port", "19080"].as_slice(),
            ["grdr-daemon", "--proxy-tunnel-port", "19081"].as_slice(),
            ["grdr-daemon", "--proxy-control-endpoint", "ctrl-ep"].as_slice(),
        ] {
            let parsed = Args::parse_from(flag_args);
            assert!(
                has_protected_override(&parsed),
                "expected protected override rejection for {flag_args:?}"
            );
        }
    }
}
