// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Resolves `grdr egress` CLI options against installed `install.toml` and `config.d/*.toml`.

use std::path::Path;

use grdr_model::InstallProfile;
use grdr_wire::data_dirs::{current_platform, data_dirs};
use grdr_wire::install_settings::{
    InstallNetworkMode, InstallSettings, load_install_settings, load_install_settings_from_paths,
    merge_config_dropins,
};
use grdr_wire::peer_auth::Profile;

use crate::egress::{
    EgressCliArgs, EgressComponent, EgressError, EgressEvalOptions, NetworkMode, UpdatesPolicyArg,
};

pub(crate) fn resolve_cli_egress_options(
    args: EgressCliArgs,
) -> Result<EgressEvalOptions, EgressError> {
    let install = load_effective_install_settings(args.state_dir.as_deref());
    resolve_egress_options_with_install(args, &install)
}

pub(crate) fn resolve_egress_options_with_install(
    args: EgressCliArgs,
    install: &InstallSettings,
) -> Result<EgressEvalOptions, EgressError> {
    if let Some(err) = install.parse_error.as_deref() {
        return Err(EgressError::MalformedDestination(err.to_owned()));
    }
    let network_mode = if args.isolated {
        NetworkMode::Isolated
    } else {
        args.network_mode.unwrap_or(match install.network_mode {
            Some(InstallNetworkMode::Isolated) => NetworkMode::Isolated,
            Some(InstallNetworkMode::Standard) | None => NetworkMode::Standard,
        })
    };
    let allow_patterns = if args.allow.is_empty() {
        install.network_allow.clone()
    } else {
        args.allow
    };
    let updates_enabled = match args.updates {
        Some(UpdatesPolicyArg::Enabled) => true,
        Some(UpdatesPolicyArg::Disabled) => false,
        None => install.updates_enabled.unwrap_or(true),
    };
    // Isolated mode drops package defaults while keeping explicit CLI flags and drop-in origins strict.
    let update_sources = if !args.update_sources.is_empty() {
        args.update_sources
    } else if network_mode != NetworkMode::Isolated || install.operator_sources {
        install.update_sources.clone()
    } else {
        Vec::new()
    };
    let endpoints = if network_mode != NetworkMode::Isolated {
        install.endpoints.clone()
    } else {
        install
            .operator_endpoints
            .filter_endpoints(&install.endpoints)
    };
    Ok(EgressEvalOptions {
        component: EgressComponent::Endpoint,
        network_mode,
        state_dir: args.state_dir,
        allow_patterns,
        mirrors: args.mirrors,
        update_sources,
        endpoints,
        server_origin: args.server,
        export_sinks: args.sinks,
        updates_enabled,
    })
}

fn load_effective_install_settings(state_dir: Option<&Path>) -> InstallSettings {
    let platform = current_platform();
    if let Some(dir) = state_dir {
        let is_protected_dir =
            data_dirs(Profile::Protected).is_some_and(|dirs| dirs.data_dir == dir);
        let base = if is_protected_dir {
            load_install_settings(InstallProfile::Protected, platform, dir, Some(dir))
        } else {
            // An explicit non-system --state-dir is inspected as-is, without pulling OS layers
            // or stripping its own network/update keys as an untrusted Protected override.
            load_install_settings_from_paths(&[
                dir.join("install.toml"),
                dir.join("state").join("install.toml"),
            ])
        };
        return merge_config_dropins(base, &dir.join("config.d"));
    }
    for (install_profile, wire_profile) in [
        (InstallProfile::Protected, Profile::Protected),
        (InstallProfile::User, Profile::User),
    ] {
        if let Some(dirs) = data_dirs(wire_profile) {
            let loaded = load_install_settings(install_profile, platform, &dirs.data_dir, None);
            if loaded.config_path.is_some() || loaded.has_dropin || loaded.parse_error.is_some() {
                return loaded;
            }
        }
    }
    InstallSettings::default()
}
