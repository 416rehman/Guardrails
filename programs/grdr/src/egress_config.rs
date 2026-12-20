// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Resolves `grdr egress` CLI options against installed `install.toml` defaults.

use std::path::Path;

use grdr_model::InstallProfile;
use grdr_wire::data_dirs::{current_platform, data_dirs};
use grdr_wire::install_settings::{
    InstallEndpoints, InstallNetworkMode, InstallSettings, load_install_settings,
};
use grdr_wire::peer_auth::Profile;

use crate::egress::{
    EgressCliArgs, EgressComponent, EgressEvalOptions, NetworkMode, UpdatesPolicyArg,
};

pub(crate) fn resolve_cli_egress_options(args: EgressCliArgs) -> EgressEvalOptions {
    let install = load_effective_install_settings(args.state_dir.as_deref());
    resolve_egress_options_with_install(args, &install)
}

pub(crate) fn resolve_egress_options_with_install(
    args: EgressCliArgs,
    install: &InstallSettings,
) -> EgressEvalOptions {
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
    // Isolated mode drops default origins from install.toml while keeping explicit CLI flags strict.
    let update_sources = if !args.update_sources.is_empty() {
        args.update_sources
    } else if network_mode != NetworkMode::Isolated {
        install.update_sources.clone()
    } else {
        Vec::new()
    };
    let endpoints = if network_mode != NetworkMode::Isolated {
        install.endpoints.clone()
    } else {
        InstallEndpoints::default()
    };
    EgressEvalOptions {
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
    }
}

fn load_effective_install_settings(state_dir: Option<&Path>) -> InstallSettings {
    let platform = current_platform();
    if let Some(dir) = state_dir {
        return load_install_settings(InstallProfile::Protected, platform, dir, Some(dir));
    }
    for (install_profile, wire_profile) in [
        (InstallProfile::Protected, Profile::Protected),
        (InstallProfile::User, Profile::User),
    ] {
        if let Some(dirs) = data_dirs(wire_profile) {
            let loaded = load_install_settings(install_profile, platform, &dirs.data_dir, None);
            if loaded.config_path.is_some() {
                return loaded;
            }
        }
    }
    InstallSettings::default()
}
