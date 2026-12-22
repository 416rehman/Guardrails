// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Command-line assembly for the daemon's engine, uplink and updater children, and the updater
//! child's restart spec.

use std::path::Path;

use grdr_model::InstallProfile;
use grdr_wire::install_layout::UpdateAuthorityKind;
use jiff::Timestamp;

use crate::DaemonError;
use crate::child_loop::retire_slot;
use crate::state::DaemonState;
use crate::supervisor::{ChildRole, RestartSpec, SupervisedChild};

pub(crate) struct UplinkArgSpec<'a> {
    pub state_dir: &'a Path,
    pub device_id: &'a str,
    pub server: Option<&'a str>,
    pub isolated: bool,
    pub protected: bool,
    pub deployment_id: Option<&'a str>,
    pub pinned_keys: &'a [String],
    pub deployment_root_fingerprint: Option<&'a str>,
    pub deployment_root_json: Option<&'a Path>,
    pub server_time_floor_s: Option<i64>,
    pub spki_pins: &'a [String],
    pub tls_ca_file: Option<&'a Path>,
}

/// Where the updater's authority comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpdaterAuthority {
    /// The package that installed the programs declares it, and no setting changes it.
    Package(UpdateAuthorityKind),
    /// Resolved from install settings, the environment and the platform default.
    Settings(UpdateAuthorityKind),
}

#[derive(Clone, Copy)]
pub(crate) struct UpdaterSpecConfig<'a> {
    pub state_dir: &'a Path,
    pub data_dir: &'a Path,
    pub deployment_id: Option<&'a str>,
    pub is_protected: bool,
    pub authority: UpdaterAuthority,
}

pub(crate) fn build_engine_args(
    device_id: &str,
    infer_bin: Option<&Path>,
    protected: bool,
) -> Vec<String> {
    let mut args = vec![
        "--device-id".to_string(),
        device_id.to_string(),
        "--profile".to_string(),
        if protected {
            "protected".to_string()
        } else {
            "user".to_string()
        },
    ];
    if let Some(infer) = infer_bin {
        args.push("--infer-bin".to_string());
        args.push(infer.display().to_string());
    }
    args
}

pub(crate) fn build_uplink_args(spec: UplinkArgSpec<'_>) -> Vec<String> {
    let staging = spec.state_dir.join("uplink-staging");
    let mut args = vec![
        "daemon-worker".to_string(),
        "--staging-root".to_string(),
        staging.display().to_string(),
        "--device-id".to_string(),
        spec.device_id.to_string(),
    ];
    if spec.isolated {
        args.push("--isolated".to_string());
    }
    if spec.protected {
        args.push("--protected".to_string());
    }
    if let Some(srv) = spec.server {
        args.push("--server".to_string());
        args.push(srv.to_string());
        args.push("--allow".to_string());
        args.push(srv.to_string());
    }
    if let Some(dep) = spec.deployment_id {
        args.push("--deployment-id".to_string());
        args.push(dep.to_string());
        for pk in spec.pinned_keys {
            args.push("--pinned-key".to_string());
            args.push(pk.clone());
        }
    }
    if let Some(fp) = spec.deployment_root_fingerprint {
        args.push("--deployment-root-fingerprint".to_string());
        args.push(fp.to_string());
    }
    if let Some(root_json) = spec.deployment_root_json {
        args.push("--deployment-root-json".to_string());
        args.push(root_json.display().to_string());
    }
    if let Some(floor_s) = spec.server_time_floor_s {
        args.push("--server-time-floor-s".to_string());
        args.push(floor_s.to_string());
    }
    for pin in spec.spki_pins {
        args.push("--spki-pin".to_string());
        args.push(pin.clone());
    }
    if let Some(ca_file) = spec.tls_ca_file {
        args.push("--tls-ca-file".to_string());
        args.push(ca_file.display().to_string());
    }
    args
}

pub(crate) fn build_updater_args(
    state_dir: &Path,
    data_dir: &Path,
    deployment_id: Option<&str>,
    install_profile: InstallProfile,
    authority: UpdaterAuthority,
) -> Result<Vec<String>, DaemonError> {
    let dist_keyring = grdr_ports::dist::load_embedded_dist_manifest()
        .map_err(|e| DaemonError::InitFailed(format!("load embedded dist.toml: {e}")))?
        .trust
        .linux_pgp_keyring_path;
    let crate::managed_config::ManagedUpdateEnvironment {
        resolved: update_env,
        registry_authority,
        env_authority,
    } = crate::managed_config::resolve_managed_update_environment(
        install_profile,
        data_dir,
        state_dir,
        (!dist_keyring.is_empty()).then_some(dist_keyring.as_str()),
    );
    let channel = update_env
        .settings
        .channel
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("stable")
        .to_string();

    let explicit_authority_override = update_env.settings.update_authority.is_some()
        || registry_authority.is_some()
        || env_authority
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some_and(|s| s.parse::<grdr_model::UpdateAuthority>().is_ok());
    let effective_authority = match authority {
        UpdaterAuthority::Package(kind) => kind.as_str(),
        UpdaterAuthority::Settings(kind) => {
            if install_profile == InstallProfile::User
                && let Some(reg) = registry_authority
            {
                reg.as_str()
            } else if explicit_authority_override {
                update_env.authority.as_str()
            } else {
                kind.as_str()
            }
        }
    };

    let updater_root = state_dir.join("updater-slots");
    let mut args = vec![
        "daemon-worker".to_string(),
        "--state-root".to_string(),
        updater_root.display().to_string(),
        "--authority".to_string(),
        effective_authority.to_string(),
        "--install-profile".to_string(),
        install_profile.as_str().to_string(),
        "--handover-dir".to_string(),
        state_dir.display().to_string(),
        "--channel".to_string(),
        channel,
    ];
    if let Some(proj_root) = update_env.project_root_path {
        args.push("--project-root-json".to_string());
        args.push(proj_root.display().to_string());
    }
    if let Some(dep_root) = update_env.deployment_root_path {
        args.push("--deployment-root-json".to_string());
        args.push(dep_root.display().to_string());
    }
    if let Some(keyring_path) = update_env.pgp_keyring_path {
        args.push("--pgp-keyring".to_string());
        args.push(keyring_path.display().to_string());
    }
    if let Some(dep_id) = deployment_id {
        if !grdr_model::enrolment::is_valid_deployment_id(dep_id) {
            return Err(DaemonError::InitFailed(
                "deployment_id must be non-empty without whitespace or control characters"
                    .to_string(),
            ));
        }
        args.push("--deployment-id".to_string());
        args.push(dep_id.to_string());
    }
    Ok(args)
}

pub(crate) fn build_updater_spec(
    updater_bin: &Path,
    cfg: UpdaterSpecConfig<'_>,
) -> Result<RestartSpec, DaemonError> {
    let profile = if cfg.is_protected {
        InstallProfile::Protected
    } else {
        InstallProfile::User
    };
    Ok(RestartSpec {
        role: ChildRole::Updater,
        uplink_origin: None,
        bin_path: updater_bin.to_path_buf(),
        extra_args: build_updater_args(
            cfg.state_dir,
            cfg.data_dir,
            cfg.deployment_id,
            profile,
            cfg.authority,
        )?,
        work_dir: cfg.state_dir.to_path_buf(),
        ladder_path: cfg.data_dir.join("updater-ladder.bin"),
        protected_profile: cfg.is_protected,
        helper_bins: Vec::new(),
        #[cfg(windows)]
        windows_egress: None,
    })
}

pub(crate) fn reconcile_updater_child(
    state: &DaemonState,
    updater_bin: Option<&Path>,
    cfg: UpdaterSpecConfig<'_>,
    now: Timestamp,
) {
    let Some(bin_path) = updater_bin else {
        retire_slot(&state.updater_child);
        return;
    };
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut new_spec = match build_updater_spec(bin_path, cfg) {
        Ok(spec) => spec,
        Err(err) => {
            tracing::warn!(error = %err, "refusing invalid deployment_id on updater reconcile");
            retire_slot(&state.updater_child);
            return;
        }
    };
    let updated_spec = {
        let Ok(mut slot) = state.updater_child.lock() else {
            return;
        };
        if slot
            .spec
            .as_ref()
            .is_some_and(|existing| existing.extra_args == new_spec.extra_args)
        {
            return;
        }
        #[cfg(windows)]
        {
            new_spec.windows_egress = slot.spec.as_ref().and_then(|s| s.windows_egress.clone());
        }
        if let Some(mut old) = slot.child.take() {
            old.kill_and_wait();
        }
        slot.spec = Some(new_spec.clone());
        slot.retry_not_before_s = 0;
        new_spec
    };
    if let Ok(child) = SupervisedChild::spawn(&updated_spec, now)
        && let Ok(mut slot) = state.updater_child.lock()
    {
        slot.last_ladder_rung = child.ladder.rung();
        slot.child = Some(child);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_updater_args_passes_bootstrap_seeds_and_deployment_id() {
        let base = std::env::temp_dir().join(format!(
            "grdr-daemon-args-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state_dir = base.join("state");
        let data_dir = base.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::write(data_dir.join("project-root.json"), b"{}").unwrap();
        std::fs::write(data_dir.join("deployment-root.json"), b"{}").unwrap();

        let args = build_updater_args(
            &state_dir,
            &data_dir,
            Some("dep-prod-1"),
            InstallProfile::User,
            UpdaterAuthority::Settings(UpdateAuthorityKind::Managed),
        )
        .unwrap();
        assert!(args.windows(2).any(|w| w == ["--install-profile", "user"]));
        assert!(args.windows(2).any(|w| w == ["--authority", "managed"]));
        let protected_args = build_updater_args(
            &state_dir,
            &data_dir,
            Some("dep-prod-1"),
            InstallProfile::Protected,
            UpdaterAuthority::Settings(UpdateAuthorityKind::SelfManaged),
        )
        .unwrap();
        assert!(
            protected_args
                .windows(2)
                .any(|w| w == ["--install-profile", "protected"])
        );
        assert!(
            protected_args
                .windows(2)
                .any(|w| w == ["--authority", "self"])
        );
        std::fs::write(
            data_dir.join("install.toml"),
            "[updates]\nauthority = \"image\"\nchannel = \"canary\"\n",
        )
        .unwrap();
        let configured_args = build_updater_args(
            &state_dir,
            &data_dir,
            Some("dep-prod-1"),
            InstallProfile::Protected,
            UpdaterAuthority::Settings(UpdateAuthorityKind::SelfManaged),
        )
        .unwrap();
        assert!(
            configured_args
                .windows(2)
                .any(|w| w == ["--authority", "self"]),
            "untrusted custom data_dir install.toml must not override Protected authority"
        );
        assert!(
            configured_args
                .windows(2)
                .any(|w| w == ["--channel", "canary"])
        );
        assert!(
            configured_args
                .windows(2)
                .any(|w| w == ["--handover-dir", &state_dir.display().to_string()])
        );
        let user_configured_args = build_updater_args(
            &state_dir,
            &data_dir,
            Some("dep-prod-1"),
            InstallProfile::User,
            UpdaterAuthority::Settings(UpdateAuthorityKind::SelfManaged),
        )
        .unwrap();
        assert!(
            user_configured_args
                .windows(2)
                .any(|w| w == ["--authority", "image"])
        );
        assert!(
            user_configured_args
                .windows(2)
                .any(|w| w == ["--channel", "canary"])
        );
        assert!(args.windows(2).any(|w| w
            == [
                "--project-root-json",
                &data_dir.join("project-root.json").display().to_string()
            ]));
        assert!(args.windows(2).any(|w| w
            == [
                "--deployment-root-json",
                &data_dir.join("deployment-root.json").display().to_string()
            ]));
        assert!(
            args.windows(2)
                .any(|w| w == ["--deployment-id", "dep-prod-1"])
        );
        for bad in ["", "   ", " dep-1", "dep 1", "dep\t1"] {
            assert!(
                build_updater_args(
                    &state_dir,
                    &data_dir,
                    Some(bad),
                    InstallProfile::User,
                    UpdaterAuthority::Settings(UpdateAuthorityKind::Managed),
                )
                .is_err(),
                "invalid deployment_id `{bad}` must fail closed instead of being ignored"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn reconcile_updater_child_retires_slot_on_invalid_deployment_id_and_rearms() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-daemon-reconcile-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let data_dir = base.join("data");
        let state_dir = base.join("state");
        let state = DaemonState::initialize_unprivileged_for_test(
            data_dir.clone(),
            state_dir.clone(),
            grdr_model::InstallProfile::Protected,
        )
        .expect("init DaemonState");
        let fake_bin = base.join("grdr-updater-missing");
        let now = jiff::Timestamp::now();
        {
            let mut slot = state.updater_child.lock().expect("slot lock");
            slot.spec = Some(
                build_updater_spec(
                    &fake_bin,
                    UpdaterSpecConfig {
                        state_dir: &state_dir,
                        data_dir: &data_dir,
                        deployment_id: Some("dep-initial"),
                        is_protected: true,
                        authority: UpdaterAuthority::Settings(UpdateAuthorityKind::SelfManaged),
                    },
                )
                .expect("initial spec"),
            );
        }

        reconcile_updater_child(
            &state,
            Some(&fake_bin),
            UpdaterSpecConfig {
                state_dir: &state_dir,
                data_dir: &data_dir,
                deployment_id: Some("dep invalid"),
                is_protected: true,
                authority: UpdaterAuthority::Settings(UpdateAuthorityKind::SelfManaged),
            },
            now,
        );
        {
            let slot = state.updater_child.lock().expect("slot lock");
            assert!(
                slot.spec.is_none(),
                "invalid deployment_id must clear updater slot.spec to prevent stale respawn"
            );
            assert!(slot.child.is_none());
        }

        reconcile_updater_child(
            &state,
            Some(&fake_bin),
            UpdaterSpecConfig {
                state_dir: &state_dir,
                data_dir: &data_dir,
                deployment_id: Some("dep-recovered"),
                is_protected: true,
                authority: UpdaterAuthority::Settings(UpdateAuthorityKind::SelfManaged),
            },
            now,
        );
        {
            let slot = state.updater_child.lock().expect("slot lock");
            let spec = slot.spec.as_ref().expect("valid recovery must re-arm spec");
            assert!(
                spec.extra_args
                    .windows(2)
                    .any(|w| w == ["--deployment-id", "dep-recovered"]),
                "recovered spec must carry new deployment_id"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn build_updater_args_passes_discovered_and_configured_pgp_keyring() {
        let base = std::env::temp_dir().join(format!(
            "grdr-daemon-keyring-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state_dir = base.join("state");
        let data_dir = base.join("data");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();

        let no_keyring_args = build_updater_args(
            &state_dir,
            &data_dir,
            None,
            InstallProfile::Protected,
            UpdaterAuthority::Settings(UpdateAuthorityKind::SelfManaged),
        )
        .unwrap();
        assert!(!no_keyring_args.iter().any(|a| a == "--pgp-keyring"));

        let default_keyring = data_dir.join("release-signing.asc");
        std::fs::write(&default_keyring, b"default-asc-keyring").unwrap();
        let discovered_args = build_updater_args(
            &state_dir,
            &data_dir,
            None,
            InstallProfile::Protected,
            UpdaterAuthority::Settings(UpdateAuthorityKind::SelfManaged),
        )
        .unwrap();
        assert!(
            discovered_args
                .windows(2)
                .any(|w| { w == ["--pgp-keyring", &default_keyring.display().to_string(),] })
        );

        let configured_keyring = data_dir.join("pinned-signing.asc");
        std::fs::write(&configured_keyring, b"configured-asc-keyring").unwrap();
        let install_toml = format!(
            "[updates]\npgp_keyring_path = \"{}\"\n",
            configured_keyring
                .display()
                .to_string()
                .replace('\\', "\\\\")
        );
        std::fs::write(state_dir.join("install.toml"), &install_toml).unwrap();
        let stripped_args = build_updater_args(
            &state_dir,
            &data_dir,
            None,
            InstallProfile::Protected,
            UpdaterAuthority::Settings(UpdateAuthorityKind::SelfManaged),
        )
        .unwrap();
        assert!(
            stripped_args
                .windows(2)
                .any(|w| { w == ["--pgp-keyring", &default_keyring.display().to_string()] }),
            "untrusted custom state_dir install.toml must not override Protected pgp_keyring_path"
        );

        std::fs::write(data_dir.join("install.toml"), install_toml).unwrap();
        let protected_configured_args = build_updater_args(
            &state_dir,
            &data_dir,
            None,
            InstallProfile::Protected,
            UpdaterAuthority::Settings(UpdateAuthorityKind::SelfManaged),
        )
        .unwrap();
        assert!(
            protected_configured_args
                .windows(2)
                .any(|w| { w == ["--pgp-keyring", &default_keyring.display().to_string()] }),
            "untrusted custom data_dir install.toml must not override Protected pgp_keyring_path"
        );
        let user_configured_args = build_updater_args(
            &state_dir,
            &data_dir,
            None,
            InstallProfile::User,
            UpdaterAuthority::Settings(UpdateAuthorityKind::SelfManaged),
        )
        .unwrap();
        assert!(
            user_configured_args
                .windows(2)
                .any(|w| { w == ["--pgp-keyring", &configured_keyring.display().to_string()] })
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_package_authority_outranks_every_install_setting() {
        let base = std::env::temp_dir().join(format!(
            "grdr-daemon-package-authority-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state_dir = base.join("state");
        let data_dir = base.join("data");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::write(
            data_dir.join("install.toml"),
            "[updates]\nauthority = \"self\"\n",
        )
        .unwrap();
        let authority_of = |authority| {
            let args =
                build_updater_args(&state_dir, &data_dir, None, InstallProfile::User, authority)
                    .unwrap();
            args.windows(2)
                .find(|w| w[0] == "--authority")
                .map(|w| w[1].clone())
        };

        assert_eq!(
            authority_of(UpdaterAuthority::Package(UpdateAuthorityKind::Managed)).as_deref(),
            Some("managed"),
            "a package that owns its binaries is never switched to self by a setting"
        );
        assert_eq!(
            authority_of(UpdaterAuthority::Settings(UpdateAuthorityKind::Managed)).as_deref(),
            Some("self"),
            "without a package, the install setting still decides"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
