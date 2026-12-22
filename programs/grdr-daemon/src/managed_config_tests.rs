// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::*;

struct Folders {
    root: std::path::PathBuf,
}

impl Folders {
    fn new(install_toml: Option<&str>) -> Self {
        let root = std::env::temp_dir().join(format!(
            "grdr-managed-config-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(root.join("data")).expect("data dir");
        std::fs::create_dir_all(root.join("state")).expect("state dir");
        if let Some(text) = install_toml {
            std::fs::write(root.join("data").join("install.toml"), text).expect("install.toml");
        }
        Self { root }
    }

    fn resolve(
        &self,
        profile: InstallProfile,
        registry: Option<UpdateAuthority>,
        policy: &WindowsPolicy,
    ) -> ManagedUpdateEnvironment {
        resolve_with(
            profile,
            &self.root.join("data"),
            &self.root.join("state"),
            None,
            registry,
            policy,
        )
    }
}

impl Drop for Folders {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

const INSTALL_TOML: &str =
    "update_authority = \"self\"\n[updates]\nchannel = \"stable\"\nenabled = true\n";

#[test]
fn the_administrators_policy_beats_install_toml_and_unset_values_keep_it() {
    let folders = Folders::new(Some(INSTALL_TOML));
    let policy = WindowsPolicy {
        update_authority: Some(UpdateAuthority::Managed),
    };
    let protected = folders
        .resolve(InstallProfile::Protected, None, &policy)
        .resolved;
    assert_eq!(protected.authority, UpdateAuthority::Managed);
    assert_eq!(
        protected.settings.update_authority,
        Some(UpdateAuthority::Managed)
    );
    assert_eq!(protected.settings.channel.as_deref(), Some("stable"));
    assert_eq!(protected.settings.updates_enabled, None);

    let user = folders
        .resolve(InstallProfile::User, None, &policy)
        .resolved;
    assert_eq!(user.authority, UpdateAuthority::Managed);
    assert_eq!(
        user.settings.update_authority,
        Some(UpdateAuthority::Managed)
    );
    assert_eq!(user.settings.channel.as_deref(), Some("stable"));
    assert_eq!(user.settings.updates_enabled, Some(true));
}

#[test]
fn without_a_policy_install_toml_decides() {
    let folders = Folders::new(Some(INSTALL_TOML));
    let managed = folders.resolve(
        InstallProfile::Protected,
        Some(UpdateAuthority::Managed),
        &WindowsPolicy::default(),
    );
    assert_eq!(managed.resolved.authority, UpdateAuthority::Managed);
    assert_eq!(managed.resolved.settings.updates_enabled, None);
    assert_eq!(managed.registry_authority, Some(UpdateAuthority::Managed));

    let trusted = grdr_wire::install_settings::parse_install_toml(INSTALL_TOML);
    assert_eq!(
        grdr_wire::install_settings::resolve_effective_authority(
            InstallProfile::Protected,
            grdr_wire::endpoint::PlatformKind::Windows,
            &trusted,
            Some(UpdateAuthority::Managed),
            None,
        ),
        UpdateAuthority::SelfManaged
    );
}

#[test]
fn the_msi_registry_value_applies_when_nothing_above_it_is_set() {
    let folders = Folders::new(None);
    let managed = folders.resolve(
        InstallProfile::Protected,
        Some(UpdateAuthority::Image),
        &WindowsPolicy::default(),
    );
    assert_eq!(managed.resolved.authority, UpdateAuthority::Image);
}
