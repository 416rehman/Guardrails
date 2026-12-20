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
            std::fs::write(root.join("state").join("install.toml"), text).expect("install.toml");
        }
        Self { root }
    }

    fn resolve(
        &self,
        registry: Option<UpdateAuthority>,
        policy: &WindowsPolicy,
    ) -> ManagedUpdateEnvironment {
        resolve_with(
            InstallProfile::Protected,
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
    let managed = folders.resolve(None, &policy).resolved;
    assert_eq!(managed.authority, UpdateAuthority::Managed);
    assert_eq!(
        managed.settings.update_authority,
        Some(UpdateAuthority::Managed)
    );
    assert_eq!(managed.settings.channel.as_deref(), Some("stable"));
    assert_eq!(managed.settings.updates_enabled, Some(true));
}

#[test]
fn without_a_policy_install_toml_decides() {
    let folders = Folders::new(Some(INSTALL_TOML));
    let managed = folders.resolve(Some(UpdateAuthority::Managed), &WindowsPolicy::default());
    assert_eq!(managed.resolved.authority, UpdateAuthority::SelfManaged);
    assert_eq!(managed.resolved.settings.updates_enabled, Some(true));
    assert_eq!(managed.registry_authority, Some(UpdateAuthority::Managed));
}

#[test]
fn the_msi_registry_value_applies_when_nothing_above_it_is_set() {
    let folders = Folders::new(None);
    let managed = folders.resolve(Some(UpdateAuthority::Image), &WindowsPolicy::default());
    assert_eq!(managed.resolved.authority, UpdateAuthority::Image);
}
