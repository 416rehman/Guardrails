// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Persisted verified `uplink-config.json` loading/saving in `data_dir`, `--deployment-id` /
//! `--pinned-key` pairing, `--spki-pin` forwarding, and IPC-only outbound auth provisioning.

use std::io::Read as _;
use std::path::Path;

use grdr_model::{KeyPurpose, TrustedKeyInfo};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_file, verify_open_file_trust,
};
use grdr_store_local::fs_hardening::{
    atomic_write_private_in_verified_dir, is_symlink_or_reparse, redact_path_label,
};
use grdr_wire::frame::WirePayload;
use grdr_wire::messages::UplinkCommandFrame;
use grdr_wire::peer_auth::Profile;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize as _;

use crate::dir_guard::ensure_dir_secure;
use crate::state::DaemonState;
use crate::supervisor::{SupervisedChild, SupervisorError};

const UPLINK_CONFIG_FILE: &str = "uplink-config.json";
const MAX_UPLINK_CONFIG_BYTES: u64 = 64 * 1024;

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PersistedUplinkConfig {
    #[serde(default)]
    pub(crate) server_url: Option<String>,
    #[serde(default)]
    pub(crate) deployment_id: Option<String>,
    #[serde(default)]
    pub(crate) spki_pins: Vec<String>,
    #[serde(default)]
    pub(crate) enroll_token: Option<String>,
    #[serde(default)]
    pub(crate) bearer_token: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct EffectiveUplinkSettings {
    pub(crate) server_url: Option<String>,
    pub(crate) deployment_id: Option<String>,
    pub(crate) spki_pins: Vec<String>,
    pub(crate) auth_envelope: Option<UplinkAuthProvision>,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UplinkAuthProvision {
    pub(crate) enroll_token: Option<String>,
    pub(crate) bearer_token: Option<String>,
}

fn has_non_empty_token(tok: &Option<String>) -> bool {
    tok.as_deref().is_some_and(|s| !s.trim().is_empty())
}

impl std::fmt::Debug for PersistedUplinkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistedUplinkConfig")
            .field("server_url", &self.server_url)
            .field("deployment_id", &self.deployment_id)
            .field("spki_pins", &self.spki_pins)
            .field("has_enroll_token", &has_non_empty_token(&self.enroll_token))
            .field("has_bearer_token", &has_non_empty_token(&self.bearer_token))
            .finish()
    }
}

impl Drop for PersistedUplinkConfig {
    fn drop(&mut self) {
        if let Some(ref mut tok) = self.enroll_token {
            tok.zeroize();
        }
        if let Some(ref mut tok) = self.bearer_token {
            tok.zeroize();
        }
    }
}

impl std::fmt::Debug for UplinkAuthProvision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UplinkAuthProvision")
            .field("has_enroll_token", &has_non_empty_token(&self.enroll_token))
            .field("has_bearer_token", &has_non_empty_token(&self.bearer_token))
            .finish()
    }
}

impl Drop for UplinkAuthProvision {
    fn drop(&mut self) {
        if let Some(ref mut tok) = self.enroll_token {
            tok.zeroize();
        }
        if let Some(ref mut tok) = self.bearer_token {
            tok.zeroize();
        }
    }
}

pub(crate) fn load_persisted_uplink_config(
    data_dir: &Path,
) -> Result<Option<PersistedUplinkConfig>, String> {
    ensure_dir_secure(data_dir, false)?;
    let path = data_dir.join(UPLINK_CONFIG_FILE);
    check_no_ancestor_symlinks(&path).map_err(|e| format!("{}: {e}", redact_path_label(&path)))?;
    match std::fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "stat uplink config {}: {err}",
                redact_path_label(&path)
            ));
        }
        Ok(meta) => {
            if is_symlink_or_reparse(&meta)
                || !meta.is_file()
                || meta.len() > MAX_UPLINK_CONFIG_BYTES
            {
                return Err(format!(
                    "GRDR-DAEM-0001: invalid or oversized uplink config {}",
                    redact_path_label(&path)
                ));
            }
        }
    }
    let mut file = open_nofollow_file(&path, OpenNofollowAccess::ReadOnly, 0o600)
        .map_err(|e| format!("open {}: {e}", redact_path_label(&path)))?;
    verify_open_file_trust(&file, false)
        .map_err(|e| format!("trust check {}: {e}", redact_path_label(&path)))?;
    let mut buf = String::new();
    file.read_to_string(&mut buf)
        .map_err(|e| format!("read {}: {e}", redact_path_label(&path)))?;
    let cfg: PersistedUplinkConfig = serde_json::from_str(&buf)
        .map_err(|e| format!("GRDR-DAEM-0001: corrupt uplink-config.json: {e}"))?;
    Ok(Some(cfg))
}

pub(crate) fn save_persisted_uplink_config(
    data_dir: &Path,
    config: &PersistedUplinkConfig,
) -> Result<(), String> {
    ensure_dir_secure(data_dir, false)?;
    let path = data_dir.join(UPLINK_CONFIG_FILE);
    let raw =
        serde_json::to_vec_pretty(config).map_err(|e| format!("encode uplink-config.json: {e}"))?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_UPLINK_CONFIG_BYTES {
        return Err("uplink-config.json exceeds 64 KiB cap".to_owned());
    }
    atomic_write_private_in_verified_dir(&path, &raw)
}

pub(crate) fn resolve_effective_uplink_settings(
    data_dir: &Path,
    profile: Profile,
    cli_server: Option<&str>,
    cli_deployment_id: Option<&str>,
    cli_spki_pins: &[String],
    cli_pinned_keys: &[TrustedKeyInfo],
) -> Result<EffectiveUplinkSettings, String> {
    let mut persisted = load_persisted_uplink_config(data_dir)?.unwrap_or_default();
    let cli_dep = clean_opt(cli_deployment_id);
    if profile == Profile::Protected {
        if clean_opt(cli_server).is_some() {
            return Err("Protected profile prohibits CLI --server override".to_owned());
        }
    } else {
        let mut dirty = false;
        if let Some(srv) = clean_opt(cli_server) {
            persisted.server_url = Some(srv);
            dirty = true;
        }
        if let Some(dep) = cli_dep.clone() {
            persisted.deployment_id = Some(dep);
            dirty = true;
        }
        for pin in cli_spki_pins {
            let trimmed = pin.trim();
            if !trimmed.is_empty() && !persisted.spki_pins.iter().any(|p| p == trimmed) {
                persisted.spki_pins.push(trimmed.to_owned());
                dirty = true;
            }
        }
        if dirty {
            save_persisted_uplink_config(data_dir, &persisted)?;
        }
    }

    let mut spki_pins: Vec<String> = persisted
        .spki_pins
        .iter()
        .filter_map(|p| clean_opt(Some(p)))
        .collect();
    for pin in cli_spki_pins {
        if let Some(clean_pin) = clean_opt(Some(pin))
            && !spki_pins.iter().any(|existing| existing == &clean_pin)
        {
            spki_pins.push(clean_pin);
        }
    }

    let deployment_id = persisted
        .deployment_id
        .as_deref()
        .and_then(|s| clean_opt(Some(s)))
        .or(cli_dep);
    if cli_pinned_keys
        .iter()
        .any(|key| key.allows(KeyPurpose::CheckinReply))
        && deployment_id.is_none()
    {
        return Err(
            "GRDR-DAEM-0001: --pinned-key for checkin-reply requires --deployment-id or persisted deployment_id"
                .to_owned(),
        );
    }

    let enroll = clean_opt(persisted.enroll_token.as_deref());
    let bearer = clean_opt(persisted.bearer_token.as_deref());
    let auth_envelope = if enroll.is_some() || bearer.is_some() {
        Some(UplinkAuthProvision {
            enroll_token: enroll,
            bearer_token: bearer,
        })
    } else {
        None
    };

    Ok(EffectiveUplinkSettings {
        server_url: clean_opt(persisted.server_url.as_deref()),
        deployment_id,
        spki_pins,
        auth_envelope,
    })
}

pub(crate) fn provision_uplink_child_auth(
    child: &mut SupervisedChild,
    auth: Option<&UplinkAuthProvision>,
) -> Result<(), SupervisorError> {
    let Some(provision) = auth else {
        return Ok(());
    };
    let payload = serde_json::to_vec(provision)
        .map_err(|e| SupervisorError::ChildError(format!("encode uplink auth: {e}")))?;
    let reply = child.send_uplink_command(UplinkCommandFrame {
        command_id: format!("auth-{}", uuid::Uuid::now_v7().simple()),
        action: "configure_auth".to_owned(),
        lane: "decision".to_owned(),
        seq_hint: 0,
        payload,
    })?;
    match reply.payload {
        Some(WirePayload::UplinkEvent(ev)) if ev.degraded_reason.is_empty() => Ok(()),
        Some(WirePayload::UplinkEvent(ev)) => Err(SupervisorError::ChildError(format!(
            "uplink auth provisioning failed: {}",
            ev.degraded_reason
        ))),
        _ => Err(SupervisorError::ChildError(
            "unexpected reply during uplink auth provisioning".to_owned(),
        )),
    }
}

/// The keys the uplink anchors on: the check-in keys the operator pins now, nothing persisted that
/// they dropped. Read after the pins of this start are applied.
pub(crate) fn paired_pinned_keys(state: &DaemonState, has_deployment_id: bool) -> Vec<String> {
    if !has_deployment_id {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut pair = |key: &TrustedKeyInfo| {
        if key.allows(KeyPurpose::CheckinReply) && seen.insert(key.key_id.clone()) {
            let for_uplink = TrustedKeyInfo::new(
                key.key_id.clone(),
                key.public_key_b64.clone(),
                &[KeyPurpose::CheckinReply],
            );
            out.push(for_uplink.pinned_spec());
        }
    };
    if let Ok(guard) = state.inner.lock() {
        guard.operator_pinned_keys.iter().for_each(&mut pair);
    }
    out
}

fn clean_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dir_guard::private_ephemeral_base_dir;
    use grdr_model::InstallProfile;

    #[test]
    fn persisted_uplink_config_loads_in_protected_mode_and_pairs_pins() {
        let root = private_ephemeral_base_dir().join(format!(
            "grdr-uplink-cfg-test-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let data_dir = root.join("data");
        let state_dir = root.join("state");
        let state = DaemonState::initialize(data_dir.clone(), state_dir, InstallProfile::Protected)
            .expect("init DaemonState");
        if let Ok(mut guard) = state.inner.lock() {
            guard.trusted_keys.push(TrustedKeyInfo::new(
                "fleet-k1",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                &[KeyPurpose::CheckinReply],
            ));
        }

        // Without deployment_id, persisted trusted_keys do NOT emit orphan --pinned-key.
        let no_dep =
            resolve_effective_uplink_settings(&data_dir, Profile::Protected, None, None, &[], &[])
                .expect("resolve without dep");
        crate::pinned_keys::pin_at_start(&state, &[], false).expect("apply the persisted pins");
        assert!(paired_pinned_keys(&state, no_dep.deployment_id.is_some()).is_empty());

        // Persisted config feeds Protected mode without CLI overrides.
        let pin_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let cfg = PersistedUplinkConfig {
            server_url: Some("https://fleet.guardrailshq.example".to_owned()),
            deployment_id: Some("dep-prod-1".to_owned()),
            spki_pins: vec![pin_hex.to_owned()],
            enroll_token: None,
            bearer_token: Some("tok-internal-test".to_owned()),
        };
        save_persisted_uplink_config(&data_dir, &cfg).expect("save uplink-config.json");

        let resolved =
            resolve_effective_uplink_settings(&data_dir, Profile::Protected, None, None, &[], &[])
                .expect("load Protected config");
        assert_eq!(
            resolved.server_url.as_deref(),
            Some("https://fleet.guardrailshq.example")
        );
        assert_eq!(resolved.deployment_id.as_deref(), Some("dep-prod-1"));
        assert_eq!(resolved.spki_pins, vec![pin_hex.to_owned()]);
        let pinned = paired_pinned_keys(&state, resolved.deployment_id.is_some());
        assert_eq!(pinned.len(), 1);
        assert!(resolved.auth_envelope.is_some());
        let dbg_cfg = format!("{cfg:?}");
        let dbg_resolved = format!("{resolved:?}");
        assert!(!dbg_cfg.contains("tok-internal-test"), "{dbg_cfg}");
        assert!(
            !dbg_resolved.contains("tok-internal-test"),
            "{dbg_resolved}"
        );
        assert!(dbg_cfg.contains("has_bearer_token: true"), "{dbg_cfg}");
        assert!(
            dbg_resolved.contains("has_bearer_token: true"),
            "{dbg_resolved}"
        );

        let args = crate::child_loop::build_uplink_args(
            &data_dir,
            "dev-1",
            resolved.server_url.as_deref(),
            true,
            resolved.deployment_id.as_deref(),
            &pinned,
            &resolved.spki_pins,
        );
        assert!(args.windows(2).any(|w| w == ["--spki-pin", pin_hex]));
        assert!(
            args.windows(2)
                .any(|w| w == ["--deployment-id", "dep-prod-1"])
        );
        assert!(args.iter().any(|a| a == "--pinned-key"));

        let no_dep_args = crate::child_loop::build_uplink_args(
            &data_dir,
            "dev-1",
            resolved.server_url.as_deref(),
            false,
            None,
            &pinned,
            &resolved.spki_pins,
        );
        assert!(!no_dep_args.iter().any(|a| a == "--pinned-key"));

        // CLI --server override in Protected mode fails closed.
        let cli_override = resolve_effective_uplink_settings(
            &data_dir,
            Profile::Protected,
            Some("https://evil.example"),
            None,
            &[],
            &[],
        );
        assert!(cli_override.is_err());

        // User CLI --pinned-key without deployment_id fails closed.
        let _ = std::fs::remove_file(data_dir.join(UPLINK_CONFIG_FILE));
        let orphan_cli = resolve_effective_uplink_settings(
            &data_dir,
            Profile::User,
            None,
            None,
            &[],
            &[TrustedKeyInfo::new(
                "k1",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                &[KeyPurpose::CheckinReply],
            )],
        );
        assert!(orphan_cli.is_err());

        // A key pinned for the kernel object has nothing to do with a deployment: it needs no
        // deployment id and is never handed to the uplink.
        let release = [TrustedKeyInfo::new(
            "release-key",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            &[KeyPurpose::KernelObject],
        )];
        let kernel_only = resolve_effective_uplink_settings(
            &data_dir,
            Profile::Protected,
            None,
            None,
            &[],
            &release,
        )
        .expect("a kernel-object key alone resolves");
        crate::pinned_keys::pin_at_start(&state, &release, false).expect("pin the release key");
        assert!(paired_pinned_keys(&state, kernel_only.deployment_id.is_some()).is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }
}
