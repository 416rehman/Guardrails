// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The key devices pin as the deployment's fleet key (`D-22`, `D-35`, design 22 section 4.4). It
//! is the `fleet` key of the online key set the deployment placed, which the Keys back end
//! seals and the deployment root certifies. With no set placed, device enrolment and check-in
//! replies are refused with `CODE_KEYS_CONFIG` and `signing.key` never stands in.

use std::collections::BTreeMap;
use std::path::Path;

use grdr_crypto::SigningKeypair;
use grdr_keys::{KeyBackendConfig, OnlineKeySet, open_existing_key_port};
use grdr_model::{CodedError, KeyPurpose, SigningKeypairExt as _, TrustedKeyInfo};
use grdr_ports::KeyError;
use grdr_proto::common::ErrorClass;
use grdr_schema::limits::ServerKeysLimits;
use grdr_server_config::identity::{adopt_or_create_deployment_id, read_deployment_id};
use grdr_server_config::state_layout::{DEPLOYMENT_KEYS_FILE, ROOT_KEY_FILE};
use grdr_update::{TufRole, tuf_role_name};
use tracing::{info, warn};

use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};
use crate::fleet_reply::load_or_create_deployment_id;
use crate::store::AppState;

const MISSING_FLEET_KEY_MESSAGE: &str =
    "No online deployment keys are placed, so device enrolment and check-in replies are refused.";
const PUBLIC_FLEET_KEY_MESSAGE: &str =
    "This server is not ready to accept device enrolment or check-in requests.";
const PUBLIC_FLEET_KEY_FIX: &str =
    "Ask your server administrator to complete deployment key setup and try again.";

/// Where the fleet key comes from.
#[derive(Clone)]
pub(crate) enum FleetKey {
    /// No online key set is placed; device enrolment and check-in replies are refused.
    Unplaced,
    /// The `fleet` key of the placed online key set.
    Placed(Box<SigningKeypair>),
}

pub(crate) fn missing_fleet_key() -> CodedError {
    KeyError::invalid(
        MISSING_FLEET_KEY_MESSAGE,
        "Run `grdr server init` or `grdr server keys init --ceremony --phase place`, then restart the server.",
    )
    .error
}

pub(crate) fn is_missing_fleet_key(err: &CodedError) -> bool {
    err.code == grdr_ports::CODE_KEYS_CONFIG && err.message == MISSING_FLEET_KEY_MESSAGE
}

pub(crate) fn public_fleet_key_error(code: ConnectCode) -> ApiError {
    ApiError::new(ApiErrorInner {
        code,
        grdr_code: grdr_ports::CODE_KEYS_CONFIG.into(),
        reason: "FLEET_KEY_MISSING".into(),
        class: ErrorClass::Internal,
        message: PUBLIC_FLEET_KEY_MESSAGE.into(),
        fix: PUBLIC_FLEET_KEY_FIX.into(),
        metadata: BTreeMap::new(),
    })
}

impl FleetKey {
    /// Opens the placed key set in `identity_dir` through the `local` Keys back end the server
    /// supports, and returns it with the deployment id it belongs to. A set that is present but
    /// does not open refuses the start: the server never falls back to its own key over a
    /// broken set.
    pub(crate) fn load(
        identity_dir: Option<&Path>,
        local_key: &SigningKeypair,
        limits: &ServerKeysLimits,
    ) -> Result<(Self, String), CodedError> {
        let max_id = limits.max_deployment_id_bytes;
        let Some(dir) = identity_dir else {
            return Ok((Self::Unplaced, load_or_create_deployment_id(None, max_id)?));
        };
        let max_set = checked_key_set_limit(u128::from(limits.max_deployment_key_set_bytes))?;
        let Some(set) =
            OnlineKeySet::read(&dir.join(DEPLOYMENT_KEYS_FILE), max_set).map_err(|e| e.error)?
        else {
            let id = load_or_create_deployment_id(Some(dir), max_id)?;
            return Ok((Self::Unplaced, id));
        };
        if let Some(existing) = read_deployment_id(dir, max_id)? {
            check_deployment_id_matches(dir, &set.deployment_id, &existing)?;
        }
        let port = open_existing_key_port(
            &KeyBackendConfig::default(),
            &dir.join(ROOT_KEY_FILE),
            limits,
        )
        .map_err(|e| e.error)?;
        let role = tuf_role_name(TufRole::Fleet).map_err(|e| {
            KeyError::invalid(
                e.to_string(),
                "Use a build whose update roles name a fleet key.",
            )
            .error
        })?;
        let key = set.open_role(port.as_ref(), &role).map_err(|e| e.error)?;
        if key.key_id() == local_key.key_id() {
            return Err(KeyError::integrity(
                format!(
                    "The placed fleet key `{}` matches the server signing key in `{}`.",
                    key.key_id(),
                    dir.display()
                ),
                "Replace the server signing key or place a separate fleet key.",
            )
            .error);
        }
        // Adopt the id only after open_role authenticates the set against root.key.
        let deployment_id = adopt_or_create_deployment_id(dir, &set.deployment_id, max_id)?;
        check_deployment_id_matches(dir, &set.deployment_id, &deployment_id)?;
        Ok((Self::Placed(Box::new(key)), deployment_id))
    }

    /// The key that signs what a device checks against its pinned fleet key.
    pub(crate) fn signer(&self) -> Result<&SigningKeypair, CodedError> {
        match self {
            Self::Unplaced => Err(missing_fleet_key()),
            Self::Placed(fleet) => Ok(fleet.as_ref()),
        }
    }

    /// The keys an enrolling device pins, the fleet key first. A placed fleet key certifies
    /// the server's own key for what that key signs (packs, grants and receipts) and no
    /// more, so only the fleet key can open check-in replies. With no set placed, the server's
    /// own key never carries `checkin-reply`.
    pub(crate) fn pinned_keys(&self, local: &SigningKeypair) -> Vec<TrustedKeyInfo> {
        let delegable = KeyPurpose::fleet_delegable();
        let content = KeyPurpose::fleet_delegated_content();
        let local_info = local.public_info_for(&content);
        match self {
            Self::Unplaced => vec![local_info],
            Self::Placed(fleet) => vec![fleet.public_info_for(&delegable), local_info],
        }
    }
}

impl AppState {
    pub(crate) fn fleet_signer(&self) -> Result<&SigningKeypair, CodedError> {
        self.fleet_key.signer()
    }

    /// Logs what an operator pins on a machine, or warns when no online key set is placed.
    pub(crate) fn announce_fleet_trust(&self) {
        if matches!(*self.fleet_key, FleetKey::Unplaced) {
            warn!(
                code = %grdr_ports::CODE_KEYS_CONFIG,
                "No online deployment keys are placed; device enrolment and check-in replies are refused. Run `grdr server init` or `grdr server keys init --ceremony --phase place`, then restart the server"
            );
            return;
        }
        for key in self.trusted_keys() {
            info!(
                deployment_id = %self.fleet_replies.deployment_id(),
                key_id = %key.key_id,
                key_fingerprint = %grdr_wire::enrolment_file::key_fingerprint(&key.public_key_b64).unwrap_or_default(),
                pinned_key = %key.pinned_spec(),
                "Fleet trust anchor: enrol an endpoint with --deployment-id and every --pinned-key listed"
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn with_placed_fleet_key(mut self) -> Self {
        let dir = std::env::temp_dir().join(format!("grdr-test-fleet-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("create temp fleet key dir");
        let set = place_online_keys(&dir, self.fleet_replies.deployment_id());
        let (fleet_key, deployment_id) =
            FleetKey::load(Some(&dir), &self.signing_key, &self.limits.server.keys)
                .expect("load placed test fleet key");
        let _ = std::fs::remove_dir_all(&dir);
        debug_assert_eq!(deployment_id, set.deployment_id);
        self.fleet_key = std::sync::Arc::new(fleet_key);
        self
    }
}

#[cfg(feature = "demo-seed")]
pub(crate) fn ensure_demo_online_keys(
    dir: &Path,
    limits: &ServerKeysLimits,
) -> Result<(), CodedError> {
    let keys_path = dir.join(DEPLOYMENT_KEYS_FILE);
    match std::fs::symlink_metadata(&keys_path) {
        Ok(_) => return Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(KeyError::invalid(
                format!("Cannot inspect `{}`: {err}", keys_path.display()),
                "Check directory permissions for the server data directory.",
            )
            .error);
        }
    }
    let id = match read_deployment_id(dir, limits.max_deployment_id_bytes)? {
        Some(existing) => existing,
        None => grdr_server_config::identity::new_deployment_id()?,
    };
    let roles = online_role_names()?;
    let _ = place_online_keys_in_dir(dir, &id, &roles, limits, false)?;
    Ok(())
}

#[cfg(any(test, feature = "demo-seed"))]
fn online_role_names() -> Result<Vec<String>, CodedError> {
    grdr_update::DEPLOYMENT_ONLINE_ROLES
        .iter()
        .map(|role| {
            tuf_role_name(*role).map_err(|e| {
                KeyError::invalid(
                    e.to_string(),
                    "Use a build whose update roles name valid online keys.",
                )
                .error
            })
        })
        .collect()
}

#[cfg(any(test, feature = "demo-seed"))]
fn place_online_keys_in_dir(
    dir: &Path,
    deployment_id: &str,
    roles: &[String],
    limits: &ServerKeysLimits,
    overwrite: bool,
) -> Result<OnlineKeySet, CodedError> {
    std::fs::create_dir_all(dir).map_err(|e| {
        KeyError::invalid(
            format!("Cannot create `{}`: {e}", dir.display()),
            "Check directory permissions for the server data directory.",
        )
        .error
    })?;
    let port = grdr_keys::open_key_port(
        &KeyBackendConfig::default(),
        &dir.join(ROOT_KEY_FILE),
        limits,
    )
    .map_err(|e| e.error)?;
    let names: Vec<&str> = roles.iter().map(String::as_str).collect();
    let set = OnlineKeySet::place(port.as_ref(), deployment_id, &names, jiff::Timestamp::now())
        .map_err(|e| e.error)?;
    let bytes = serde_json::to_vec(&set).map_err(|e| {
        KeyError::invalid(
            format!("Cannot encode online keys: {e}"),
            "Check server key configuration and retry.",
        )
        .error
    })?;
    let path = dir.join(DEPLOYMENT_KEYS_FILE);
    let write_res = if overwrite {
        grdr_crypto::write_private_key_bytes(&path, &bytes, grdr_crypto::KeyFileScope::User, true)
            .map(|()| true)
    } else {
        grdr_crypto::write_private_key_bytes_no_clobber(
            &path,
            &bytes,
            grdr_crypto::KeyFileScope::User,
        )
    };
    write_res.map_err(|e| {
        KeyError::invalid(
            format!("Cannot write `{}`: {e}", path.display()),
            "Check directory permissions for the server data directory.",
        )
        .error
    })?;
    Ok(set)
}

#[cfg(test)]
pub(crate) fn ensure_online_keys(dir: &Path) {
    if dir.join(DEPLOYMENT_KEYS_FILE).exists() {
        return;
    }
    let limits = grdr_schema::limits::load_embedded_limits()
        .expect("limits")
        .server
        .keys;
    let id = read_deployment_id(dir, limits.max_deployment_id_bytes)
        .expect("read deployment id")
        .unwrap_or_else(|| grdr_server_config::identity::new_deployment_id().expect("new id"));
    place_online_keys(dir, &id);
}

#[cfg(test)]
pub(crate) fn place_online_keys(dir: &Path, deployment_id: &str) -> OnlineKeySet {
    let roles = online_role_names().expect("role names");
    place_online_keys_with_roles(dir, deployment_id, &roles)
}

#[cfg(test)]
pub(crate) fn place_online_keys_with_roles(
    dir: &Path,
    deployment_id: &str,
    roles: &[String],
) -> OnlineKeySet {
    let limits = grdr_schema::limits::load_embedded_limits()
        .expect("limits")
        .server
        .keys;
    place_online_keys_in_dir(dir, deployment_id, roles, &limits, true).expect("place online keys")
}

pub(crate) fn checked_key_set_limit(limit: u128) -> Result<usize, CodedError> {
    usize::try_from(limit).map_err(|_| {
        KeyError::invalid(
            "The deployment key set size limit does not fit on this platform.",
            "Lower server.keys.max_deployment_key_set_bytes to a value this platform can address.",
        )
        .error
    })
}

fn check_deployment_id_matches(
    dir: &Path,
    set_id: &str,
    server_id: &str,
) -> Result<(), CodedError> {
    if server_id != set_id {
        return Err(KeyError::integrity(
            format!(
                "The online keys in `{}` are for deployment `{set_id}`, but this server is deployment `{server_id}`.",
                dir.display(),
            ),
            "Restore the deployment key file or the deployment id this server placed.",
        )
        .error);
    }
    Ok(())
}
