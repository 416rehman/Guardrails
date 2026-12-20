// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The key devices pin as the deployment's fleet key (`D-22`, `D-35`, design 22 section 4.4). It
//! is the `fleet` key of the online key set the deployment placed, which the Keys back end
//! seals and the deployment root certifies. Until a set is placed the server's own
//! `signing.key` stands in, so a server started by `grdr server init` still enrols devices.

use std::path::Path;

use grdr_crypto::SigningKeypair;
use grdr_keys::{KeyBackendConfig, OnlineKeySet, open_existing_key_port};
use grdr_model::{CodedError, KeyPurpose, SigningKeypairExt as _, TrustedKeyInfo};
use grdr_ports::KeyError;
use grdr_schema::limits::ServerKeysLimits;
use grdr_server_config::identity::{adopt_or_create_deployment_id, read_deployment_id};
use grdr_server_config::state_layout::{DEPLOYMENT_KEYS_FILE, ROOT_KEY_FILE};
use grdr_update::{TufRole, tuf_role_name};
use tracing::{info, warn};

use crate::fleet_reply::load_or_create_deployment_id;
use crate::store::AppState;

/// Where the fleet key comes from.
#[derive(Clone)]
pub(crate) enum FleetKey {
    /// No online key set is placed: the server's own signing key is the fleet key.
    ServerLocal,
    /// The `fleet` key of the placed online key set.
    Placed(Box<SigningKeypair>),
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
            return Ok((
                Self::ServerLocal,
                load_or_create_deployment_id(None, max_id)?,
            ));
        };
        let max_set = checked_key_set_limit(u128::from(limits.max_deployment_key_set_bytes))?;
        let Some(set) =
            OnlineKeySet::read(&dir.join(DEPLOYMENT_KEYS_FILE), max_set).map_err(|e| e.error)?
        else {
            let id = load_or_create_deployment_id(Some(dir), max_id)?;
            return Ok((Self::ServerLocal, id));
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
    pub(crate) fn signer<'a>(&'a self, local: &'a SigningKeypair) -> &'a SigningKeypair {
        match self {
            Self::ServerLocal => local,
            Self::Placed(fleet) => fleet.as_ref(),
        }
    }

    /// The keys an enrolling device pins, the fleet key first. A placed fleet key certifies
    /// the server's own key for what that key signs (packs, grants and receipts) and no
    /// more, so only the fleet key can open check-in replies.
    pub(crate) fn pinned_keys(&self, local: &SigningKeypair) -> Vec<TrustedKeyInfo> {
        let delegable = KeyPurpose::fleet_delegable();
        match self {
            Self::ServerLocal => vec![local.public_info_for(&delegable)],
            Self::Placed(fleet) => {
                let content: Vec<KeyPurpose> = delegable
                    .iter()
                    .copied()
                    .filter(|purpose| *purpose != KeyPurpose::CheckinReply)
                    .collect();
                vec![
                    fleet.public_info_for(&delegable),
                    local.public_info_for(&content),
                ]
            }
        }
    }
}

impl AppState {
    pub(crate) fn fleet_signer(&self) -> &SigningKeypair {
        self.fleet_key.signer(&self.signing_key)
    }

    /// Logs what an operator pins on a machine, and says when the fleet key is not yet the
    /// placed one.
    pub(crate) fn announce_fleet_trust(&self) {
        if matches!(*self.fleet_key, FleetKey::ServerLocal) {
            warn!(
                "No online deployment keys are placed: the server signing key stands in as the fleet key. Run `grdr server keys init --ceremony --phase place` to certify one"
            );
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
