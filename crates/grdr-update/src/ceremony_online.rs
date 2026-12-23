// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Online deployment keys certified by the deployment root (design 22 section 6.2). The server
//! places the fleet key and the deployment `targets`, snapshot and timestamp keys in its Keys
//! back end and exports only their public halves; the root ceremony then names each one as the
//! sole key of its role, so the offline custodians sign the root and nothing that changes daily.

use std::collections::BTreeSet;

use grdr_crypto::public_key_id_b64;
use grdr_model::TrustedKeyInfo;
use serde::{Deserialize, Serialize};

use crate::UpdateError;
use crate::ceremony::CeremonyParticipant;
use crate::ceremony_custody::KeyCustody;
use crate::ceremony_phases::{CeremonyContribution, RootDraft};
use crate::tuf_types::{
    RootKeyRole, SignatureAlgorithm, TufRole, TufRootKind, decode_ed25519_pubkey,
};

/// The deployment roles whose keys live online in the Keys back end, one key each.
pub const DEPLOYMENT_ONLINE_ROLES: [TufRole; 4] = [
    TufRole::Targets,
    TufRole::Snapshot,
    TufRole::Timestamp,
    TufRole::Fleet,
];

/// The public half of one online deployment key, as the server exports it for the ceremony.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnlineKeyContribution {
    pub ceremony_id: String,
    pub deployment_id: String,
    pub role: TufRole,
    /// The Keys back end that holds the private half, such as `local` or `openbao_transit`.
    pub custody: KeyCustody,
    pub key_id: String,
    pub public_key_b64: String,
    pub algorithm: SignatureAlgorithm,
}

/// The name a role is written with in metadata and on the command line.
pub fn tuf_role_name(role: TufRole) -> Result<String, UpdateError> {
    match serde_json::to_value(role) {
        Ok(serde_json::Value::String(name)) => Ok(name),
        _ => Err(UpdateError::MalformedMetadata(format!(
            "role {role:?} has no name"
        ))),
    }
}

/// Checks that `online` names one well-formed key per online role, for this ceremony and one
/// deployment, sharing no key with the custodians; returns them in role order.
pub(crate) fn check_online_keys(
    ceremony_id: &str,
    custodians: &[CeremonyContribution],
    online: &[OnlineKeyContribution],
) -> Result<Vec<OnlineKeyContribution>, UpdateError> {
    let mut seen_ids: BTreeSet<String> = custodians.iter().map(|c| c.key_id.clone()).collect();
    let mut seen_keys: BTreeSet<[u8; 32]> = custodians
        .iter()
        .map(|c| decode_ed25519_pubkey(&c.public_key_b64))
        .collect::<Result<_, _>>()?;
    let deployment_ids: BTreeSet<&str> = online.iter().map(|k| k.deployment_id.as_str()).collect();
    if deployment_ids.len() > 1 {
        return Err(UpdateError::MixAndMatchDetected(
            "online keys belong to more than one deployment".into(),
        ));
    }
    let mut ordered = Vec::with_capacity(DEPLOYMENT_ONLINE_ROLES.len());
    for role in DEPLOYMENT_ONLINE_ROLES {
        let mut matching = online.iter().filter(|k| k.role == role);
        let (Some(key), None) = (matching.next(), matching.next()) else {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "online keys must name exactly one {} key",
                tuf_role_name(role)?
            )));
        };
        check_online_key(ceremony_id, key)?;
        if !seen_ids.insert(key.key_id.clone())
            || !seen_keys.insert(decode_ed25519_pubkey(&key.public_key_b64)?)
        {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "online key `{}` is reused by another role or custodian",
                key.key_id
            )));
        }
        ordered.push(key.clone());
    }
    if online.len() != ordered.len() {
        return Err(UpdateError::UnauthorizedRoot(
            "online keys may only name the targets, snapshot, timestamp and fleet roles".into(),
        ));
    }
    Ok(ordered)
}

/// Gives each online role its one key and records the keys in the draft root.
pub(crate) fn certify_online_keys(draft: &mut RootDraft, online: Vec<OnlineKeyContribution>) {
    for key in &online {
        draft.root.keys.insert(
            key.key_id.clone(),
            TrustedKeyInfo {
                key_id: key.key_id.clone(),
                public_key_b64: key.public_key_b64.clone(),
                purposes: Vec::new(),
            },
        );
        draft.root.roles.insert(
            key.role,
            RootKeyRole {
                key_ids: vec![key.key_id.clone()],
                threshold: 1,
            },
        );
    }
    draft.online_keys = online;
}

/// Checks that `draft.online_keys` matches `draft.root` and the ceremony rules before
/// writing the transcript.
pub(crate) fn verify_draft_online_keys(draft: &RootDraft) -> Result<(), UpdateError> {
    match draft.root.root_kind {
        TufRootKind::Project => {
            if !draft.online_keys.is_empty() {
                return Err(UpdateError::UnauthorizedRoot(
                    "project root draft cannot certify online keys".into(),
                ));
            }
            Ok(())
        }
        TufRootKind::Deployment => {
            if draft.online_keys.is_empty() {
                return Ok(());
            }
            let expected =
                check_online_keys(&draft.ceremony_id, &draft.contributions, &draft.online_keys)?;
            if draft.online_keys != expected {
                return Err(UpdateError::MixAndMatchDetected(
                    "draft online keys do not match canonical role order".into(),
                ));
            }
            let root_role = draft.root.roles.get(&TufRole::Root);
            for key in &expected {
                if root_role.is_some_and(|r| r.key_ids.iter().any(|id| id == &key.key_id)) {
                    return Err(UpdateError::UnauthorizedRoot(format!(
                        "online key `{}` cannot hold TufRole::Root",
                        key.key_id
                    )));
                }
                let Some(root_key) = draft.root.keys.get(&key.key_id) else {
                    return Err(UpdateError::MixAndMatchDetected(format!(
                        "online key `{}` missing from draft root keys",
                        key.key_id
                    )));
                };
                if root_key.key_id != key.key_id
                    || decode_ed25519_pubkey(&root_key.public_key_b64)?
                        != decode_ed25519_pubkey(&key.public_key_b64)?
                {
                    return Err(UpdateError::MixAndMatchDetected(format!(
                        "online key `{}` diverges from draft root key",
                        key.key_id
                    )));
                }
                let Some(role) = draft.root.roles.get(&key.role) else {
                    return Err(UpdateError::MixAndMatchDetected(format!(
                        "online role `{}` missing from draft root roles",
                        tuf_role_name(key.role)?
                    )));
                };
                if role.threshold != 1 || role.key_ids != [key.key_id.clone()] {
                    return Err(UpdateError::MixAndMatchDetected(format!(
                        "draft root role `{}` diverges from certified online key",
                        tuf_role_name(key.role)?
                    )));
                }
            }
            Ok(())
        }
    }
}

/// Transcript entries for the online keys: certified by the root, never signing it.
pub(crate) fn online_participants(
    draft: &RootDraft,
) -> Result<Vec<CeremonyParticipant>, UpdateError> {
    draft
        .online_keys
        .iter()
        .map(|k| {
            let role = tuf_role_name(k.role)?;
            Ok(CeremonyParticipant {
                participant_id: format!("{role}@{}", k.custody),
                role,
                environment: k.custody.to_string(),
                custody: k.custody,
                key_id: k.key_id.clone(),
                public_key_b64: k.public_key_b64.clone(),
                algorithm: k.algorithm,
                signed_root: false,
            })
        })
        .collect()
}

fn check_online_key(ceremony_id: &str, key: &OnlineKeyContribution) -> Result<(), UpdateError> {
    if key.ceremony_id != ceremony_id.trim() {
        return Err(UpdateError::MixAndMatchDetected(
            "online key belongs to a different ceremony".into(),
        ));
    }
    crate::tuf_types::validate_deployment_id(&key.deployment_id)?;
    if key.custody == KeyCustody::File {
        return Err(UpdateError::MalformedMetadata(
            "online keys are held by a Keys back end, not a key file".into(),
        ));
    }
    if key.algorithm != SignatureAlgorithm::Ed25519 {
        return Err(UpdateError::InvalidSignature(format!(
            "unsupported online key algorithm {:?}",
            key.algorithm
        )));
    }
    let derived = public_key_id_b64(&key.public_key_b64)
        .map_err(|e| UpdateError::InvalidSignature(format!("online key: {e}")))?;
    if derived != key.key_id {
        return Err(UpdateError::MixAndMatchDetected(format!(
            "online key id `{}` does not name its public key",
            key.key_id
        )));
    }
    Ok(())
}
