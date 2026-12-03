// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::{SigningKeypair, sha256_hex};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::IntegrationError;

const MAX_PLUGIN_CREDENTIAL_TTL_SECS: i64 = 900;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcilerObject {
    pub object_id: String,
    pub managed_by: String,
    pub content_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcilePlan {
    pub create_ids: Vec<String>,
    pub update_ids: Vec<String>,
    pub delete_ids: Vec<String>,
    pub untouched_external_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginCredentialKind {
    OAuthAccessToken,
    AwsStsSession,
    KafkaSaslOAuthBearer,
    EntraToken,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRegistration {
    pub plugin_id: String,
    pub unix_socket_path: String,
    pub binary_sha256: String,
    pub signing_identity: String,
    pub credential_kind: PluginCredentialKind,
    pub allowed_egress_hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintedShortLivedCredential {
    pub kind: PluginCredentialKind,
    pub bearer_token: String,
    pub expires_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighWaterCursor {
    pub stream: String,
    pub record_id: String,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableIntegrationMember {
    pub instance_id: String,
    pub integration_ref: String,
    pub secret_ref_names: Vec<String>,
    pub capture_ceiling: String,
    pub cursors: Vec<HighWaterCursor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantIntegrationBundle {
    pub organisation_id: String,
    pub exported_at: Timestamp,
    pub members: Vec<PortableIntegrationMember>,
}

#[derive(Serialize)]
struct PluginCredentialClaim<'a> {
    plugin_id: &'a str,
    binary_sha256: &'a str,
    signing_identity: &'a str,
    credential_kind: PluginCredentialKind,
    expires_at_secs: i64,
    root_secret_digest: &'a str,
}

#[must_use]
pub fn plan_siem_reconcile(
    brand_namespace: &str,
    desired: &[ReconcilerObject],
    existing: &[ReconcilerObject],
) -> ReconcilePlan {
    let desired_map: BTreeMap<&str, &ReconcilerObject> =
        desired.iter().map(|o| (o.object_id.as_str(), o)).collect();
    let existing_map: BTreeMap<&str, &ReconcilerObject> =
        existing.iter().map(|o| (o.object_id.as_str(), o)).collect();
    let (mut create_ids, mut update_ids, mut delete_ids, mut untouched_external_ids) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());

    for (id, want) in &desired_map {
        match existing_map.get(id) {
            None => create_ids.push((*id).to_owned()),
            Some(have) if have.content_digest != want.content_digest => {
                update_ids.push((*id).to_owned())
            }
            Some(_) => {}
        }
    }
    for (id, have) in &existing_map {
        if have.managed_by != brand_namespace {
            untouched_external_ids.push((*id).to_owned());
        } else if !desired_map.contains_key(id) {
            delete_ids.push((*id).to_owned());
        }
    }
    ReconcilePlan {
        create_ids,
        update_ids,
        delete_ids,
        untouched_external_ids,
    }
}

pub fn mint_short_lived_plugin_credential(
    reg: &PluginRegistration,
    root_secret: &str,
    signing_key: &SigningKeypair,
    ttl_secs: i64,
    now: Timestamp,
) -> Result<MintedShortLivedCredential, IntegrationError> {
    let digest_ok =
        reg.binary_sha256.len() == 64 && reg.binary_sha256.bytes().all(|b| b.is_ascii_hexdigit());
    if !digest_ok || reg.signing_identity.trim().is_empty() {
        return Err(IntegrationError::InvalidManifest(
            "plugin must pin hex SHA-256 and signing identity".into(),
        ));
    }
    if root_secret.trim().is_empty() {
        return Err(IntegrationError::InvalidGrcInput(
            "host root secret missing".into(),
        ));
    }
    let expires_at = now
        .checked_add(jiff::Span::new().seconds(ttl_secs.clamp(60, MAX_PLUGIN_CREDENTIAL_TTL_SECS)))
        .map_err(|e| IntegrationError::OutboxState(format!("timestamp overflow: {e}")))?;
    let root_digest = Zeroizing::new(sha256_hex(root_secret.as_bytes()));
    let claim = PluginCredentialClaim {
        plugin_id: &reg.plugin_id,
        binary_sha256: &reg.binary_sha256,
        signing_identity: &reg.signing_identity,
        credential_kind: reg.credential_kind,
        expires_at_secs: expires_at.as_second(),
        root_secret_digest: &root_digest,
    };
    let claim_bytes = serde_json::to_vec(&claim)
        .map_err(|e| IntegrationError::MalformedPayload(e.to_string()))?;
    let sig = signing_key.sign_bytes("plugin_cred", &claim_bytes);
    Ok(MintedShortLivedCredential {
        kind: reg.credential_kind,
        bearer_token: format!("grdr_ephem_{sig}"),
        expires_at,
    })
}

pub fn verify_bundle_secret_free(
    bundle: &TenantIntegrationBundle,
    secret_markers: &[String],
) -> Result<(), IntegrationError> {
    let json_text = Zeroizing::new(
        serde_json::to_string(bundle)
            .map_err(|e| IntegrationError::MalformedPayload(e.to_string()))?,
    );
    for marker in secret_markers {
        if !marker.is_empty() && json_text.contains(marker.as_str()) {
            return Err(IntegrationError::ForbiddenScope(
                "portability bundle contains forbidden secret material".into(),
            ));
        }
    }
    Ok(())
}

#[must_use]
pub fn filter_post_import_replay<'a>(
    records: &'a [(String, String, u64)],
    cursors: &[HighWaterCursor],
) -> Vec<&'a (String, String, u64)> {
    records
        .iter()
        .filter(|(stream, rec_id, rev)| {
            !cursors
                .iter()
                .any(|c| c.stream == *stream && c.record_id == *rec_id && *rev <= c.revision)
        })
        .collect()
}
