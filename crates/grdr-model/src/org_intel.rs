// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::{SigningKeypair, sha256_hex, verify_bytes};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::api::TrustedKeyInfo;
use crate::domain::Mode;
use crate::error::{CODE_INVALID_INPUT, CodedError};
use crate::key_purpose::{KeyPurpose, keys_for};

pub const ORG_INTEL_KIND: &str = "org-intel";
pub const ORG_INTEL_SIGNATURE_DOMAIN: &str = "grdr.org-intel-pack.v1";
pub const MAX_ORG_INTEL_ID_LEN: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrgIntelSignerRole {
    Deployment,
    Organisation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrgIntelWatermarkState {
    Active,
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgIntelWatermark {
    pub version: u64,
    pub signer_role: OrgIntelSignerRole,
    pub content_digest: String,
    pub state: OrgIntelWatermarkState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOrgIntelPack {
    pub kind: String,
    pub id: String,
    pub version: u64,
    pub expires_at: Timestamp,
    pub mode: Mode,
    pub signer_role: OrgIntelSignerRole,
    pub key_id: String,
    pub signature: String,
    pub pack: String,
}

#[derive(Debug, Clone, Copy)]
pub struct OrgIntelPackDraft<'a> {
    pub id: &'a str,
    pub version: u64,
    pub expires_at: Timestamp,
    pub mode: Mode,
    pub signer_role: OrgIntelSignerRole,
    pub pack: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OrgIntelVerifyError {
    #[error("not a valid signed org-intel envelope")]
    InvalidEnvelope,
    #[error("invalid org-intel pack identifier")]
    InvalidId,
    #[error("org-intel pack version must be at least 1")]
    InvalidVersion,
    #[error("org-intel pack mode must be watch, ask, or block")]
    InvalidMode,
    #[error("declared mode {declared:?} exceeds {role:?} signer ceiling {max_allowed:?}")]
    ModeExceedsRoleAuthority {
        declared: Mode,
        role: OrgIntelSignerRole,
        max_allowed: Mode,
    },
    #[error("signed org-intel pack has expired")]
    Expired,
    #[error("missing org-intel key_id or signature")]
    MissingSignatureMaterial,
    #[error("no trusted key holds authority for org-intel role {role:?}")]
    UntrustedSignerOrRole { role: OrgIntelSignerRole },
    #[error("org-intel Ed25519 signature verification failed")]
    InvalidSignature,
    #[error("org-intel pack `{id}` version {version} is below accepted watermark {min_version}")]
    Rollback {
        id: String,
        version: u64,
        min_version: u64,
    },
    #[error(
        "org-intel pack `{id}` version {version} conflicts with different content at the same version"
    )]
    ContentEquivocation { id: String, version: u64 },
    #[error("org-intel pack `{id}` version {version} was deleted")]
    DeletedVersion { id: String, version: u64 },
    #[error("deployment key cannot replace organisation-owned org-intel pack `{id}`")]
    RoleDowngrade { id: String },
}

impl OrgIntelSignerRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deployment => "deployment",
            Self::Organisation => "organisation",
        }
    }

    #[must_use]
    pub const fn max_mode(self) -> Mode {
        match self {
            Self::Deployment => Mode::Ask,
            Self::Organisation => Mode::Block,
        }
    }

    #[must_use]
    pub const fn required_purpose(self) -> KeyPurpose {
        match self {
            Self::Deployment => KeyPurpose::OrgIntel,
            Self::Organisation => KeyPurpose::OrgIntelOrganisation,
        }
    }

    #[must_use]
    pub const fn domain_tag(self) -> u8 {
        match self {
            Self::Deployment => 1,
            Self::Organisation => 2,
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "deployment" => Some(Self::Deployment),
            "organisation" => Some(Self::Organisation),
            _ => None,
        }
    }
}

impl OrgIntelWatermark {
    #[must_use]
    pub fn active(pack: &SignedOrgIntelPack) -> Self {
        Self {
            version: pack.version,
            signer_role: pack.signer_role,
            content_digest: pack.content_digest(),
            state: OrgIntelWatermarkState::Active,
        }
    }

    #[must_use]
    pub fn deleted_from_pack(pack: &SignedOrgIntelPack) -> Self {
        Self {
            version: pack.version,
            signer_role: pack.signer_role,
            content_digest: pack.content_digest(),
            state: OrgIntelWatermarkState::Deleted,
        }
    }

    #[must_use]
    pub fn into_deleted(mut self) -> Self {
        self.state = OrgIntelWatermarkState::Deleted;
        self
    }
}

impl SignedOrgIntelPack {
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        build_signing_payload(
            &self.kind,
            &self.id,
            self.version,
            self.expires_at,
            self.mode,
            self.signer_role,
            &self.key_id,
            &self.pack,
        )
    }

    #[must_use]
    pub fn content_digest(&self) -> String {
        sha256_hex(&self.signing_payload())
    }
}

pub fn parse_signed_org_intel_pack_json(
    raw: &str,
) -> Result<SignedOrgIntelPack, OrgIntelVerifyError> {
    serde_json::from_str(raw).map_err(|_| OrgIntelVerifyError::InvalidEnvelope)
}

pub fn validate_org_intel_id(id: &str) -> Result<(), OrgIntelVerifyError> {
    if id.is_empty() || id.len() > MAX_ORG_INTEL_ID_LEN || id.contains("..") {
        return Err(OrgIntelVerifyError::InvalidId);
    }
    let mut bytes = id.bytes();
    let Some(first) = bytes.next() else {
        return Err(OrgIntelVerifyError::InvalidId);
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(OrgIntelVerifyError::InvalidId);
    }
    if bytes
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        Ok(())
    } else {
        Err(OrgIntelVerifyError::InvalidId)
    }
}

pub fn validate_org_intel_mode_and_role(
    mode: Mode,
    role: OrgIntelSignerRole,
) -> Result<(), OrgIntelVerifyError> {
    if !matches!(mode, Mode::Watch | Mode::Ask | Mode::Block) {
        return Err(OrgIntelVerifyError::InvalidMode);
    }
    let max_allowed = role.max_mode();
    if mode > max_allowed {
        return Err(OrgIntelVerifyError::ModeExceedsRoleAuthority {
            declared: mode,
            role,
            max_allowed,
        });
    }
    Ok(())
}

pub fn sign_org_intel_pack(
    key: &SigningKeypair,
    draft: OrgIntelPackDraft<'_>,
) -> Result<SignedOrgIntelPack, CodedError> {
    validate_org_intel_id(draft.id)
        .and_then(|()| {
            if draft.version == 0 {
                return Err(OrgIntelVerifyError::InvalidVersion);
            }
            validate_org_intel_mode_and_role(draft.mode, draft.signer_role)
        })
        .map_err(|err| {
            CodedError::new(
                CODE_INVALID_INPUT,
                err.to_string(),
                "Provide a valid org-intel pack id, positive version, non-expired timestamp, and authorized mode.",
            )
        })?;
    let key_id = key.key_id().to_owned();
    let payload = build_signing_payload(
        ORG_INTEL_KIND,
        draft.id,
        draft.version,
        draft.expires_at,
        draft.mode,
        draft.signer_role,
        &key_id,
        draft.pack,
    );
    let signature = key.sign_bytes(ORG_INTEL_SIGNATURE_DOMAIN, &payload);
    Ok(SignedOrgIntelPack {
        kind: ORG_INTEL_KIND.to_owned(),
        id: draft.id.to_owned(),
        version: draft.version,
        expires_at: draft.expires_at,
        mode: draft.mode,
        signer_role: draft.signer_role,
        key_id,
        signature,
        pack: draft.pack.to_owned(),
    })
}

pub fn verify_org_intel_pack_signature(
    pack: &SignedOrgIntelPack,
    trusted_keys: &[TrustedKeyInfo],
) -> Result<(), OrgIntelVerifyError> {
    if pack.kind != ORG_INTEL_KIND {
        return Err(OrgIntelVerifyError::InvalidEnvelope);
    }
    validate_org_intel_id(&pack.id)?;
    if pack.version == 0 {
        return Err(OrgIntelVerifyError::InvalidVersion);
    }
    validate_org_intel_mode_and_role(pack.mode, pack.signer_role)?;
    if pack.key_id.trim().is_empty() || pack.signature.trim().is_empty() {
        return Err(OrgIntelVerifyError::MissingSignatureMaterial);
    }
    let authorized = keys_for(trusted_keys, pack.signer_role.required_purpose());
    let Some(trusted) = authorized.iter().find(|k| k.key_id == pack.key_id) else {
        return Err(OrgIntelVerifyError::UntrustedSignerOrRole {
            role: pack.signer_role,
        });
    };
    let payload = pack.signing_payload();
    verify_bytes(
        &trusted.public_key_b64,
        ORG_INTEL_SIGNATURE_DOMAIN,
        &payload,
        &pack.signature,
    )
    .map_err(|_| OrgIntelVerifyError::InvalidSignature)
}

pub fn verify_org_intel_pack(
    pack: &SignedOrgIntelPack,
    trusted_keys: &[TrustedKeyInfo],
    now: Timestamp,
) -> Result<(), OrgIntelVerifyError> {
    verify_org_intel_pack_signature(pack, trusted_keys)?;
    if now >= pack.expires_at {
        return Err(OrgIntelVerifyError::Expired);
    }
    Ok(())
}

pub fn check_org_intel_watermark(
    pack: &SignedOrgIntelPack,
    watermarks: &BTreeMap<String, OrgIntelWatermark>,
) -> Result<(), OrgIntelVerifyError> {
    validate_org_intel_id(&pack.id)?;
    let Some(existing) = watermarks.get(&pack.id) else {
        return Ok(());
    };
    if existing.signer_role == OrgIntelSignerRole::Organisation
        && pack.signer_role == OrgIntelSignerRole::Deployment
    {
        return Err(OrgIntelVerifyError::RoleDowngrade {
            id: pack.id.clone(),
        });
    }
    if pack.version < existing.version {
        return Err(OrgIntelVerifyError::Rollback {
            id: pack.id.clone(),
            version: pack.version,
            min_version: existing.version,
        });
    }
    if pack.version == existing.version {
        if existing.state == OrgIntelWatermarkState::Deleted {
            return Err(OrgIntelVerifyError::DeletedVersion {
                id: pack.id.clone(),
                version: pack.version,
            });
        }
        if pack.content_digest() != existing.content_digest {
            return Err(OrgIntelVerifyError::ContentEquivocation {
                id: pack.id.clone(),
                version: pack.version,
            });
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_signing_payload(
    kind: &str,
    id: &str,
    version: u64,
    expires_at: Timestamp,
    mode: Mode,
    signer_role: OrgIntelSignerRole,
    key_id: &str,
    pack: &str,
) -> Vec<u8> {
    let total = 64usize
        .saturating_add(kind.len())
        .saturating_add(id.len())
        .saturating_add(key_id.len())
        .saturating_add(pack.len());
    let mut out = Vec::with_capacity(total);
    push_len_str(&mut out, kind);
    push_len_str(&mut out, id);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&expires_at.as_second().to_le_bytes());
    out.extend_from_slice(&expires_at.subsec_nanosecond().to_le_bytes());
    out.push(mode_tag(mode));
    out.push(signer_role.domain_tag());
    push_len_str(&mut out, key_id);
    let pack_len = u64::try_from(pack.len()).unwrap_or(u64::MAX);
    out.extend_from_slice(&pack_len.to_le_bytes());
    out.extend_from_slice(pack.as_bytes());
    out
}

fn push_len_str(out: &mut Vec<u8>, s: &str) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

const fn mode_tag(mode: Mode) -> u8 {
    match mode {
        Mode::Off => 0,
        Mode::Watch => 1,
        Mode::Ask => 2,
        Mode::Block => 3,
    }
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::*;
    use crate::signing::SigningKeypairExt;

    fn future_ts(now: Timestamp) -> Timestamp {
        now.checked_add(SignedDuration::from_secs(3600)).unwrap()
    }

    #[test]
    fn sign_and_verify_respects_role_and_purpose() {
        let now = Timestamp::now();
        let exp = future_ts(now);
        let deploy_key = SigningKeypair::generate().unwrap();
        let org_key = SigningKeypair::generate().unwrap();

        let dep_pack = sign_org_intel_pack(
            &deploy_key,
            OrgIntelPackDraft {
                id: "dep-feed-1",
                version: 1,
                expires_at: exp,
                mode: Mode::Ask,
                signer_role: OrgIntelSignerRole::Deployment,
                pack: "{\"entries\":[]}",
            },
        )
        .unwrap();
        let org_pack = sign_org_intel_pack(
            &org_key,
            OrgIntelPackDraft {
                id: "org-feed-1",
                version: 1,
                expires_at: exp,
                mode: Mode::Block,
                signer_role: OrgIntelSignerRole::Organisation,
                pack: "{\"entries\":[]}",
            },
        )
        .unwrap();

        let dep_trust = deploy_key.public_info_for(&[KeyPurpose::OrgIntel]);
        let org_trust = org_key.public_info_for(&[KeyPurpose::OrgIntelOrganisation]);
        let mixed = [dep_trust.clone(), org_trust.clone()];
        assert_eq!(verify_org_intel_pack(&dep_pack, &mixed, now), Ok(()));
        assert_eq!(verify_org_intel_pack(&org_pack, &mixed, now), Ok(()));

        // Wrong purpose cannot verify another role or non-intel key.
        assert_eq!(
            verify_org_intel_pack(&org_pack, std::slice::from_ref(&dep_trust), now),
            Err(OrgIntelVerifyError::UntrustedSignerOrRole {
                role: OrgIntelSignerRole::Organisation
            })
        );
        let swapped_org_trust = org_key.public_info_for(&[KeyPurpose::OrgIntel]);
        assert_eq!(
            verify_org_intel_pack(&org_pack, &[swapped_org_trust], now),
            Err(OrgIntelVerifyError::UntrustedSignerOrRole {
                role: OrgIntelSignerRole::Organisation
            })
        );
        let policy_only =
            deploy_key.public_info_for(&[KeyPurpose::PolicyBundle, KeyPurpose::Grant]);
        assert!(matches!(
            verify_org_intel_pack(&dep_pack, &[policy_only], now),
            Err(OrgIntelVerifyError::UntrustedSignerOrRole { .. })
        ));
    }

    #[test]
    fn refuses_expired_tampered_rollback_and_mode_escalation() {
        let now = Timestamp::now();
        let exp = future_ts(now);
        let deploy_key = SigningKeypair::generate().unwrap();
        let org_key = SigningKeypair::generate().unwrap();

        // Deployment key cannot sign Block mode.
        assert!(
            sign_org_intel_pack(
                &deploy_key,
                OrgIntelPackDraft {
                    id: "dep-block",
                    version: 1,
                    expires_at: exp,
                    mode: Mode::Block,
                    signer_role: OrgIntelSignerRole::Deployment,
                    pack: "{}",
                },
            )
            .is_err()
        );

        // Even a crafted Deployment envelope claiming Block fails verification.
        let mut crafted = SignedOrgIntelPack {
            kind: ORG_INTEL_KIND.to_owned(),
            id: "dep-crafted".to_owned(),
            version: 1,
            expires_at: exp,
            mode: Mode::Block,
            signer_role: OrgIntelSignerRole::Deployment,
            key_id: deploy_key.key_id().to_owned(),
            signature: String::new(),
            pack: "{}".to_owned(),
        };
        crafted.signature =
            deploy_key.sign_bytes(ORG_INTEL_SIGNATURE_DOMAIN, &crafted.signing_payload());
        let trust = [
            deploy_key.public_info_for(&[KeyPurpose::OrgIntel]),
            org_key.public_info_for(&[KeyPurpose::OrgIntelOrganisation]),
        ];
        assert!(matches!(
            verify_org_intel_pack(&crafted, &trust, now),
            Err(OrgIntelVerifyError::ModeExceedsRoleAuthority { .. })
        ));

        let valid = sign_org_intel_pack(
            &org_key,
            OrgIntelPackDraft {
                id: "org-rules",
                version: 3,
                expires_at: exp,
                mode: Mode::Block,
                signer_role: OrgIntelSignerRole::Organisation,
                pack: "{\"ok\":true}",
            },
        )
        .unwrap();

        // Envelope field tampering is detected by signature verification.
        let mut altered_mode = valid.clone();
        altered_mode.mode = Mode::Watch;
        assert_eq!(
            verify_org_intel_pack(&altered_mode, &trust, now),
            Err(OrgIntelVerifyError::InvalidSignature)
        );
        let mut altered_ver = valid.clone();
        altered_ver.version = 99;
        assert_eq!(
            verify_org_intel_pack(&altered_ver, &trust, now),
            Err(OrgIntelVerifyError::InvalidSignature)
        );

        // Expiry stops loading.
        assert_eq!(
            verify_org_intel_pack(&valid, &trust, exp),
            Err(OrgIntelVerifyError::Expired)
        );

        // Watermark blocks rollback, same-version equivocation, deleted replay, and role downgrade.
        let mut hwms = BTreeMap::new();
        hwms.insert("org-rules".to_owned(), OrgIntelWatermark::active(&valid));
        assert_eq!(check_org_intel_watermark(&valid, &hwms), Ok(()));

        let equivocating = sign_org_intel_pack(
            &org_key,
            OrgIntelPackDraft {
                id: "org-rules",
                version: 3,
                expires_at: exp,
                mode: Mode::Block,
                signer_role: OrgIntelSignerRole::Organisation,
                pack: "{\"ok\":false}",
            },
        )
        .unwrap();
        assert_eq!(
            check_org_intel_watermark(&equivocating, &hwms),
            Err(OrgIntelVerifyError::ContentEquivocation {
                id: "org-rules".to_owned(),
                version: 3,
            })
        );

        let mut deleted_hwms = BTreeMap::new();
        deleted_hwms.insert(
            "org-rules".to_owned(),
            OrgIntelWatermark::deleted_from_pack(&valid),
        );
        assert_eq!(
            check_org_intel_watermark(&valid, &deleted_hwms),
            Err(OrgIntelVerifyError::DeletedVersion {
                id: "org-rules".to_owned(),
                version: 3,
            })
        );
        let next_after_delete = sign_org_intel_pack(
            &org_key,
            OrgIntelPackDraft {
                id: "org-rules",
                version: 4,
                expires_at: exp,
                mode: Mode::Block,
                signer_role: OrgIntelSignerRole::Organisation,
                pack: "{\"ok\":true}",
            },
        )
        .unwrap();
        assert_eq!(
            check_org_intel_watermark(&next_after_delete, &deleted_hwms),
            Ok(())
        );

        let mut older = valid.clone();
        older.version = 2;
        assert_eq!(
            check_org_intel_watermark(&older, &hwms),
            Err(OrgIntelVerifyError::Rollback {
                id: "org-rules".to_owned(),
                version: 2,
                min_version: 3,
            })
        );
        let mut dep_override = valid;
        dep_override.version = 4;
        dep_override.signer_role = OrgIntelSignerRole::Deployment;
        assert_eq!(
            check_org_intel_watermark(&dep_override, &hwms),
            Err(OrgIntelVerifyError::RoleDowngrade {
                id: "org-rules".to_owned(),
            })
        );
    }
}
