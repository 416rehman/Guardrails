// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::SigningKeypair;
use grdr_export::signatures::{WebhookSigningKey, WebhookSigningScheme};
use grdr_integrations::IntegrationError;
use grdr_integrations::notifications::{NotificationSigningKeyRef, NotificationSigningKeys};
use jiff::Timestamp;
use zeroize::Zeroizing;

use super::deliver::DispatchError;
use super::sink_auth::require_secret;

/// A Standard Webhooks signing key read from the secret store, held until the request is signed.
pub(super) enum ResolvedSigningKey {
    Ed25519(Box<SigningKeypair>),
    HmacSha256(Zeroizing<Vec<u8>>),
}

impl ResolvedSigningKey {
    fn resolve(
        key: &NotificationSigningKeyRef,
        org_secrets: &BTreeMap<String, String>,
    ) -> Result<Self, DispatchError> {
        let value = require_secret(org_secrets, &key.secret_ref)?;
        let invalid = || IntegrationError::WebhookSigning("signing key has an invalid format");
        match key.scheme {
            WebhookSigningScheme::V1aEd25519 => SigningKeypair::from_seed_b64(value)
                .map(|key| Self::Ed25519(Box::new(key)))
                .map_err(|_| invalid().into()),
            WebhookSigningScheme::V1HmacSha256 => {
                let secret = value
                    .strip_prefix("whsec_")
                    .and_then(|encoded| STANDARD.decode(encoded).ok())
                    .filter(|bytes| !bytes.is_empty())
                    .ok_or_else(invalid)?;
                Ok(Self::HmacSha256(Zeroizing::new(secret)))
            }
        }
    }

    pub(super) fn as_webhook_key(&self) -> WebhookSigningKey<'_> {
        match self {
            Self::Ed25519(key) => WebhookSigningKey::Ed25519(key),
            Self::HmacSha256(secret) => WebhookSigningKey::HmacSha256(secret),
        }
    }
}

/// The keys that sign a delivery now: the primary, plus the previous one until its overlap ends.
pub(super) fn resolve_signing_keys(
    signing: Option<&NotificationSigningKeys>,
    org_secrets: &BTreeMap<String, String>,
    now: Timestamp,
) -> Result<Vec<ResolvedSigningKey>, DispatchError> {
    let Some(signing) = signing else {
        return Ok(Vec::new());
    };
    std::iter::once(&signing.primary)
        .chain(
            signing
                .previous
                .iter()
                .filter(|prior| now <= prior.expires_at)
                .map(|prior| &prior.key),
        )
        .map(|key| ResolvedSigningKey::resolve(key, org_secrets))
        .collect()
}

#[cfg(test)]
mod tests {
    use grdr_integrations::manifest::SecretRef;
    use grdr_integrations::notifications::PreviousNotificationSigningKey;

    use super::*;

    #[test]
    fn rotation_uses_only_active_signing_references() {
        let timestamp = Timestamp::UNIX_EPOCH;
        let signing = NotificationSigningKeys {
            primary: NotificationSigningKeyRef {
                scheme: WebhookSigningScheme::V1HmacSha256,
                secret_ref: SecretRef {
                    key: "current".to_owned(),
                    store: "keystore".to_owned(),
                },
            },
            previous: Some(PreviousNotificationSigningKey {
                key: NotificationSigningKeyRef {
                    scheme: WebhookSigningScheme::V1aEd25519,
                    secret_ref: SecretRef {
                        key: "previous".to_owned(),
                        store: "keystore".to_owned(),
                    },
                },
                expires_at: timestamp,
            }),
        };
        let mut secrets = BTreeMap::from([(
            "current".to_owned(),
            format!("whsec_{}", STANDARD.encode(b"current test key")),
        )]);
        assert!(matches!(
            resolve_signing_keys(Some(&signing), &secrets, timestamp),
            Err(DispatchError::SecretUnresolved(_))
        ));
        secrets.insert(
            "previous".to_owned(),
            SigningKeypair::from_seed([7; 32]).seed_b64(),
        );
        let resolved = resolve_signing_keys(Some(&signing), &secrets, timestamp).expect("overlap");
        assert!(matches!(
            resolved.as_slice(),
            [
                ResolvedSigningKey::HmacSha256(_),
                ResolvedSigningKey::Ed25519(_),
            ]
        ));

        secrets.remove("previous");
        let later = Timestamp::from_second(1).expect("past overlap");
        let resolved =
            resolve_signing_keys(Some(&signing), &secrets, later).expect("no previous key needed");
        assert!(matches!(
            resolved.as_slice(),
            [ResolvedSigningKey::HmacSha256(_)]
        ));

        secrets.insert("current".to_owned(), "invalid material".to_owned());
        assert!(matches!(
            resolve_signing_keys(Some(&signing), &secrets, later),
            Err(DispatchError::Permanent(_))
        ));
    }
}
