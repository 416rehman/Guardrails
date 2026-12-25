// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Service account bearer tokens: shown once when minted, kept only as a SHA-256 digest, and
//! found again by that digest. A request that presents one is a Console request of its account,
//! limited to the roles the account holds when the request arrives.

use axum::http::HeaderMap;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use grdr_crypto::{SECRET_KEY_LEN, constant_time_eq, fill_random, sha256_hex};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::refusal;
use super::service_accounts::{self, ServiceAccount};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
use crate::auth_principals::parse_confirm_assertion;
use crate::connect_error::ApiError;
use crate::store::kv::{DurableKv, KvError};

pub(super) const TOKEN_INDEX: &str = "access.service_account_tokens";

const PREVIEW_CHARS: usize = 8;

/// The kind of bearer secret; each kind has its own prefix so a secret scanner can tell them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SecretKind {
    ServiceAccount,
    HostSession,
}

/// Which account a token digest belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TokenOwner {
    pub tenant: String,
    pub id: String,
}

/// A token as minted: the secret to hand over once, and what is stored of it.
pub(super) struct MintedToken {
    pub secret: Zeroizing<String>,
    pub sha256: String,
    pub preview: String,
}

impl SecretKind {
    fn tag(self) -> &'static str {
        match self {
            Self::ServiceAccount => "sk_",
            Self::HostSession => "hs_",
        }
    }
}

/// What every token starts with: the brand's wire namespace and the kind of secret, so a secret
/// scanner can tell whose it is.
pub(super) fn token_prefix(kind: SecretKind) -> Result<String, ApiError> {
    let manifest = grdr_schema::brand::embedded().map_err(|e| {
        refusal::internal(
            "BRAND_UNAVAILABLE",
            e.to_string(),
            "Check the server log and restart.",
        )
    })?;
    Ok(format!("{}_{}", manifest.identity.namespace, kind.tag()))
}

pub(super) fn mint(kind: SecretKind) -> Result<MintedToken, ApiError> {
    let prefix = token_prefix(kind)?;
    let mut random = Zeroizing::new([0_u8; SECRET_KEY_LEN]);
    fill_random(random.as_mut()).map_err(|e| {
        refusal::internal(
            "ENTROPY_UNAVAILABLE",
            e.to_string(),
            "Try again; if it persists, check the server log.",
        )
    })?;
    let body = Zeroizing::new(URL_SAFE_NO_PAD.encode(random.as_ref()));
    let preview: String = body.chars().take(PREVIEW_CHARS).collect();
    let secret = Zeroizing::new(format!("{prefix}{}", body.as_str()));
    Ok(MintedToken {
        sha256: sha256_hex(secret.as_bytes()),
        preview: format!("{prefix}{preview}"),
        secret,
    })
}

pub(super) fn token_owner(kv: &DurableKv, sha256: &str) -> Result<Option<TokenOwner>, KvError> {
    Ok(kv.get::<TokenOwner>(TOKEN_INDEX, sha256)?.map(|v| v.value))
}

pub(super) fn now(kv: &DurableKv) -> Timestamp {
    kv.trusted_clock()
        .ok()
        .flatten()
        .unwrap_or_else(Timestamp::now)
}

/// The Console caller a bearer token stands for, when it is a live service account's current
/// token. Roles are read from the account now, so a binding removed since the last request is
/// already gone. An unknown, expired, replaced or revoked token is `None`.
pub(crate) fn authenticate(
    kv: &DurableKv,
    token: &str,
    headers: &HeaderMap,
) -> Option<AuthContext> {
    if !token.starts_with(&token_prefix(SecretKind::ServiceAccount).ok()?) {
        return None;
    }
    let sha256 = sha256_hex(token.as_bytes());
    let owner = token_owner(kv, &sha256).ok()??;
    let account = service_accounts::get(kv, &owner.tenant, &owner.id)
        .ok()??
        .value;
    live_context(account, &owner, &sha256, headers, now(kv))
}

fn live_context(
    account: ServiceAccount,
    owner: &TokenOwner,
    presented_sha256: &str,
    headers: &HeaderMap,
    now: Timestamp,
) -> Option<AuthContext> {
    let current = constant_time_eq(account.token_sha256.as_bytes(), presented_sha256.as_bytes());
    (current && now < account.expires_at && account.id == owner.id).then(|| AuthContext {
        principal_id: account.id,
        tenant_id: owner.tenant.clone(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::ServiceAccount,
        roles: account.roles,
        token_scopes: None,
        sponsor: None,
        confirmation: parse_confirm_assertion(headers, ConfirmAssertion::None),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(expires_at: Timestamp, token_sha256: &str) -> ServiceAccount {
        ServiceAccount {
            id: "acc_a".into(),
            name: "ci".into(),
            roles: vec!["auditor".into()],
            token_sha256: token_sha256.into(),
            token_preview: "grdr_sk_abcd".into(),
            created_by: "acc_owner".into(),
            created_at: Timestamp::UNIX_EPOCH,
            expires_at,
        }
    }

    fn owner() -> TokenOwner {
        TokenOwner {
            tenant: "org-a".into(),
            id: "acc_a".into(),
        }
    }

    #[test]
    fn only_a_current_unexpired_token_is_a_caller() {
        let now = Timestamp::from_second(1_000).unwrap();
        let later = Timestamp::from_second(2_000).unwrap();
        let headers = HeaderMap::new();
        let live = live_context(account(later, "d1"), &owner(), "d1", &headers, now).unwrap();
        assert_eq!(live.tenant_id, "org-a");
        assert_eq!(live.roles, ["auditor"]);
        assert!(live_context(account(later, "d2"), &owner(), "d1", &headers, now).is_none());
        assert!(live_context(account(now, "d1"), &owner(), "d1", &headers, now).is_none());
        let other = TokenOwner {
            id: "acc_b".into(),
            ..owner()
        };
        assert!(live_context(account(later, "d1"), &other, "d1", &headers, now).is_none());
    }

    #[test]
    fn minted_tokens_are_distinct_and_carry_the_brand_namespace() {
        let kind = SecretKind::ServiceAccount;
        let (a, b) = (mint(kind).unwrap(), mint(kind).unwrap());
        assert!(*a.secret != *b.secret, "minted tokens must be distinct");
        assert!(a.secret.starts_with("grdr_sk_"));
        assert!(a.secret.starts_with(&a.preview));
        assert_eq!(a.sha256, sha256_hex(a.secret.as_bytes()));
        assert!(grdr_server_config::valid_bearer_token(&a.secret));
        let host = mint(SecretKind::HostSession).unwrap();
        assert!(host.secret.starts_with("grdr_hs_"));
        assert!(!host.secret.starts_with("grdr_sk_"));
    }
}
