// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use grdr_egress::{EgressPolicy, HttpRequest, send};
use grdr_model::mint_prefixed_id;
use grdr_proto::canonical::common_types::ProtoTimestamp;
use grdr_proto::canonical::plugin::{
    ConfigEntry, CredentialRequest, PluginCredentialKind as ProtoCredentialKind,
};
use grdr_schema::defaults::load_embedded_defaults;
use grdr_schema::json_scan::{JsonBounds, parse_json_bytes};
use grdr_schema::limits::load_embedded_limits;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use url::{Host, Url, form_urlencoded};
use zeroize::{Zeroize, Zeroizing};

use crate::IntegrationError;
pub use crate::portability::{
    HighWaterCursor, PortableIntegrationMember, ReconcilePlan, ReconcilerObject,
    TenantIntegrationBundle, filter_post_import_replay, plan_siem_reconcile,
    verify_bundle_secret_free,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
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

#[derive(Clone)]
pub enum PluginRootCredential {
    OAuthClientCredentials {
        token_endpoint: String,
        client_id: String,
        client_secret: Zeroizing<String>,
        scope: Option<String>,
    },
    EntraClientCredentials {
        tenant_id: String,
        token_endpoint_override: Option<String>,
        client_id: String,
        client_secret: Zeroizing<String>,
        scope: String,
    },
    KafkaOAuthBearer {
        token_endpoint: String,
        client_id: String,
        client_secret: Zeroizing<String>,
        scope: Option<String>,
        logical_cluster: Option<String>,
        identity_pool_id: Option<String>,
    },
    AwsStsAssumeRole {
        sts_endpoint: String,
        region: String,
        role_arn: String,
        role_session_name: String,
        external_id: Option<String>,
        access_key_id: Zeroizing<String>,
        secret_access_key: Zeroizing<String>,
    },
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintedShortLivedCredential {
    pub credential_id: String,
    pub kind: PluginCredentialKind,
    pub bearer_token: String,
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<String>,
    pub session_token: Option<String>,
    pub expires_at: Timestamp,
    pub metadata: BTreeMap<String, String>,
}

impl PluginCredentialKind {
    #[must_use]
    pub const fn to_proto(self) -> ProtoCredentialKind {
        match self {
            Self::OAuthAccessToken => ProtoCredentialKind::OAuthAccessToken,
            Self::AwsStsSession => ProtoCredentialKind::AwsStsSession,
            Self::KafkaSaslOAuthBearer => ProtoCredentialKind::KafkaSaslOAuthBearer,
            Self::EntraToken => ProtoCredentialKind::EntraToken,
        }
    }

    pub fn from_proto(raw: i32) -> Result<Self, IntegrationError> {
        match ProtoCredentialKind::try_from(raw) {
            Ok(ProtoCredentialKind::Unspecified) => {
                Err(IntegrationError::PluginCredentialExchange(
                    "plugin credential kind cannot be unspecified (0)".into(),
                ))
            }
            Ok(ProtoCredentialKind::OAuthAccessToken) => Ok(Self::OAuthAccessToken),
            Ok(ProtoCredentialKind::AwsStsSession) => Ok(Self::AwsStsSession),
            Ok(ProtoCredentialKind::KafkaSaslOAuthBearer) => Ok(Self::KafkaSaslOAuthBearer),
            Ok(ProtoCredentialKind::EntraToken) => Ok(Self::EntraToken),
            Err(_) => Err(IntegrationError::PluginCredentialExchange(format!(
                "unsupported plugin credential kind `{raw}`"
            ))),
        }
    }
}

impl PluginRootCredential {
    #[must_use]
    pub const fn kind(&self) -> PluginCredentialKind {
        match self {
            Self::OAuthClientCredentials { .. } => PluginCredentialKind::OAuthAccessToken,
            Self::AwsStsAssumeRole { .. } => PluginCredentialKind::AwsStsSession,
            Self::KafkaOAuthBearer { .. } => PluginCredentialKind::KafkaSaslOAuthBearer,
            Self::EntraClientCredentials { .. } => PluginCredentialKind::EntraToken,
        }
    }
}

impl fmt::Debug for PluginRootCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OAuthClientCredentials {
                token_endpoint,
                client_id,
                scope,
                ..
            } => f
                .debug_struct("OAuthClientCredentials")
                .field("token_endpoint", token_endpoint)
                .field("client_id", client_id)
                .field("client_secret", &"<redacted>")
                .field("scope", scope)
                .finish(),
            Self::EntraClientCredentials {
                tenant_id,
                token_endpoint_override,
                client_id,
                scope,
                ..
            } => f
                .debug_struct("EntraClientCredentials")
                .field("tenant_id", tenant_id)
                .field("token_endpoint_override", token_endpoint_override)
                .field("client_id", client_id)
                .field("client_secret", &"<redacted>")
                .field("scope", scope)
                .finish(),
            Self::KafkaOAuthBearer {
                token_endpoint,
                client_id,
                scope,
                logical_cluster,
                identity_pool_id,
                ..
            } => f
                .debug_struct("KafkaOAuthBearer")
                .field("token_endpoint", token_endpoint)
                .field("client_id", client_id)
                .field("client_secret", &"<redacted>")
                .field("scope", scope)
                .field("logical_cluster", logical_cluster)
                .field("identity_pool_id", identity_pool_id)
                .finish(),
            Self::AwsStsAssumeRole {
                sts_endpoint,
                region,
                role_arn,
                role_session_name,
                ..
            } => f
                .debug_struct("AwsStsAssumeRole")
                .field("sts_endpoint", sts_endpoint)
                .field("region", region)
                .field("role_arn", role_arn)
                .field("role_session_name", role_session_name)
                .field("access_key_id", &"<redacted>")
                .field("secret_access_key", &"<redacted>")
                .finish(),
        }
    }
}

impl fmt::Debug for MintedShortLivedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintedShortLivedCredential")
            .field("credential_id", &self.credential_id)
            .field("kind", &self.kind)
            .field("bearer_token", &"<redacted>")
            .field(
                "access_key_id",
                &self.access_key_id.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "secret_access_key",
                &self.secret_access_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_at", &self.expires_at)
            .field("metadata", &self.metadata)
            .finish()
    }
}

impl Zeroize for MintedShortLivedCredential {
    fn zeroize(&mut self) {
        self.bearer_token.zeroize();
        if let Some(ref mut v) = self.access_key_id {
            v.zeroize();
        }
        if let Some(ref mut v) = self.secret_access_key {
            v.zeroize();
        }
        if let Some(ref mut v) = self.session_token {
            v.zeroize();
        }
    }
}

impl Drop for MintedShortLivedCredential {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl MintedShortLivedCredential {
    #[must_use]
    pub fn into_proto_request(&self) -> CredentialRequest {
        CredentialRequest {
            credential_id: self.credential_id.clone(),
            kind: self.kind.to_proto() as i32,
            bearer_token: self.bearer_token.clone(),
            access_key_id: self.access_key_id.clone(),
            secret_access_key: self.secret_access_key.clone(),
            session_token: self.session_token.clone(),
            expires_at: Some(ProtoTimestamp {
                seconds: self.expires_at.as_second(),
                nanos: self.expires_at.subsec_nanosecond(),
            }),
            metadata: self
                .metadata
                .iter()
                .map(|(k, v)| ConfigEntry {
                    key: k.clone(),
                    value: v.clone(),
                })
                .collect(),
        }
    }
}

pub async fn exchange_short_lived_plugin_credential(
    reg: &PluginRegistration,
    root: &PluginRootCredential,
    requested_ttl_secs: i64,
    egress: &EgressPolicy,
    now: Timestamp,
) -> Result<MintedShortLivedCredential, IntegrationError> {
    let digest_ok =
        reg.binary_sha256.len() == 64 && reg.binary_sha256.bytes().all(|b| b.is_ascii_hexdigit());
    if !digest_ok || reg.signing_identity.trim().is_empty() {
        return Err(IntegrationError::PluginBinaryUntrusted(
            "plugin registration must pin 64-hex SHA-256 and signing identity".into(),
        ));
    }
    if root.kind() != reg.credential_kind {
        return Err(IntegrationError::PluginCredentialExchange(
            "root credential flow does not match plugin credential_kind".into(),
        ));
    }
    let full_limits = load_embedded_limits()
        .map_err(|e| IntegrationError::PluginCredentialExchange(e.to_string()))?;
    let limits = &full_limits.server.integrations;
    if requested_ttl_secs < limits.plugin_credential_min_ttl_secs {
        return Err(IntegrationError::PluginCredentialExchange(format!(
            "requested TTL {requested_ttl_secs}s is below minimum {}s",
            limits.plugin_credential_min_ttl_secs
        )));
    }
    let capped_ttl = requested_ttl_secs.min(limits.plugin_credential_max_ttl_secs);
    let scoped_policy = scoped_egress_policy(reg, egress, limits.plugin_rpc_timeout_ms)?;
    let base_bounds = JsonBounds::request(&full_limits.server.rest);
    let token_bounds = JsonBounds {
        max_bytes: base_bounds.max_bytes.min(limits.plugin_max_message_bytes),
        ..base_bounds
    };

    match root {
        PluginRootCredential::OAuthClientCredentials {
            token_endpoint,
            client_id,
            client_secret,
            scope,
        } => {
            exchange_oauth2_token(
                PluginCredentialKind::OAuthAccessToken,
                token_endpoint,
                client_id,
                client_secret,
                scope.as_deref(),
                BTreeMap::new(),
                &scoped_policy,
                token_bounds,
                capped_ttl,
                now,
            )
            .await
        }
        PluginRootCredential::EntraClientCredentials {
            tenant_id,
            token_endpoint_override,
            client_id,
            client_secret,
            scope,
        } => {
            let endpoint = match token_endpoint_override {
                Some(override_url) => override_url.clone(),
                None => build_entra_endpoint(tenant_id)?,
            };
            if scope.trim().is_empty() {
                return Err(IntegrationError::PluginCredentialExchange(
                    "Entra client credentials exchange requires non-empty scope".into(),
                ));
            }
            let meta = BTreeMap::from([("tenant_id".to_owned(), tenant_id.clone())]);
            exchange_oauth2_token(
                PluginCredentialKind::EntraToken,
                &endpoint,
                client_id,
                client_secret,
                Some(scope.as_str()),
                meta,
                &scoped_policy,
                token_bounds,
                capped_ttl,
                now,
            )
            .await
        }
        PluginRootCredential::KafkaOAuthBearer {
            token_endpoint,
            client_id,
            client_secret,
            scope,
            logical_cluster,
            identity_pool_id,
        } => {
            let mut meta =
                BTreeMap::from([("sasl_mechanism".to_owned(), "OAUTHBEARER".to_owned())]);
            if let Some(cluster) = logical_cluster.as_ref().filter(|s| !s.trim().is_empty()) {
                meta.insert("extension_logicalCluster".to_owned(), cluster.clone());
            }
            if let Some(pool) = identity_pool_id.as_ref().filter(|s| !s.trim().is_empty()) {
                meta.insert("extension_identityPoolId".to_owned(), pool.clone());
            }
            exchange_oauth2_token(
                PluginCredentialKind::KafkaSaslOAuthBearer,
                token_endpoint,
                client_id,
                client_secret,
                scope.as_deref(),
                meta,
                &scoped_policy,
                token_bounds,
                capped_ttl,
                now,
            )
            .await
        }
        PluginRootCredential::AwsStsAssumeRole {
            sts_endpoint,
            region,
            role_arn,
            role_session_name,
            external_id,
            access_key_id,
            secret_access_key,
        } => {
            crate::plugin_sts::exchange_aws_sts_session(
                sts_endpoint,
                region,
                role_arn,
                role_session_name,
                external_id.as_deref(),
                access_key_id,
                secret_access_key,
                &scoped_policy,
                limits.plugin_max_message_bytes,
                capped_ttl,
                now,
            )
            .await
        }
    }
}

fn scoped_egress_policy(
    reg: &PluginRegistration,
    egress: &EgressPolicy,
    rpc_timeout_ms: u64,
) -> Result<EgressPolicy, IntegrationError> {
    let base = egress
        .clone()
        .try_narrow_host_constraints(&reg.allowed_egress_hosts)
        .map_err(|e| IntegrationError::EgressDenied(e.to_string()))?;
    Ok(base.with_request_timeout_cap(Duration::from_millis(rpc_timeout_ms.max(1))))
}

pub(crate) fn validate_exchange_endpoint_url(
    endpoint: &str,
    egress: &EgressPolicy,
) -> Result<Url, IntegrationError> {
    let parsed = Url::parse(endpoint).map_err(|e| {
        IntegrationError::PluginCredentialExchange(format!("invalid credential endpoint URL: {e}"))
    })?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" => {
            let loopback_permitted = match parsed.host() {
                Some(Host::Ipv4(ip)) if ip.is_loopback() => {
                    egress.permits_ip(std::net::IpAddr::V4(ip))
                }
                Some(Host::Ipv6(ip)) if ip.is_loopback() => {
                    egress.permits_ip(std::net::IpAddr::V6(ip))
                }
                _ => false,
            };
            if loopback_permitted {
                Ok(parsed)
            } else {
                Err(IntegrationError::PluginCredentialExchange(
                    "credential exchange endpoint must use https:// scheme".into(),
                ))
            }
        }
        other => Err(IntegrationError::PluginCredentialExchange(format!(
            "unsupported credential endpoint scheme `{other}` (expected https)"
        ))),
    }
}

pub(crate) fn mint_credential_id(prefix: &str, now: Timestamp) -> Result<String, IntegrationError> {
    let rnd = grdr_crypto::random_bytes_16().map_err(|e| {
        IntegrationError::PluginCredentialExchange(format!("credential ID entropy failed: {e}"))
    })?;
    let tail: &[u8; 10] = rnd
        .get(..10)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| {
            IntegrationError::PluginCredentialExchange("credential ID entropy slice invalid".into())
        })?;
    Ok(mint_prefixed_id(prefix, now, tail))
}

pub(crate) fn build_entra_endpoint(tenant_id: &str) -> Result<String, IntegrationError> {
    let trimmed = tenant_id.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return Err(IntegrationError::PluginCredentialExchange(
            "invalid Entra tenant_id format".into(),
        ));
    }
    let defaults = load_embedded_defaults()
        .map_err(|e| IntegrationError::PluginCredentialExchange(e.to_string()))?;
    let base = defaults
        .config
        .network
        .entra_authority_url
        .trim_end_matches('/');
    let url = Url::parse(base).map_err(|e| {
        IntegrationError::PluginCredentialExchange(format!("invalid Entra authority URL: {e}"))
    })?;
    if url.scheme() != "https" {
        return Err(IntegrationError::PluginCredentialExchange(
            "configured Entra authority URL must use https:// scheme".into(),
        ));
    }
    Ok(format!("{base}/{trimmed}/oauth2/v2.0/token"))
}

#[allow(clippy::too_many_arguments)]
async fn exchange_oauth2_token(
    kind: PluginCredentialKind,
    token_endpoint: &str,
    client_id: &str,
    client_secret: &str,
    scope: Option<&str>,
    mut extra_meta: BTreeMap<String, String>,
    egress: &EgressPolicy,
    token_bounds: JsonBounds,
    capped_ttl: i64,
    now: Timestamp,
) -> Result<MintedShortLivedCredential, IntegrationError> {
    if client_id.trim().is_empty() || client_secret.trim().is_empty() {
        return Err(IntegrationError::PluginCredentialExchange(
            "root OAuth client_id and client_secret must be non-empty".into(),
        ));
    }
    let _ = validate_exchange_endpoint_url(token_endpoint, egress)?;
    let bounded_egress = egress
        .clone()
        .with_max_response_bytes_cap(token_bounds.max_bytes);
    let body_raw = {
        let mut serializer = form_urlencoded::Serializer::new(String::new());
        serializer.append_pair("grant_type", "client_credentials");
        serializer.append_pair("client_id", client_id);
        serializer.append_pair("client_secret", client_secret);
        if let Some(sc) = scope.map(str::trim).filter(|s| !s.is_empty()) {
            serializer.append_pair("scope", sc);
        }
        Zeroizing::new(serializer.finish())
    };
    let req = HttpRequest {
        method: "POST".to_owned(),
        url: token_endpoint.to_owned(),
        content_type: "application/x-www-form-urlencoded".to_owned(),
        headers: BTreeMap::from([("accept".to_owned(), "application/json".to_owned())]),
        body: body_raw.as_bytes().to_vec(),
    };
    let resp = send(&req, &bounded_egress).await?;
    if !(200..300).contains(&resp.http_status) {
        return Err(IntegrationError::PluginCredentialExchange(format!(
            "token endpoint returned HTTP {}",
            resp.http_status
        )));
    }
    let parsed = parse_json_bytes(&resp.body, token_bounds)
        .map_err(|e| IntegrationError::PluginCredentialExchange(format!("token JSON: {e}")))?;
    let token = parsed
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            IntegrationError::PluginCredentialExchange(
                "token response missing non-empty access_token".into(),
            )
        })?;
    let reported_ttl = parsed
        .get("expires_in")
        .and_then(|v| v.as_i64())
        .filter(|&secs| secs > 0)
        .ok_or_else(|| {
            IntegrationError::PluginCredentialExchange(
                "token response missing positive integer expires_in".into(),
            )
        })?;
    let effective_ttl = reported_ttl.min(capped_ttl).max(1);
    let expires_at = now
        .checked_add(jiff::Span::new().seconds(effective_ttl))
        .map_err(|e| {
            IntegrationError::PluginCredentialExchange(format!("timestamp overflow: {e}"))
        })?;
    if let Some(token_type) = parsed.get("token_type").and_then(|v| v.as_str()) {
        extra_meta.insert("token_type".to_owned(), token_type.to_owned());
    }
    if let Some(resp_scope) = parsed.get("scope").and_then(|v| v.as_str()) {
        extra_meta.insert("scope".to_owned(), resp_scope.to_owned());
    }
    Ok(MintedShortLivedCredential {
        credential_id: mint_credential_id("cred-", now)?,
        kind,
        bearer_token: token.to_owned(),
        access_key_id: None,
        secret_access_key: None,
        session_token: None,
        expires_at,
        metadata: extra_meta,
    })
}
