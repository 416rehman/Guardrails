// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;

use grdr_crypto::{AeadKey, SigningKeypair, open_token, seal_token};
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_proto::common::ErrorClass;
use grdr_schema::limits::LimitsConfig;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};
use crate::store::kv::{DurableKv, Expect, Versioned, etag_mismatch};

use super::webhook_signing::{
    generate_signing_material, not_found_endpoint, sign_webhook_header, to_public_endpoint,
};
use super::webhook_ssrf::{SignedWebhookHeaders, validate_webhook_url};

const NS_ENDPOINTS: &str = "rest.webhook_endpoints";
const TEST_TOPIC: &str = "webhook.test";
const SEAL_DOMAIN: &str = "grdr.webhook.signing.v1";
const DEFAULT_TOPICS: [&str; 2] = ["finding.opened", "approval.requested"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WebhookSigningAlg {
    #[default]
    Ed25519,
    HmacSha256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WebhookEndpointState {
    #[default]
    Active,
    DisabledGone,
    CircuitOpen,
    Paused,
}

#[derive(Clone)]
pub struct SigningMaterial {
    pub alg: WebhookSigningAlg,
    pub ed25519: Option<SigningKeypair>,
    pub hmac_secret: Option<Vec<u8>>,
    pub key_id: String,
    pub expires_at_unix: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct StoredWebhookEndpoint {
    pub id: String,
    pub version: u64,
    pub tenant_id: String,
    pub url: String,
    pub topics: Vec<String>,
    pub signing_algorithm: WebhookSigningAlg,
    pub state: WebhookEndpointState,
    pub primary: SigningMaterial,
    pub previous: Option<SigningMaterial>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedMaterial {
    alg: WebhookSigningAlg,
    key_id: String,
    expires_at_unix: Option<i64>,
    sealed_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EndpointRecord {
    id: String,
    tenant_id: String,
    url: String,
    topics: Vec<String>,
    signing_algorithm: WebhookSigningAlg,
    state: WebhookEndpointState,
    primary: SealedMaterial,
    previous: Option<SealedMaterial>,
    created_at: String,
    updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicWebhookEndpoint {
    pub id: String,
    pub version: u64,
    pub url: String,
    pub topics: Vec<String>,
    pub signing_algorithm: WebhookSigningAlg,
    pub state: WebhookEndpointState,
    pub key_id: String,
    pub public_key_b64: Option<String>,
    pub previous_key_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateWebhookEndpointRequest {
    pub url: String,
    #[serde(default)]
    pub topics: Vec<String>,
    #[serde(default)]
    pub signing_algorithm: WebhookSigningAlg,
}

/// Fields an endpoint may change in place; the signing algorithm is fixed at creation.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateWebhookEndpointRequest {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub topics: Option<Vec<String>>,
    #[serde(default)]
    pub signing_algorithm: Option<WebhookSigningAlg>,
}

/// Webhook endpoints and the change feed, in the durable store. Signing secrets are sealed with a
/// key derived from the server signing key before they are written.
#[derive(Clone)]
pub struct WebhookStore {
    pub(super) kv: DurableKv,
    pub(super) limits: Arc<LimitsConfig>,
    seal_key: AeadKey,
}

impl std::fmt::Debug for SigningMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningMaterial")
            .field("alg", &self.alg)
            .field("has_ed25519", &self.ed25519.is_some())
            .field("has_hmac_secret", &self.hmac_secret.is_some())
            .field("key_id", &self.key_id)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

/// Refuses a write whose `If-Match` version is not the stored one. Callers hold the store lock.
fn check_expected_version(expected: Option<u64>, stored: u64) -> Result<(), ApiError> {
    match expected {
        Some(want) if want != stored => Err(etag_mismatch(
            "If-Match does not match the resource's current etag.",
        )),
        _ => Ok(()),
    }
}

fn corrupt(message: &str) -> ApiError {
    ApiError::from_coded(grdr_model::CodedError::new(
        grdr_model::error::CODE_STORE_CORRUPT,
        message,
        "Inspect relational database state.",
    ))
}

fn endpoint_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}/{id}")
}

impl WebhookStore {
    pub fn new(kv: DurableKv, limits: Arc<LimitsConfig>, seal_key: AeadKey) -> Self {
        Self {
            kv,
            limits,
            seal_key,
        }
    }

    fn seal(
        &self,
        tenant_id: &str,
        id: &str,
        mat: &SigningMaterial,
    ) -> Result<SealedMaterial, ApiError> {
        let secret = match (&mat.ed25519, &mat.hmac_secret) {
            (Some(kp), _) => kp.seed_b64().into_bytes(),
            (None, Some(hmac)) => hmac.clone(),
            (None, None) => return Err(corrupt("Webhook signing material is empty.")),
        };
        let aad = endpoint_key(tenant_id, id);
        let sealed_secret = seal_token(&self.seal_key, SEAL_DOMAIN, aad.as_bytes(), &secret)
            .map_err(|e| corrupt(&format!("Sealing webhook secret failed: {e}")))?;
        Ok(SealedMaterial {
            alg: mat.alg,
            key_id: mat.key_id.clone(),
            expires_at_unix: mat.expires_at_unix,
            sealed_secret,
        })
    }

    fn open(
        &self,
        tenant_id: &str,
        id: &str,
        sealed: &SealedMaterial,
    ) -> Result<SigningMaterial, ApiError> {
        let aad = endpoint_key(tenant_id, id);
        let secret = open_token(
            &self.seal_key,
            SEAL_DOMAIN,
            aad.as_bytes(),
            &sealed.sealed_secret,
        )
        .map_err(|_| corrupt("Webhook signing secret could not be opened."))?;
        let (ed25519, hmac_secret) = match sealed.alg {
            WebhookSigningAlg::Ed25519 => {
                let seed = String::from_utf8(secret)
                    .map_err(|_| corrupt("Webhook signing seed is not valid text."))?;
                let kp = SigningKeypair::from_seed_b64(&seed)
                    .map_err(|e| corrupt(&format!("Webhook signing seed is invalid: {e}")))?;
                (Some(kp), None)
            }
            WebhookSigningAlg::HmacSha256 => (None, Some(secret)),
        };
        Ok(SigningMaterial {
            alg: sealed.alg,
            ed25519,
            hmac_secret,
            key_id: sealed.key_id.clone(),
            expires_at_unix: sealed.expires_at_unix,
        })
    }

    fn hydrate(
        &self,
        versioned: Versioned<EndpointRecord>,
    ) -> Result<StoredWebhookEndpoint, ApiError> {
        let rec = versioned.value;
        let primary = self.open(&rec.tenant_id, &rec.id, &rec.primary)?;
        let previous = rec
            .previous
            .as_ref()
            .map(|p| self.open(&rec.tenant_id, &rec.id, p))
            .transpose()?;
        Ok(StoredWebhookEndpoint {
            id: rec.id,
            version: versioned.version,
            tenant_id: rec.tenant_id,
            url: rec.url,
            topics: rec.topics,
            signing_algorithm: rec.signing_algorithm,
            state: rec.state,
            primary,
            previous,
            created_at: rec.created_at,
            updated_at: rec.updated_at,
        })
    }

    fn dehydrate(&self, ep: &StoredWebhookEndpoint) -> Result<EndpointRecord, ApiError> {
        Ok(EndpointRecord {
            id: ep.id.clone(),
            tenant_id: ep.tenant_id.clone(),
            url: ep.url.clone(),
            topics: ep.topics.clone(),
            signing_algorithm: ep.signing_algorithm,
            state: ep.state,
            primary: self.seal(&ep.tenant_id, &ep.id, &ep.primary)?,
            previous: ep
                .previous
                .as_ref()
                .map(|p| self.seal(&ep.tenant_id, &ep.id, p))
                .transpose()?,
            created_at: ep.created_at.clone(),
            updated_at: ep.updated_at.clone(),
        })
    }

    fn load(&self, tenant_id: &str, id: &str) -> Result<StoredWebhookEndpoint, ApiError> {
        let found = self
            .kv
            .get::<EndpointRecord>(NS_ENDPOINTS, &endpoint_key(tenant_id, id))?
            .ok_or_else(|| not_found_endpoint(id))?;
        self.hydrate(found)
    }

    fn store(&self, ep: &mut StoredWebhookEndpoint) -> Result<(), ApiError> {
        ep.updated_at = Timestamp::now().to_string();
        let record = self.dehydrate(ep)?;
        ep.version = self.kv.put(
            NS_ENDPOINTS,
            &endpoint_key(&ep.tenant_id, &ep.id),
            Expect::Version(ep.version),
            &record,
        )?;
        Ok(())
    }

    pub async fn list_endpoints(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<PublicWebhookEndpoint>, ApiError> {
        let rows = self
            .kv
            .list::<EndpointRecord>(NS_ENDPOINTS, &format!("{tenant_id}/"))?;
        rows.into_iter()
            .map(|(_, v)| self.hydrate(v).map(|ep| to_public_endpoint(&ep)))
            .collect()
    }

    pub async fn get_endpoint(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<PublicWebhookEndpoint, ApiError> {
        self.load(tenant_id, id).map(|ep| to_public_endpoint(&ep))
    }

    pub async fn create_endpoint(
        &self,
        tenant_id: &str,
        req: CreateWebhookEndpointRequest,
    ) -> Result<(PublicWebhookEndpoint, Option<String>), ApiError> {
        validate_webhook_url(&req.url)?;
        let (primary, created_secret) = generate_signing_material(req.signing_algorithm)?;
        let now = Timestamp::now().to_string();
        let topics = if req.topics.is_empty() {
            DEFAULT_TOPICS.iter().map(|t| (*t).to_owned()).collect()
        } else {
            req.topics
        };
        let mut ep = StoredWebhookEndpoint {
            id: format!("wh_{}", Uuid::now_v7().simple()),
            version: 0,
            tenant_id: tenant_id.to_owned(),
            url: req.url,
            topics,
            signing_algorithm: req.signing_algorithm,
            state: WebhookEndpointState::Active,
            primary,
            previous: None,
            created_at: now.clone(),
            updated_at: now,
        };
        let _gate = self.kv.lock().await;
        let existing = self
            .kv
            .list::<EndpointRecord>(NS_ENDPOINTS, &format!("{tenant_id}/"))?
            .len();
        if existing >= self.limits.server.rest.webhook_endpoints_per_tenant {
            return Err(ApiError::new(ApiErrorInner {
                code: ConnectCode::FailedPrecondition,
                grdr_code: crate::connect_error::CODE_API_BAD_REQUEST.into(),
                reason: "WEBHOOK_LIMIT_EXCEEDED".into(),
                class: ErrorClass::RateLimit,
                message: "Tenant webhook endpoint capacity reached.".into(),
                fix: "Delete unused webhook endpoints before creating more.".into(),
                metadata: BTreeMap::new(),
            }));
        }
        let record = self.dehydrate(&ep)?;
        ep.version = self.kv.put(
            NS_ENDPOINTS,
            &endpoint_key(tenant_id, &ep.id),
            Expect::Absent,
            &record,
        )?;
        Ok((to_public_endpoint(&ep), created_secret))
    }

    pub async fn update_endpoint(
        &self,
        tenant_id: &str,
        id: &str,
        req: UpdateWebhookEndpointRequest,
        expected_version: Option<u64>,
    ) -> Result<PublicWebhookEndpoint, ApiError> {
        if let Some(url) = &req.url {
            validate_webhook_url(url)?;
        }
        let _gate = self.kv.lock().await;
        let mut ep = self.load(tenant_id, id)?;
        check_expected_version(expected_version, ep.version)?;
        if req
            .signing_algorithm
            .is_some_and(|alg| alg != ep.signing_algorithm)
        {
            return Err(ApiError::new(ApiErrorInner {
                code: ConnectCode::InvalidArgument,
                grdr_code: crate::connect_error::CODE_API_BAD_REQUEST.into(),
                reason: "WEBHOOK_ALGORITHM_IMMUTABLE".into(),
                class: ErrorClass::Validation,
                message: "The signing algorithm of an endpoint cannot change.".into(),
                fix: "Create a new endpoint with the algorithm you need.".into(),
                metadata: BTreeMap::new(),
            }));
        }
        if let Some(url) = req.url {
            ep.url = url;
        }
        if let Some(topics) = req.topics {
            ep.topics = topics;
        }
        self.store(&mut ep)?;
        Ok(to_public_endpoint(&ep))
    }

    pub async fn delete_endpoint(
        &self,
        tenant_id: &str,
        id: &str,
        expected_version: Option<u64>,
    ) -> Result<(), ApiError> {
        let _gate = self.kv.lock().await;
        let ep = self.load(tenant_id, id)?;
        check_expected_version(expected_version, ep.version)?;
        self.kv.delete(NS_ENDPOINTS, &endpoint_key(tenant_id, id))?;
        Ok(())
    }

    pub async fn rotate_key(
        &self,
        tenant_id: &str,
        id: &str,
        expected_version: Option<u64>,
    ) -> Result<(PublicWebhookEndpoint, Option<String>), ApiError> {
        let _gate = self.kv.lock().await;
        let mut ep = self.load(tenant_id, id)?;
        check_expected_version(expected_version, ep.version)?;
        let (next_primary, next_secret) = generate_signing_material(ep.signing_algorithm)?;
        let mut old = ep.primary.clone();
        let grace = i64::try_from(self.limits.server.rest.idempotency_ttl_secs).unwrap_or(i64::MAX);
        old.expires_at_unix = Some(Timestamp::now().as_second().saturating_add(grace));
        ep.previous = Some(old);
        ep.primary = next_primary;
        self.store(&mut ep)?;
        Ok((to_public_endpoint(&ep), next_secret))
    }

    /// Builds the fixed, server-authored test delivery. The caller chooses nothing but the
    /// endpoint: the body is always marked `test: true`.
    pub async fn prepare_signed_test_delivery(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<(String, SignedWebhookHeaders), ApiError> {
        let ep = self.load(tenant_id, id)?;
        if ep.state == WebhookEndpointState::DisabledGone {
            return Err(ApiError::invalid_argument(
                CODE_INVALID_INPUT,
                "WEBHOOK_DISABLED_GONE",
                "Webhook endpoint was disabled after returning 410 Gone.",
                "Create a new webhook endpoint.",
            ));
        }
        let ts_unix = Timestamp::now().as_second();
        let msg_id = format!("msg_{}", Uuid::now_v7().simple());
        let body = serde_json::to_vec(&json!({
            "id": msg_id,
            "topic": TEST_TOPIC,
            "tenantId": tenant_id,
            "test": true,
        }))
        .map_err(|e| corrupt(&format!("Webhook test payload is not serialisable: {e}")))?;
        let headers = sign_webhook_header(&ep, &msg_id, ts_unix, &body)?;
        Ok((
            ep.url,
            SignedWebhookHeaders {
                webhook_id: headers.webhook_id,
                webhook_timestamp: headers.webhook_timestamp,
                webhook_signature: headers.webhook_signature,
                body,
            },
        ))
    }

    /// Records the outcome of a delivery attempt on the endpoint: a 2xx re-activates it and a
    /// 410 Gone disables it for good.
    pub async fn record_delivery_status(
        &self,
        tenant_id: &str,
        endpoint_id: &str,
        http_status: Option<u16>,
    ) -> Result<WebhookEndpointState, ApiError> {
        let _gate = self.kv.lock().await;
        let mut ep = self.load(tenant_id, endpoint_id)?;
        match http_status {
            Some(code) if (200..300).contains(&code) => ep.state = WebhookEndpointState::Active,
            Some(410) => ep.state = WebhookEndpointState::DisabledGone,
            _ => {}
        }
        self.store(&mut ep)?;
        Ok(ep.state)
    }
}
