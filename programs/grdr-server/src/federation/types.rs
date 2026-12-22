// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use grdr_crypto::AeadKey;
use grdr_identity::attest::{AgentInstanceAliasMap, AgentInstanceRecord};
use grdr_identity::broker_types::Ceiling;
use grdr_identity::jwt_keys::{OkpEd25519Jwk, TokenKeyRing};
use grdr_identity::registry_correlation::{Agent365LicenseState, ExternalRegistryRecord};
use grdr_identity::standards_adapters::{SecurityEventToken, TokenStatusList};
use grdr_model::{CodedError, InstallProfile};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use zeroize::Zeroizing;

use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};
use crate::routes::rest::rate_limit::TenantRateLimiter;
use crate::store::AppState;

use super::attestation::HardwareTrustRoot;
use super::enrol_rules::EnrolmentRule;
use super::ledger::TokenUseLedger;
use super::trust_anchors::WorkloadTrustAnchor;

pub const FEDERATION_STATE_FILENAME: &str = grdr_server_config::state_layout::FEDERATION_FILE;
pub const MAX_LOCAL_CEILING_TTL_SECS: i64 = 900;

#[derive(Clone)]
pub struct FederationLimits {
    pub federation: grdr_schema::limits::ServerFederationLimits,
    pub max_devices: usize,
    pub max_skew_secs: i64,
}

#[derive(Debug, Clone)]
pub struct FedError(pub ApiError);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceFlowStatus {
    AuthorizationPending,
    Authorized,
    Denied,
    Expired,
    Consumed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerEnrolmentState {
    Pending,
    Admitted,
    Rejected,
}

/// What admitted a machine: the enrolment key an administrator issued, or the organisation
/// enrolment rule its own identity proof matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum EnrolmentOrigin {
    DeploymentKey { deployment_key_id: String },
    WorkloadOidc { rule_id: String },
    AttestedHardware { rule_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCodeRecord {
    pub device_code: String,
    pub user_code: String,
    pub client_id: String,
    pub scope: String,
    pub expires_at: i64,
    pub status: DeviceFlowStatus,
    pub tenant_id: Option<String>,
    pub device_pseudonym: Option<String>,
    pub pseudonym_sub: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceUserBinding {
    pub device_pseudonym: String,
    pub org_pseudonym: String,
    pub bound_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimEmailValue {
    pub value: String,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub email_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimNameValue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formatted: Option<String>,
    #[serde(
        rename = "familyName",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub family_name: Option<String>,
    #[serde(rename = "givenName", default, skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimGroupMember {
    pub value: String,
    #[serde(rename = "$ref", default, skip_serializing_if = "Option::is_none")]
    pub ref_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub member_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimUserRecord {
    pub id: String,
    pub external_id: Option<String>,
    pub user_name: String,
    pub display_name: Option<String>,
    #[serde(default)]
    pub name: Option<ScimNameValue>,
    #[serde(default)]
    pub emails: Vec<ScimEmailValue>,
    pub active: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimGroupRecord {
    pub id: String,
    pub external_id: Option<String>,
    pub display_name: String,
    pub members: Vec<ScimGroupMember>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveServerLease {
    pub lease_id: String,
    pub jti: String,
    pub tenant_id: String,
    pub status_index: usize,
    pub session_id: String,
    pub instance_agi_id: String,
    #[serde(default)]
    pub device_id: Option<String>,
    pub sponsor_id: String,
    pub expires_at: i64,
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsfStreamState {
    pub stream_id: String,
    #[serde(default)]
    pub audience_override: Option<String>,
    pub delivery_method: String,
    pub events_requested: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutwardReceiptRecord {
    pub receipt_id: String,
    pub agi_id: String,
    pub session_id: String,
    pub repo: String,
    pub commit_sha: String,
    pub patch_id: Option<String>,
    pub pr_number: Option<u64>,
    pub signature: String,
    pub recorded_at: Timestamp,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyProtectionGrade {
    #[default]
    File,
    Hardware,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledDeviceRecord {
    pub device_id: String,
    pub hostname: String,
    pub profile: InstallProfile,
    pub essentials_floor_locked: bool,
    pub state: ServerEnrolmentState,
    #[serde(flatten)]
    pub origin: EnrolmentOrigin,
    pub key_id: Option<String>,
    #[serde(default)]
    pub key_protection: KeyProtectionGrade,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_key_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_serial_hmac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_udid_hmac: Option<String>,
    pub enrolled_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptedCredentialMetadata {
    pub crd_id: String,
    pub locator_id: String,
    pub store_kind: String,
    pub owner_device_id: String,
    pub adopted_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantFederationState {
    pub tenant_id: String,
    pub trusted_spiffe_domains: BTreeSet<String>,
    #[serde(default)]
    pub trusted_idp_keys_by_issuer: BTreeMap<String, Vec<OkpEd25519Jwk>>,
    #[serde(default)]
    pub trusted_ssf_keys_by_issuer: BTreeMap<String, Vec<OkpEd25519Jwk>>,
    #[serde(default)]
    pub workload_trust_anchors: BTreeMap<String, WorkloadTrustAnchor>,
    #[serde(default)]
    pub trusted_hardware_roots: BTreeMap<String, Vec<HardwareTrustRoot>>,
    #[serde(default)]
    pub enrolment_rules: BTreeMap<String, EnrolmentRule>,
    pub user_bindings: BTreeMap<String, DeviceUserBinding>,
    pub scim_users: BTreeMap<String, ScimUserRecord>,
    pub scim_groups: BTreeMap<String, ScimGroupRecord>,
    pub instances: BTreeMap<String, AgentInstanceRecord>,
    pub instance_ceilings: BTreeMap<String, Ceiling>,
    pub alias_map: AgentInstanceAliasMap,
    pub leases: Vec<ActiveServerLease>,
    pub next_status_index: usize,
    pub status_list_bytes: Vec<u8>,
    #[serde(skip, default = "default_status_list")]
    pub status_list: TokenStatusList,
    pub ssf_stream: SsfStreamState,
    pub ssf_events: Vec<SecurityEventToken>,
    pub outward_receipts: Vec<OutwardReceiptRecord>,
    pub enrolled_devices: BTreeMap<String, EnrolledDeviceRecord>,
    pub adopted_credentials: Vec<AdoptedCredentialMetadata>,
    pub external_registries: Vec<ExternalRegistryRecord>,
    pub agent365_license: Agent365LicenseState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedFederationSnapshot {
    pub tenants: BTreeMap<String, TenantFederationState>,
}

pub struct FederationRuntime {
    pub issuer_url: String,
    pub limits: FederationLimits,
    pub org_hmac_key: Zeroizing<[u8; 32]>,
    pub device_hmac_key: Zeroizing<[u8; 32]>,
    pub enrol_challenge_hmac_key: Zeroizing<[u8; 32]>,
    pub snapshot_key: AeadKey,
    pub key_ring: TokenKeyRing,
    pub tenants: BTreeMap<String, TenantFederationState>,
}

#[derive(Clone)]
pub struct FederationState {
    pub app: AppState,
    pub runtime: Arc<RwLock<FederationRuntime>>,
    pub ledger: TokenUseLedger,
    pub enrol_limiter: TenantRateLimiter,
    pub trusted_proxies: Arc<Vec<crate::device_auth::TrustedProxyCidr>>,
    pub state_dir: Option<PathBuf>,
    pub load_error: Option<CodedError>,
    pub(crate) prune_stop: Arc<(std::sync::atomic::AtomicBool, tokio::sync::Notify)>,
    #[cfg(test)]
    pub(crate) prune_started: Arc<std::sync::atomic::AtomicBool>,
}

impl SsfStreamState {
    pub fn audience<'a>(&'a self, issuer_url: &'a str) -> &'a str {
        self.audience_override.as_deref().unwrap_or(issuer_url)
    }
}

impl IntoResponse for FedError {
    fn into_response(self) -> Response {
        encode_connect_error(WireEncoding::Json, "", &self.0)
    }
}

pub(super) fn fleet_key_error(err: CodedError) -> FedError {
    FedError(ApiError::from_coded(err))
}

pub(super) fn public_fleet_key_error() -> FedError {
    FedError(crate::fleet_key::public_fleet_key_error(
        crate::connect_error::ConnectCode::FailedPrecondition,
    ))
}

pub(crate) fn default_status_list() -> TokenStatusList {
    TokenStatusList::with_capacity_bits(4096)
}
