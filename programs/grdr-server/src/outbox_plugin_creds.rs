// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Credential flow specification, declared fallback status, and dispatch error mapping for plugins.

use std::collections::BTreeMap;

use grdr_integrations::IntegrationError;
use grdr_integrations::adapter::AdapterHealthStatus;
use grdr_integrations::manifest::{CaptureCeiling, ConnectorHealth, SecretRef};
use grdr_integrations::plugin_creds::{PluginCredentialKind, PluginRootCredential};
use grdr_schema::limits::load_embedded_limits;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::deliver::DispatchError;
use super::dispatch::OutboxDestinationSpec;
use super::plugin_payload::sanitize_error_text;

/// Configuration for an out-of-process gRPC integration plugin hosted over local IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrpcPluginSpec {
    pub plugin_id: String,
    pub binary_path: String,
    pub binary_sha256: String,
    pub signing_identity: String,
    pub ipc_endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pgp_keyring_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_flow: Option<Box<GrpcPluginCredentialSpec>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: BTreeMap<String, String>,
    #[serde(default)]
    pub capture_ceiling: CaptureCeiling,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "flow", rename_all = "snake_case", deny_unknown_fields)]
pub enum GrpcPluginCredentialSpec {
    OAuthClientCredentials {
        token_endpoint: String,
        client_id: String,
        client_secret_ref: SecretRef,
        #[serde(default)]
        scope: Option<String>,
        #[serde(default)]
        ttl_secs: Option<i64>,
    },
    EntraClientCredentials {
        tenant_id: String,
        #[serde(default)]
        token_endpoint_override: Option<String>,
        client_id: String,
        client_secret_ref: SecretRef,
        scope: String,
        #[serde(default)]
        ttl_secs: Option<i64>,
    },
    KafkaOAuthBearer {
        token_endpoint: String,
        client_id: String,
        client_secret_ref: SecretRef,
        #[serde(default)]
        scope: Option<String>,
        #[serde(default)]
        logical_cluster: Option<String>,
        #[serde(default)]
        identity_pool_id: Option<String>,
        #[serde(default)]
        ttl_secs: Option<i64>,
    },
    AwsStsAssumeRole {
        sts_endpoint: String,
        region: String,
        role_arn: String,
        role_session_name: String,
        #[serde(default)]
        external_id: Option<String>,
        access_key_id_ref: SecretRef,
        secret_access_key_ref: SecretRef,
        #[serde(default)]
        ttl_secs: Option<i64>,
    },
}

#[derive(Clone)]
pub(super) struct DeclaredPluginEntry {
    pub(super) route_fingerprint: String,
    pub(super) plugin_id: String,
    pub(super) spec: OutboxDestinationSpec,
    pub(super) probe_error: Option<String>,
}

impl GrpcPluginCredentialSpec {
    #[must_use]
    pub const fn credential_kind(&self) -> PluginCredentialKind {
        match self {
            Self::OAuthClientCredentials { .. } => PluginCredentialKind::OAuthAccessToken,
            Self::EntraClientCredentials { .. } => PluginCredentialKind::EntraToken,
            Self::KafkaOAuthBearer { .. } => PluginCredentialKind::KafkaSaslOAuthBearer,
            Self::AwsStsAssumeRole { .. } => PluginCredentialKind::AwsStsSession,
        }
    }

    pub fn push_secret_refs<'a>(&'a self, out: &mut Vec<&'a SecretRef>) {
        match self {
            Self::OAuthClientCredentials {
                client_secret_ref, ..
            }
            | Self::EntraClientCredentials {
                client_secret_ref, ..
            }
            | Self::KafkaOAuthBearer {
                client_secret_ref, ..
            } => out.push(client_secret_ref),
            Self::AwsStsAssumeRole {
                access_key_id_ref,
                secret_access_key_ref,
                ..
            } => {
                out.push(access_key_id_ref);
                out.push(secret_access_key_ref);
            }
        }
    }

    pub(super) fn resolve(
        &self,
        secrets: &BTreeMap<String, String>,
    ) -> Result<(PluginRootCredential, i64), DispatchError> {
        let default_ttl = load_embedded_limits()
            .map(|l| l.server.integrations.plugin_credential_max_ttl_secs)
            .map_err(|e| DispatchError::Permanent(e.to_string()))?;
        let get = |sref: &SecretRef| -> Result<Zeroizing<String>, DispatchError> {
            secrets
                .get(&sref.key)
                .map(|v| Zeroizing::new(v.clone()))
                .ok_or_else(|| {
                    DispatchError::SecretUnresolved(format!(
                        "secret `{}` is not provisioned for plugin credential exchange",
                        sref.key
                    ))
                })
        };
        match self {
            Self::OAuthClientCredentials {
                token_endpoint,
                client_id,
                client_secret_ref,
                scope,
                ttl_secs,
            } => Ok((
                PluginRootCredential::OAuthClientCredentials {
                    token_endpoint: token_endpoint.clone(),
                    client_id: client_id.clone(),
                    client_secret: get(client_secret_ref)?,
                    scope: scope.clone(),
                },
                ttl_secs.unwrap_or(default_ttl),
            )),
            Self::EntraClientCredentials {
                tenant_id,
                token_endpoint_override,
                client_id,
                client_secret_ref,
                scope,
                ttl_secs,
            } => Ok((
                PluginRootCredential::EntraClientCredentials {
                    tenant_id: tenant_id.clone(),
                    token_endpoint_override: token_endpoint_override.clone(),
                    client_id: client_id.clone(),
                    client_secret: get(client_secret_ref)?,
                    scope: scope.clone(),
                },
                ttl_secs.unwrap_or(default_ttl),
            )),
            Self::KafkaOAuthBearer {
                token_endpoint,
                client_id,
                client_secret_ref,
                scope,
                logical_cluster,
                identity_pool_id,
                ttl_secs,
            } => Ok((
                PluginRootCredential::KafkaOAuthBearer {
                    token_endpoint: token_endpoint.clone(),
                    client_id: client_id.clone(),
                    client_secret: get(client_secret_ref)?,
                    scope: scope.clone(),
                    logical_cluster: logical_cluster.clone(),
                    identity_pool_id: identity_pool_id.clone(),
                },
                ttl_secs.unwrap_or(default_ttl),
            )),
            Self::AwsStsAssumeRole {
                sts_endpoint,
                region,
                role_arn,
                role_session_name,
                external_id,
                access_key_id_ref,
                secret_access_key_ref,
                ttl_secs,
            } => Ok((
                PluginRootCredential::AwsStsAssumeRole {
                    sts_endpoint: sts_endpoint.clone(),
                    region: region.clone(),
                    role_arn: role_arn.clone(),
                    role_session_name: role_session_name.clone(),
                    external_id: external_id.clone(),
                    access_key_id: get(access_key_id_ref)?,
                    secret_access_key: get(secret_access_key_ref)?,
                },
                ttl_secs.unwrap_or(default_ttl),
            )),
        }
    }
}

pub(super) fn undeclared_host_status(entry: &DeclaredPluginEntry) -> AdapterHealthStatus {
    if entry.spec.paused {
        return AdapterHealthStatus {
            state: ConnectorHealth::Paused,
            detail: "plugin destination is paused".to_owned(),
            uptime_secs: 0,
            delivered_total: 0,
            error_total: 0,
        };
    }
    if let Some(err) = &entry.probe_error {
        return AdapterHealthStatus {
            state: ConnectorHealth::Degraded,
            detail: err.clone(),
            uptime_secs: 0,
            delivered_total: 0,
            error_total: 1,
        };
    }
    AdapterHealthStatus {
        state: ConnectorHealth::Degraded,
        detail: "configured; awaiting first health probe or delivery".to_owned(),
        uptime_secs: 0,
        delivered_total: 0,
        error_total: 0,
    }
}

pub(super) fn map_plugin_dispatch_err(err: IntegrationError) -> DispatchError {
    let msg = sanitize_error_text(&err.to_string());
    match err {
        IntegrationError::Transient(_)
        | IntegrationError::PluginTransport(_)
        | IntegrationError::PluginSupervisor(_) => DispatchError::Transient(msg),
        _ => DispatchError::Permanent(msg),
    }
}
