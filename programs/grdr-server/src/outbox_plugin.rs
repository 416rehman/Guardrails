// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Out-of-process gRPC plugin supervisor registry and destination health mapping for `grdr-server`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use grdr_egress::EgressPolicy;
use grdr_integrations::IntegrationError;
use grdr_integrations::adapter::{
    AdapterDeliverRequest, AdapterDeliveryItem, AdapterHealthStatus, IntegrationAdapter,
};
use grdr_integrations::manifest::{ConnectorHealth, SecretRef};
use grdr_integrations::plugin_creds::{
    PluginCredentialKind, PluginRegistration, PluginRootCredential,
};
use grdr_integrations::plugin_host::{GrpcPluginConfig, GrpcPluginHost, PluginPlatform};
use grdr_ports::OrgId;
use grdr_schema::limits::load_embedded_limits;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::deliver::DispatchError;
use super::dispatch::{
    DestinationRuntimeSnapshot, OutboxDestinationSpec, OutboxDispatchPayload, OutboxSinkKind,
};
use super::plugin_platform::ServerOsPluginPlatform;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "flow", rename_all = "snake_case")]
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

struct ManagedPluginEntry {
    fingerprint: String,
    plugin_id: String,
    host: Arc<GrpcPluginHost>,
}

#[derive(Default)]
pub(crate) struct GrpcPluginManager {
    entries: Mutex<BTreeMap<(OrgId, String), ManagedPluginEntry>>,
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

    fn resolve(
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

impl GrpcPluginManager {
    pub(crate) fn sync_destination(&self, org_id: &OrgId, spec: &OutboxDestinationSpec) {
        let key = (org_id.clone(), spec.destination_id.clone());
        let is_plugin = matches!(spec.sink_kind, OutboxSinkKind::GrpcPlugin { .. });
        let Ok(mut guard) = self.entries.lock() else {
            return;
        };
        if !is_plugin {
            guard.remove(&key);
            return;
        }
        let fp = spec.route_fingerprint();
        if let Some(existing) = guard.get(&key)
            && existing.fingerprint != fp
        {
            guard.remove(&key);
        }
    }

    pub(crate) fn apply_snapshot_health(
        &self,
        org_id: &OrgId,
        dest_id: &str,
        snapshot: &mut DestinationRuntimeSnapshot,
    ) {
        let host = self.entries.lock().ok().and_then(|g| {
            g.get(&(org_id.clone(), dest_id.to_owned()))
                .map(|e| Arc::clone(&e.host))
        });
        let Some(host) = host else {
            return;
        };
        let status = host.snapshot_health();
        snapshot.plugin_health = Some(status.state);
        if matches!(
            status.state,
            ConnectorHealth::Degraded
                | ConnectorHealth::Lagging
                | ConnectorHealth::Failing
                | ConnectorHealth::Misconfigured
                | ConnectorHealth::AtRisk
        ) {
            snapshot.last_error = Some(status.detail);
        } else if status.state == ConnectorHealth::Healthy {
            snapshot.last_error = None;
        }
    }

    pub(crate) fn integration_snapshots_for_org(
        &self,
        org_id: &OrgId,
    ) -> Vec<(String, String, AdapterHealthStatus)> {
        let Ok(guard) = self.entries.lock() else {
            return Vec::new();
        };
        guard
            .iter()
            .filter(|((o, _), _)| o == org_id)
            .map(|((_, dest_id), entry)| {
                (
                    dest_id.clone(),
                    entry.plugin_id.clone(),
                    entry.host.snapshot_health(),
                )
            })
            .collect()
    }

    pub(crate) async fn probe_destination_health(
        &self,
        org_id: &OrgId,
        dest_id: &str,
    ) -> Option<AdapterHealthStatus> {
        let host = self.entries.lock().ok().and_then(|g| {
            g.get(&(org_id.clone(), dest_id.to_owned()))
                .map(|e| Arc::clone(&e.host))
        })?;
        let _ = host.start_or_recover().await;
        host.health().await.ok()
    }

    #[cfg(test)]
    pub(crate) fn insert_test_host(
        &self,
        org_id: &OrgId,
        spec: &OutboxDestinationSpec,
        plugin_id: &str,
        host: Arc<GrpcPluginHost>,
    ) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert(
                (org_id.clone(), spec.destination_id.clone()),
                ManagedPluginEntry {
                    fingerprint: spec.route_fingerprint(),
                    plugin_id: plugin_id.to_owned(),
                    host,
                },
            );
        }
    }

    pub(crate) fn get_or_build_host(
        &self,
        org_id: &OrgId,
        dest: &OutboxDestinationSpec,
        org_secrets: &BTreeMap<String, String>,
        egress: &EgressPolicy,
    ) -> Result<Arc<GrpcPluginHost>, DispatchError> {
        let fp = dest.route_fingerprint();
        let key = (org_id.clone(), dest.destination_id.clone());
        if let Ok(guard) = self.entries.lock()
            && let Some(existing) = guard.get(&key)
            && existing.fingerprint == fp
        {
            return Ok(Arc::clone(&existing.host));
        }

        let OutboxSinkKind::GrpcPlugin {
            plugin_id,
            binary_path,
            binary_sha256,
            signing_identity,
            ipc_endpoint,
            credential_flow,
            settings,
            capture_ceiling,
        } = &dest.sink_kind
        else {
            return Err(DispatchError::Permanent(
                "destination is not a gRPC plugin sink".to_owned(),
            ));
        };

        let default_ttl = load_embedded_limits()
            .map(|l| l.server.integrations.plugin_credential_max_ttl_secs)
            .map_err(|e| DispatchError::Permanent(e.to_string()))?;
        let (root_credential, ttl_secs, cred_kind) = match credential_flow {
            Some(spec) => {
                let (cred, ttl) = spec.resolve(org_secrets)?;
                (Some(cred), ttl, spec.credential_kind())
            }
            None => (None, default_ttl, PluginCredentialKind::OAuthAccessToken),
        };
        let cfg = GrpcPluginConfig {
            instance_id: dest.destination_id.clone(),
            organisation_id: org_id.as_str().to_owned(),
            registration: PluginRegistration {
                plugin_id: plugin_id.clone(),
                unix_socket_path: ipc_endpoint.clone(),
                binary_sha256: binary_sha256.clone(),
                signing_identity: signing_identity.clone(),
                credential_kind: cred_kind,
                allowed_egress_hosts: dest.host_constraints.clone(),
            },
            binary_path: PathBuf::from(binary_path),
            settings: settings.clone(),
            capture_ceiling: capture_ceiling.clone(),
            root_credential,
            credential_ttl_secs: ttl_secs,
            egress: egress.clone(),
            extra_args: Vec::new(),
        };
        let platform: Arc<dyn PluginPlatform> = Arc::new(ServerOsPluginPlatform {
            plugin_id: plugin_id.clone(),
        });
        let host = Arc::new(
            GrpcPluginHost::new(cfg, platform)
                .map_err(|e| DispatchError::Permanent(e.to_string()))?,
        );
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert(
                key,
                ManagedPluginEntry {
                    fingerprint: fp,
                    plugin_id: plugin_id.clone(),
                    host: Arc::clone(&host),
                },
            );
        }
        Ok(host)
    }
}

pub(crate) async fn dispatch_grpc_plugin(
    hosts: &GrpcPluginManager,
    org_id: &OrgId,
    dest: &OutboxDestinationSpec,
    org_secrets: &BTreeMap<String, String>,
    egress: &EgressPolicy,
    dispatch: &OutboxDispatchPayload,
    now: Timestamp,
) -> Result<grdr_egress::DeliveryOutcome, DispatchError> {
    let items = build_delivery_items(dispatch, now)?;
    let host = hosts.get_or_build_host(org_id, dest, org_secrets, egress)?;
    let total_bytes: usize = items.iter().map(|i| i.payload_json.len()).sum();
    let req = AdapterDeliverRequest {
        instance_id: dest.destination_id.clone(),
        organisation_id: org_id.as_str().to_owned(),
        items,
    };
    let resp = host.deliver(&req).await.map_err(map_plugin_dispatch_err)?;
    if resp.rejected_count == 0 {
        return Ok(grdr_egress::DeliveryOutcome::Delivered {
            http_status: 200,
            bytes_sent: total_bytes.max(1),
        });
    }
    if resp.retryable {
        return Err(DispatchError::Transient(resp.error_message));
    }
    Err(DispatchError::Permanent(resp.error_message))
}

fn map_plugin_dispatch_err(err: IntegrationError) -> DispatchError {
    match err {
        IntegrationError::Transient(_) | IntegrationError::PluginTransport(_) => {
            DispatchError::Transient(err.to_string())
        }
        other => DispatchError::Permanent(other.to_string()),
    }
}

fn build_delivery_items(
    dispatch: &OutboxDispatchPayload,
    now: Timestamp,
) -> Result<Vec<AdapterDeliveryItem>, DispatchError> {
    match dispatch {
        OutboxDispatchPayload::ExportEnvelopes { envelopes } => envelopes
            .iter()
            .map(|env| {
                let bytes = serde_json::to_vec(env).map_err(DispatchError::from)?;
                Ok(AdapterDeliveryItem {
                    dedup_key: env.dedup_key.clone(),
                    stream: env.stream.as_str().to_owned(),
                    record_id: env.record_id.clone(),
                    revision: env.revision,
                    emitted_at: env.emitted_at.parse::<Timestamp>().unwrap_or(now),
                    payload_json: bytes,
                })
            })
            .collect(),
        OutboxDispatchPayload::GrcEnvelope(env) => {
            let bytes = serde_json::to_vec(env).map_err(DispatchError::from)?;
            Ok(vec![AdapterDeliveryItem {
                dedup_key: env.dedup_key.clone(),
                stream: "grc".to_owned(),
                record_id: env.dedup_key.clone(),
                revision: 1,
                emitted_at: env.collected_at,
                payload_json: bytes,
            }])
        }
        _ => Err(DispatchError::Permanent(
            "unsupported outbox payload for grpc_plugin destination".to_owned(),
        )),
    }
}
