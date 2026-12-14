// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Out-of-process gRPC plugin supervisor registry and destination health mapping for `grdr-server`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use grdr_egress::EgressPolicy;
use grdr_integrations::IntegrationError;
use grdr_integrations::adapter::{AdapterDeliverRequest, AdapterHealthStatus, IntegrationAdapter};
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
use super::plugin_payload::{build_delivery_items, build_host_cache_digest, sanitize_error_text};
use super::plugin_platform::ServerOsPluginPlatform;
use super::secrets::secret_refs;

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

#[derive(Clone)]
struct DeclaredPluginEntry {
    route_fingerprint: String,
    plugin_id: String,
    spec: OutboxDestinationSpec,
    probe_error: Option<String>,
}

struct ManagedPluginEntry {
    cache_digest: String,
    route_fingerprint: String,
    plugin_id: String,
    host: Arc<GrpcPluginHost>,
    #[cfg(test)]
    test_override: bool,
}

#[derive(Default)]
pub(crate) struct GrpcPluginManager {
    declared: Mutex<BTreeMap<(OrgId, String), DeclaredPluginEntry>>,
    entries: Mutex<BTreeMap<(OrgId, String), ManagedPluginEntry>>,
}

impl Drop for GrpcPluginManager {
    fn drop(&mut self) {
        let hosts: Vec<Arc<GrpcPluginHost>> = self
            .entries
            .lock()
            .map(|mut guard| {
                std::mem::take(&mut *guard)
                    .into_values()
                    .map(|entry| entry.host)
                    .collect()
            })
            .unwrap_or_default();
        for host in hosts {
            let _ = host.stop_sync();
        }
    }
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
        let mut to_stop = Vec::new();
        match &spec.sink_kind {
            OutboxSinkKind::GrpcPlugin { plugin_id, .. } => {
                let fp = spec.route_fingerprint();
                if let Ok(mut declared) = self.declared.lock() {
                    let prev_err = declared
                        .get(&key)
                        .filter(|d| d.route_fingerprint == fp)
                        .and_then(|d| d.probe_error.clone());
                    declared.insert(
                        key.clone(),
                        DeclaredPluginEntry {
                            route_fingerprint: fp.clone(),
                            plugin_id: plugin_id.clone(),
                            spec: spec.clone(),
                            probe_error: prev_err,
                        },
                    );
                }
                if let Ok(mut entries) = self.entries.lock()
                    && entries
                        .get(&key)
                        .is_some_and(|existing| existing.route_fingerprint != fp)
                    && let Some(removed) = entries.remove(&key)
                {
                    to_stop.push(removed.host);
                }
            }
            _ => {
                if let Ok(mut declared) = self.declared.lock() {
                    declared.remove(&key);
                }
                if let Ok(mut entries) = self.entries.lock()
                    && let Some(removed) = entries.remove(&key)
                {
                    to_stop.push(removed.host);
                }
            }
        }
        for host in to_stop {
            let _ = host.stop_sync();
        }
    }

    pub(crate) fn sync_all_destinations(&self, destinations: &[(OrgId, OutboxDestinationSpec)]) {
        let mut next_declared = BTreeMap::new();
        {
            let Ok(old_declared) = self.declared.lock() else {
                return;
            };
            for (org_id, spec) in destinations {
                let OutboxSinkKind::GrpcPlugin { plugin_id, .. } = &spec.sink_kind else {
                    continue;
                };
                let key = (org_id.clone(), spec.destination_id.clone());
                let fp = spec.route_fingerprint();
                let prev_err = old_declared
                    .get(&key)
                    .filter(|d| d.route_fingerprint == fp)
                    .and_then(|d| d.probe_error.clone());
                next_declared.insert(
                    key,
                    DeclaredPluginEntry {
                        route_fingerprint: fp,
                        plugin_id: plugin_id.clone(),
                        spec: spec.clone(),
                        probe_error: prev_err,
                    },
                );
            }
        }
        if let Ok(mut declared) = self.declared.lock() {
            *declared = next_declared.clone();
        }
        let mut to_stop = Vec::new();
        if let Ok(mut entries) = self.entries.lock() {
            let existing = std::mem::take(&mut *entries);
            for (key, entry) in existing {
                let keep = next_declared
                    .get(&key)
                    .is_some_and(|d| d.route_fingerprint == entry.route_fingerprint);
                if keep {
                    entries.insert(key, entry);
                } else {
                    to_stop.push(entry.host);
                }
            }
        }
        for host in to_stop {
            let _ = host.stop_sync();
        }
    }

    pub(crate) fn evict_org_hosts(&self, org_id: &OrgId) {
        let mut to_stop = Vec::new();
        if let Ok(mut entries) = self.entries.lock() {
            let existing = std::mem::take(&mut *entries);
            for (key, entry) in existing {
                if &key.0 == org_id {
                    to_stop.push(entry.host);
                } else {
                    entries.insert(key, entry);
                }
            }
        }
        for host in to_stop {
            let _ = host.stop_sync();
        }
    }

    pub(crate) fn apply_snapshot_health(
        &self,
        org_id: &OrgId,
        dest_id: &str,
        snapshot: &mut DestinationRuntimeSnapshot,
    ) {
        let key = (org_id.clone(), dest_id.to_owned());
        let host = self
            .entries
            .lock()
            .ok()
            .and_then(|g| g.get(&key).map(|e| Arc::clone(&e.host)));
        let Some(host) = host else {
            if let Ok(declared) = self.declared.lock()
                && let Some(entry) = declared.get(&key)
            {
                let status = undeclared_host_status(entry);
                snapshot.plugin_health = Some(status.state);
                if snapshot.last_error.is_none()
                    && let Some(err) = &entry.probe_error
                {
                    snapshot.last_error = Some(err.clone());
                }
            }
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
        ) && snapshot.last_error.is_none()
        {
            snapshot.last_error = Some(sanitize_error_text(&status.detail));
        }
    }

    pub(crate) fn integration_snapshots_for_org(
        &self,
        org_id: &OrgId,
    ) -> Vec<(String, String, AdapterHealthStatus)> {
        let active: BTreeMap<String, (String, AdapterHealthStatus)> = self
            .entries
            .lock()
            .map(|g| {
                g.iter()
                    .filter(|((o, _), _)| o == org_id)
                    .map(|((_, dest_id), entry)| {
                        (
                            dest_id.clone(),
                            (entry.plugin_id.clone(), entry.host.snapshot_health()),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut merged = active;
        if let Ok(declared) = self.declared.lock() {
            for ((o, dest_id), entry) in declared.iter() {
                if o == org_id && !merged.contains_key(dest_id) {
                    merged.insert(
                        dest_id.clone(),
                        (entry.plugin_id.clone(), undeclared_host_status(entry)),
                    );
                }
            }
        }
        merged
            .into_iter()
            .map(|(dest_id, (plugin_id, status))| (dest_id, plugin_id, status))
            .collect()
    }

    pub(crate) async fn probe_destination_health(
        &self,
        org_id: &OrgId,
        dest_id: &str,
        dest: Option<&OutboxDestinationSpec>,
        org_secrets: &BTreeMap<String, String>,
        egress: Option<&EgressPolicy>,
    ) -> Option<AdapterHealthStatus> {
        let key = (org_id.clone(), dest_id.to_owned());
        let existing_host = self.entries.lock().ok().and_then(|g| {
            let entry = g.get(&key)?;
            #[cfg(test)]
            if entry.test_override {
                return Some(Arc::clone(&entry.host));
            }
            if dest.is_none() || egress.is_none() {
                return Some(Arc::clone(&entry.host));
            }
            None
        });
        let host = if let Some(h) = existing_host {
            h
        } else if let (Some(spec), Some(policy)) = (dest, egress) {
            match self.get_or_build_host(org_id, spec, org_secrets, policy) {
                Ok(h) => {
                    self.set_declared_probe_error(&key, None);
                    h
                }
                Err(err) => {
                    let raw = match &err {
                        DispatchError::Transient(m)
                        | DispatchError::Permanent(m)
                        | DispatchError::SecretUnresolved(m) => m.as_str(),
                    };
                    let msg = sanitize_error_text(raw);
                    self.set_declared_probe_error(&key, Some(msg.clone()));
                    return Some(AdapterHealthStatus {
                        state: ConnectorHealth::Degraded,
                        detail: msg,
                        uptime_secs: 0,
                        delivered_total: 0,
                        error_total: 1,
                    });
                }
            }
        } else {
            return None;
        };

        if host.start_or_recover().await.is_err() {
            return Some(host.snapshot_health());
        }
        match host.health().await {
            Ok(h) => Some(h),
            Err(_) => Some(host.snapshot_health()),
        }
    }

    #[cfg(test)]
    pub(crate) fn insert_test_host(
        &self,
        org_id: &OrgId,
        spec: &OutboxDestinationSpec,
        plugin_id: &str,
        host: Arc<GrpcPluginHost>,
    ) {
        let key = (org_id.clone(), spec.destination_id.clone());
        let fp = spec.route_fingerprint();
        if let Ok(mut declared) = self.declared.lock() {
            declared.insert(
                key.clone(),
                DeclaredPluginEntry {
                    route_fingerprint: fp.clone(),
                    plugin_id: plugin_id.to_owned(),
                    spec: spec.clone(),
                    probe_error: None,
                },
            );
        }
        let mut stopped_old = None;
        if let Ok(mut guard) = self.entries.lock() {
            stopped_old = guard.insert(
                key,
                ManagedPluginEntry {
                    cache_digest: fp.clone(),
                    route_fingerprint: fp,
                    plugin_id: plugin_id.to_owned(),
                    host,
                    test_override: true,
                },
            );
        }
        if let Some(old) = stopped_old {
            let _ = old.host.stop_sync();
        }
    }

    pub(crate) fn get_or_build_host(
        &self,
        org_id: &OrgId,
        dest: &OutboxDestinationSpec,
        org_secrets: &BTreeMap<String, String>,
        egress: &EgressPolicy,
    ) -> Result<Arc<GrpcPluginHost>, DispatchError> {
        let refs = secret_refs(dest);
        let cache_digest = build_host_cache_digest(dest, &refs, org_secrets, egress);
        let fp = dest.route_fingerprint();
        let key = (org_id.clone(), dest.destination_id.clone());
        if let Ok(guard) = self.entries.lock()
            && let Some(existing) = guard.get(&key)
        {
            let hit = existing.cache_digest == cache_digest;
            #[cfg(test)]
            let hit = hit || (existing.test_override && existing.route_fingerprint == fp);
            if hit {
                return Ok(Arc::clone(&existing.host));
            }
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
        let mut to_stop = None;
        let selected = if let Ok(mut guard) = self.entries.lock() {
            if let Some(existing) = guard.get(&key) {
                let hit = existing.cache_digest == cache_digest;
                #[cfg(test)]
                let hit = hit || (existing.test_override && existing.route_fingerprint == fp);
                if hit {
                    to_stop = Some(Arc::clone(&host));
                    Arc::clone(&existing.host)
                } else {
                    to_stop = guard
                        .insert(
                            key.clone(),
                            ManagedPluginEntry {
                                cache_digest,
                                route_fingerprint: fp,
                                plugin_id: plugin_id.clone(),
                                host: Arc::clone(&host),
                                #[cfg(test)]
                                test_override: false,
                            },
                        )
                        .map(|old| old.host);
                    host
                }
            } else {
                guard.insert(
                    key.clone(),
                    ManagedPluginEntry {
                        cache_digest,
                        route_fingerprint: fp,
                        plugin_id: plugin_id.clone(),
                        host: Arc::clone(&host),
                        #[cfg(test)]
                        test_override: false,
                    },
                );
                host
            }
        } else {
            host
        };
        if let Some(old_host) = to_stop {
            let _ = old_host.stop_sync();
        }
        self.set_declared_probe_error(&key, None);
        Ok(selected)
    }

    fn set_declared_probe_error(&self, key: &(OrgId, String), error: Option<String>) {
        if let Ok(mut declared) = self.declared.lock()
            && let Some(entry) = declared.get_mut(key)
        {
            entry.probe_error = error;
        }
    }
}

fn undeclared_host_status(entry: &DeclaredPluginEntry) -> AdapterHealthStatus {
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

pub(crate) async fn dispatch_grpc_plugin(
    hosts: &GrpcPluginManager,
    org_id: &OrgId,
    dest: &OutboxDestinationSpec,
    org_secrets: &BTreeMap<String, String>,
    egress: &EgressPolicy,
    dispatch: &OutboxDispatchPayload,
    now: Timestamp,
) -> Result<grdr_egress::DeliveryOutcome, DispatchError> {
    let items = build_delivery_items(dispatch, dest, now)?;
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
    let msg = sanitize_error_text(&resp.error_message);
    if resp.retryable {
        return Err(DispatchError::Transient(msg));
    }
    Err(DispatchError::Permanent(msg))
}

fn map_plugin_dispatch_err(err: IntegrationError) -> DispatchError {
    let msg = sanitize_error_text(&err.to_string());
    match err {
        IntegrationError::Transient(_) | IntegrationError::PluginTransport(_) => {
            DispatchError::Transient(msg)
        }
        _ => DispatchError::Permanent(msg),
    }
}
