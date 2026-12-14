// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Out-of-process gRPC plugin supervisor registry and destination health mapping for `grdr-server`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use grdr_egress::EgressPolicy;
use grdr_integrations::adapter::{AdapterDeliverRequest, AdapterHealthStatus, IntegrationAdapter};
use grdr_integrations::manifest::ConnectorHealth;
use grdr_integrations::plugin_creds::{PluginCredentialKind, PluginRegistration};
use grdr_integrations::plugin_host::{GrpcPluginConfig, GrpcPluginHost, PluginPlatform};
use grdr_ports::OrgId;
use grdr_schema::limits::load_embedded_limits;
use jiff::Timestamp;

use super::deliver::DispatchError;
use super::dispatch::{
    DestinationRuntimeSnapshot, OutboxDestinationSpec, OutboxDispatchPayload, OutboxSinkKind,
};
pub use super::plugin_creds::GrpcPluginCredentialSpec;
use super::plugin_creds::{DeclaredPluginEntry, map_plugin_dispatch_err, undeclared_host_status};
use super::plugin_payload::{build_delivery_items, build_host_cache_digest, sanitize_error_text};
use super::plugin_platform::ServerOsPluginPlatform;
use super::secrets::secret_refs;

pub(super) struct ManagedPluginEntry {
    pub(super) cache_digest: String,
    pub(super) route_fingerprint: String,
    pub(super) plugin_id: String,
    pub(super) host: Arc<GrpcPluginHost>,
    #[cfg(test)]
    pub(super) test_override: bool,
}

#[derive(Default)]
pub(crate) struct GrpcPluginManager {
    declared: Mutex<BTreeMap<(OrgId, String), DeclaredPluginEntry>>,
    pub(super) entries: Mutex<BTreeMap<(OrgId, String), ManagedPluginEntry>>,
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
            pgp_keyring_path,
            credential_flow,
            settings,
            capture_ceiling,
        } = &dest.sink_kind
        else {
            self.evict_stale_entry(&key, &cache_digest, &fp);
            return Err(DispatchError::Permanent(
                "destination is not a gRPC plugin sink".to_owned(),
            ));
        };

        if egress.host_constraints_blocked() {
            self.evict_stale_entry(&key, &cache_digest, &fp);
            return Err(DispatchError::Permanent(
                "plugin egress policy blocked all hosts after disjoint constraint intersection"
                    .to_owned(),
            ));
        }

        let default_ttl = match load_embedded_limits() {
            Ok(l) => l.server.integrations.plugin_credential_max_ttl_secs,
            Err(e) => {
                self.evict_stale_entry(&key, &cache_digest, &fp);
                return Err(DispatchError::Permanent(e.to_string()));
            }
        };
        let (root_credential, ttl_secs, cred_kind) = match credential_flow {
            Some(spec) => match spec.resolve(org_secrets) {
                Ok((cred, ttl)) => (Some(cred), ttl, spec.credential_kind()),
                Err(err) => {
                    self.evict_stale_entry(&key, &cache_digest, &fp);
                    return Err(err);
                }
            },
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
            pgp_keyring_path: pgp_keyring_path.as_deref().map(PathBuf::from),
        });
        let host = match GrpcPluginHost::new(cfg, platform) {
            Ok(h) => Arc::new(h),
            Err(e) => {
                self.evict_stale_entry(&key, &cache_digest, &fp);
                return Err(DispatchError::Permanent(e.to_string()));
            }
        };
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

    pub(crate) fn record_probe_error(
        &self,
        org_id: &OrgId,
        dest_id: &str,
        raw_err: &str,
    ) -> String {
        let key = (org_id.clone(), dest_id.to_owned());
        let msg = sanitize_error_text(raw_err);
        let removed = self
            .entries
            .lock()
            .ok()
            .and_then(|mut g| g.remove(&key))
            .map(|e| e.host);
        if let Some(host) = removed {
            let _ = host.stop_sync();
        }
        self.set_declared_probe_error(&key, Some(msg.clone()));
        msg
    }

    fn evict_stale_entry(&self, key: &(OrgId, String), expected_digest: &str, expected_fp: &str) {
        let removed = self.entries.lock().ok().and_then(|mut guard| {
            let existing = guard.get(key)?;
            let keep = existing.cache_digest == expected_digest;
            #[cfg(test)]
            let keep =
                keep || (existing.test_override && existing.route_fingerprint == expected_fp);
            #[cfg(not(test))]
            let _ = expected_fp;
            if keep {
                None
            } else {
                guard.remove(key).map(|e| e.host)
            }
        });
        if let Some(host) = removed {
            let _ = host.stop_sync();
        }
    }

    pub(super) fn set_declared_probe_error(&self, key: &(OrgId, String), error: Option<String>) {
        if let Ok(mut declared) = self.declared.lock()
            && let Some(entry) = declared.get_mut(key)
        {
            entry.probe_error = error;
        }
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
