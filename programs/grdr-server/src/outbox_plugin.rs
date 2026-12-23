// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Out-of-process gRPC plugin supervisor registry and destination health mapping for `grdr-server`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use grdr_egress::EgressPolicy;
use grdr_integrations::adapter::{AdapterDeliverRequest, AdapterHealthStatus, IntegrationAdapter};
use grdr_integrations::manifest::ConnectorHealth;
use grdr_integrations::plugin_host::GrpcPluginHost;
use grdr_ports::OrgId;
use jiff::Timestamp;

use super::deliver::DispatchError;
use super::dispatch::{DestinationRuntimeSnapshot, OutboxDestinationSpec, OutboxDispatchPayload};
use super::plugin_creds::{DeclaredPluginEntry, map_plugin_dispatch_err, undeclared_host_status};
pub use super::plugin_creds::{GrpcPluginCredentialSpec, GrpcPluginSpec};
use super::plugin_payload::{build_delivery_items, sanitize_error_text};

pub(super) struct ManagedPluginEntry {
    pub(super) cache_digest: String,
    pub(super) route_fingerprint: String,
    pub(super) plugin_id: String,
    pub(super) host: Arc<GrpcPluginHost>,
    #[cfg(test)]
    pub(super) test_override: bool,
}

#[derive(Default)]
pub struct GrpcPluginManager {
    pub(super) declared: Mutex<BTreeMap<(OrgId, String), DeclaredPluginEntry>>,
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
    pub fn sync_destination(&self, org_id: &OrgId, spec: &OutboxDestinationSpec) {
        let key = (org_id.clone(), spec.destination_id.clone());
        let mut to_stop = Vec::new();
        match &spec.sink_kind.settings.plugin {
            Some(plugin) => {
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
                            plugin_id: plugin.plugin_id.clone(),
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
            None => {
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
                let Some(plugin) = &spec.sink_kind.settings.plugin else {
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
                        plugin_id: plugin.plugin_id.clone(),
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

    pub fn evict_org_hosts(&self, org_id: &OrgId) {
        for host in self.take_org_hosts(org_id) {
            let _ = host.stop_sync();
        }
    }

    pub(super) fn take_org_hosts(&self, org_id: &OrgId) -> Vec<Arc<GrpcPluginHost>> {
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
        to_stop
    }

    /// Runs one supervision step on every host so idle crashed plugins are noticed and restarted.
    /// Hosts are stepped concurrently, at most `limit` at a time, so one slow launch never holds
    /// back another organisation's plugin.
    pub(crate) async fn supervise(&self, limit: usize) {
        use futures_util::StreamExt as _;

        let hosts: Vec<Arc<GrpcPluginHost>> = self
            .entries
            .lock()
            .map(|g| g.values().map(|e| Arc::clone(&e.host)).collect())
            .unwrap_or_default();
        futures_util::stream::iter(hosts)
            .for_each_concurrent(limit.max(1), |host| async move {
                host.supervise_tick().await;
            })
            .await;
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

    pub(super) fn set_declared_probe_error(&self, key: &(OrgId, String), error: Option<String>) {
        if let Ok(mut declared) = self.declared.lock()
            && let Some(entry) = declared.get_mut(key)
        {
            entry.probe_error = error;
        }
    }
}

pub async fn dispatch_grpc_plugin(
    hosts: &GrpcPluginManager,
    org_id: &OrgId,
    dest: &OutboxDestinationSpec,
    org_secrets: &BTreeMap<String, String>,
    egress: &EgressPolicy,
    dispatch: &OutboxDispatchPayload,
    now: Timestamp,
) -> Result<grdr_egress::DeliveryOutcome, DispatchError> {
    let items = build_delivery_items(dispatch, dest, now)?;
    let host = hosts
        .get_or_build_host_async(org_id, dest, org_secrets, egress)
        .await?;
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
