// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Live readiness probe helpers across `GrpcPluginManager` and `OutboxWorker`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use grdr_egress::EgressPolicy;
use grdr_integrations::adapter::{AdapterHealthStatus, IntegrationAdapter as _};
use grdr_integrations::manifest::ConnectorHealth;
use grdr_integrations::plugin_creds::{PluginCredentialKind, PluginRegistration};
use grdr_integrations::plugin_host::{GrpcPluginConfig, GrpcPluginHost, PluginPlatform};
use grdr_ports::OrgId;
use grdr_schema::limits::load_embedded_limits;

use super::OutboxWorker;
use super::deliver::DispatchError;
#[cfg(test)]
use super::dispatch::DestinationRuntimeSnapshot;
use super::dispatch::OutboxDestinationSpec;
use super::plugin::{GrpcPluginManager, ManagedPluginEntry};
use super::plugin_payload::{build_host_cache_digest, sanitize_error_text};
use super::plugin_platform::ServerOsPluginPlatform;
use super::secrets;

type SelectHostResult = Result<
    (Arc<GrpcPluginHost>, Vec<Arc<GrpcPluginHost>>),
    (DispatchError, Vec<Arc<GrpcPluginHost>>),
>;

impl GrpcPluginManager {
    pub(crate) async fn get_or_build_host_async(
        &self,
        org_id: &OrgId,
        dest: &OutboxDestinationSpec,
        org_secrets: &BTreeMap<String, String>,
        egress: &EgressPolicy,
    ) -> Result<Arc<GrpcPluginHost>, DispatchError> {
        let (selected, to_stop) = match self.select_or_build_host(org_id, dest, org_secrets, egress)
        {
            Ok(pair) => pair,
            Err((err, stale)) => {
                for host in stale {
                    let _ = host.stop().await;
                }
                return Err(err);
            }
        };
        for host in to_stop {
            let _ = host.stop().await;
        }
        Ok(selected)
    }

    pub(crate) async fn record_probe_error_async(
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
            let _ = host.stop().await;
        }
        self.set_declared_probe_error(&key, Some(msg.clone()));
        msg
    }

    pub async fn evict_org_hosts_async(&self, org_id: &OrgId) {
        let to_stop = self.take_org_hosts(org_id);
        for host in to_stop {
            let _ = host.stop().await;
        }
    }

    fn select_or_build_host(
        &self,
        org_id: &OrgId,
        dest: &OutboxDestinationSpec,
        org_secrets: &BTreeMap<String, String>,
        egress: &EgressPolicy,
    ) -> SelectHostResult {
        let refs = secrets::secret_refs(dest);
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
                return Ok((Arc::clone(&existing.host), Vec::new()));
            }
        }
        let stale = || {
            self.take_stale_entry(&key, &cache_digest, &fp)
                .into_iter()
                .collect()
        };
        let Some(plugin) = &dest.sink_kind.settings.plugin else {
            return Err((
                DispatchError::Permanent("destination is not a gRPC plugin sink".to_owned()),
                stale(),
            ));
        };
        if egress.host_constraints_blocked() {
            return Err((
                DispatchError::Permanent(
                    "plugin egress policy blocked all hosts after disjoint constraint intersection"
                        .to_owned(),
                ),
                stale(),
            ));
        }
        let default_ttl = match load_embedded_limits() {
            Ok(l) => l.server.integrations.plugin_credential_max_ttl_secs,
            Err(e) => return Err((DispatchError::Permanent(e.to_string()), stale())),
        };
        let (root_credential, ttl_secs, cred_kind) = match &plugin.credential_flow {
            Some(spec) => match spec.resolve(org_secrets) {
                Ok((cred, ttl)) => (Some(cred), ttl, spec.credential_kind()),
                Err(err) => return Err((err, stale())),
            },
            None => (None, default_ttl, PluginCredentialKind::OAuthAccessToken),
        };
        let cfg = GrpcPluginConfig {
            instance_id: dest.destination_id.clone(),
            organisation_id: org_id.as_str().to_owned(),
            registration: PluginRegistration {
                plugin_id: plugin.plugin_id.clone(),
                unix_socket_path: plugin.ipc_endpoint.clone(),
                binary_sha256: plugin.binary_sha256.clone(),
                signing_identity: plugin.signing_identity.clone(),
                credential_kind: cred_kind,
                allowed_egress_hosts: dest.host_constraints.clone(),
            },
            binary_path: PathBuf::from(&plugin.binary_path),
            settings: plugin.settings.clone(),
            capture_ceiling: plugin.capture_ceiling,
            root_credential,
            credential_ttl_secs: ttl_secs,
            egress: egress.clone(),
        };
        let platform: Arc<dyn PluginPlatform> = Arc::new(ServerOsPluginPlatform {
            plugin_id: plugin.plugin_id.clone(),
            pgp_keyring_path: plugin.pgp_keyring_path.as_deref().map(PathBuf::from),
            allow_partial_containment: false,
        });
        let host = match GrpcPluginHost::new(cfg, platform) {
            Ok(h) => Arc::new(h),
            Err(e) => return Err((DispatchError::Permanent(e.to_string()), stale())),
        };
        let mut to_stop = Vec::new();
        let selected = if let Ok(mut guard) = self.entries.lock() {
            let hit = guard.get(&key).is_some_and(|existing| {
                let h = existing.cache_digest == cache_digest;
                #[cfg(test)]
                let h = h || (existing.test_override && existing.route_fingerprint == fp);
                h
            });
            if hit && let Some(existing) = guard.get(&key) {
                to_stop.push(Arc::clone(&host));
                Arc::clone(&existing.host)
            } else {
                if let Some(old) = guard.insert(
                    key.clone(),
                    ManagedPluginEntry {
                        cache_digest,
                        route_fingerprint: fp,
                        plugin_id: plugin.plugin_id.clone(),
                        host: Arc::clone(&host),
                        #[cfg(test)]
                        test_override: false,
                    },
                ) {
                    to_stop.push(old.host);
                }
                host
            }
        } else {
            host
        };
        self.set_declared_probe_error(&key, None);
        Ok((selected, to_stop))
    }

    fn take_stale_entry(
        &self,
        key: &(OrgId, String),
        expected_digest: &str,
        expected_fp: &str,
    ) -> Option<Arc<GrpcPluginHost>> {
        self.entries.lock().ok().and_then(|mut guard| {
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
        })
    }

    /// Supervises plugin hosts on their own task and interval, so a plugin restart never delays
    /// outbox delivery or the live feed.
    pub(crate) fn spawn_supervisor(self: &Arc<Self>, interval: Duration, concurrency: usize) {
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                manager.supervise(concurrency).await;
            }
        });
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
            match self
                .get_or_build_host_async(org_id, spec, org_secrets, policy)
                .await
            {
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
}

impl OutboxWorker {
    pub(crate) async fn probe_plugin_health(
        &self,
        org_id: &OrgId,
        dest_id: &str,
    ) -> Option<AdapterHealthStatus> {
        let _ = self.sync_shared_destinations();
        let (dest, preset_secrets, egress_res) = self
            .engine
            .lock()
            .ok()
            .and_then(|g| {
                let org = g.orgs.get(org_id)?;
                let spec = org.destinations.get(dest_id)?.clone();
                let egress_res = g.egress_policy(org_id, &spec);
                Some((Some(spec), org.secrets.clone(), Some(egress_res)))
            })
            .unwrap_or((None, BTreeMap::new(), None));
        if let Some(Err(err)) = egress_res {
            let msg = self
                .plugin_hosts
                .record_probe_error_async(org_id, dest_id, &err.message)
                .await;
            return Some(AdapterHealthStatus {
                state: ConnectorHealth::Degraded,
                detail: msg,
                uptime_secs: 0,
                delivered_total: 0,
                error_total: 1,
            });
        }
        let egress = egress_res.and_then(Result::ok);
        let org_secrets = match dest.as_ref() {
            Some(spec) => {
                secrets::resolve_destination_secrets(
                    self.secret_stores(),
                    org_id,
                    spec,
                    &preset_secrets,
                )
                .await
            }
            None => BTreeMap::new(),
        };
        self.plugin_hosts
            .probe_destination_health(
                org_id,
                dest_id,
                dest.as_ref(),
                &org_secrets,
                egress.as_ref(),
            )
            .await
    }

    #[cfg(test)]
    pub(crate) async fn probe_destination_health(
        &self,
        org_id: &OrgId,
        dest_id: &str,
    ) -> DestinationRuntimeSnapshot {
        let probed = self.probe_plugin_health(org_id, dest_id).await;
        let mut snapshot = self.snapshot_destination(org_id, dest_id);
        if let Some(status) = probed {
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
        snapshot
    }
}
