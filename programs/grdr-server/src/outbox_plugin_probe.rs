// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Live readiness probe helpers across `GrpcPluginManager` and `OutboxWorker`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use grdr_egress::EgressPolicy;
use grdr_integrations::adapter::{AdapterHealthStatus, IntegrationAdapter as _};
use grdr_integrations::manifest::ConnectorHealth;
use grdr_ports::OrgId;

use super::OutboxWorker;
use super::deliver::DispatchError;
#[cfg(test)]
use super::dispatch::DestinationRuntimeSnapshot;
use super::dispatch::OutboxDestinationSpec;
use super::plugin::GrpcPluginManager;
use super::plugin_payload::sanitize_error_text;
use super::secrets;

impl GrpcPluginManager {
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
                .record_probe_error(org_id, dest_id, &err.message);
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
