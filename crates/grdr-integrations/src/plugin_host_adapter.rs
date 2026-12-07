// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `IntegrationAdapter` implementation and health translation for `GrpcPluginHost`.

use std::time::Instant;

use grdr_proto::canonical::common_types::ProtoTimestamp;
use grdr_proto::canonical::plugin::{
    ActRequest, ConfigEntry, DeliverRequest, DeliveryItem, HealthRequest,
    PluginHealthState as ProtoHealthState, PollRequest,
};
use jiff::Timestamp;

use crate::adapter::{
    AdapterActRequest, AdapterActResponse, AdapterDeliverRequest, AdapterDeliverResponse,
    AdapterFuture, AdapterHealthStatus, AdapterKind, AdapterPollRequest, AdapterPollResponse,
    AdapterPolledEvent, IntegrationAdapter,
};
use crate::manifest::ConnectorHealth;
use crate::plugin_host::{GrpcPluginHost, PluginLifecycleState};

impl IntegrationAdapter for GrpcPluginHost {
    fn adapter_kind(&self) -> AdapterKind {
        AdapterKind::GrpcPlugin
    }

    fn instance_id(&self) -> &str {
        self.instance_id_ref()
    }

    fn deliver<'a>(
        &'a self,
        req: &'a AdapterDeliverRequest,
    ) -> AdapterFuture<'a, AdapterDeliverResponse> {
        Box::pin(async move {
            let client = self.ensure_client().await?;
            let items = req
                .items
                .iter()
                .map(|i| DeliveryItem {
                    dedup_key: i.dedup_key.clone(),
                    stream: i.stream.clone(),
                    record_id: i.record_id.clone(),
                    revision: i.revision,
                    emitted_at: Some(ProtoTimestamp {
                        seconds: i.emitted_at.as_second(),
                        nanos: i.emitted_at.subsec_nanosecond(),
                    }),
                    payload_json: i.payload_json.clone(),
                    export_record: None,
                })
                .collect();
            let resp = match client
                .deliver(DeliverRequest {
                    instance_id: req.instance_id.clone(),
                    organisation_id: req.organisation_id.clone(),
                    items,
                })
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    self.handle_call_error(&err).await;
                    return Err(err);
                }
            };
            self.record_deliver_counts(resp.accepted_count, resp.rejected_count)
                .await;
            Ok(AdapterDeliverResponse {
                accepted_count: resp.accepted_count,
                rejected_count: resp.rejected_count,
                rejected_keys: resp.rejected_keys,
                retryable: resp.retryable,
                error_message: resp.error_message,
            })
        })
    }

    fn poll<'a>(&'a self, req: &'a AdapterPollRequest) -> AdapterFuture<'a, AdapterPollResponse> {
        Box::pin(async move {
            let client = self.ensure_client().await?;
            let resp = match client
                .poll(PollRequest {
                    instance_id: req.instance_id.clone(),
                    organisation_id: req.organisation_id.clone(),
                    cursor: req.cursor.clone(),
                    max_events: req.max_events,
                })
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    self.handle_call_error(&err).await;
                    return Err(err);
                }
            };
            let events = resp
                .events
                .into_iter()
                .map(|ev| {
                    let observed_at = ev
                        .observed_at
                        .and_then(|ts| Timestamp::new(ts.seconds, ts.nanos).ok())
                        .unwrap_or(Timestamp::UNIX_EPOCH);
                    AdapterPolledEvent {
                        event_id: ev.event_id,
                        source_kind: ev.source_kind,
                        observed_at,
                        payload_json: ev.payload_json,
                    }
                })
                .collect();
            Ok(AdapterPollResponse {
                events,
                next_cursor: resp.next_cursor,
                has_more: resp.has_more,
            })
        })
    }

    fn act<'a>(&'a self, req: &'a AdapterActRequest) -> AdapterFuture<'a, AdapterActResponse> {
        Box::pin(async move {
            let client = self.ensure_client().await?;
            let parameters = req
                .parameters
                .iter()
                .map(|(k, v)| ConfigEntry {
                    key: k.clone(),
                    value: v.clone(),
                })
                .collect();
            let resp = match client
                .act(ActRequest {
                    instance_id: req.instance_id.clone(),
                    organisation_id: req.organisation_id.clone(),
                    action_kind: req.action_kind.clone(),
                    target_ref: req.target_ref.clone(),
                    parameters,
                    idempotency_key: req.idempotency_key.clone(),
                })
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    self.handle_call_error(&err).await;
                    return Err(err);
                }
            };
            Ok(AdapterActResponse {
                succeeded: resp.succeeded,
                external_action_id: resp.external_action_id,
                summary: resp.summary,
                retryable: resp.retryable,
            })
        })
    }

    fn health<'a>(&'a self) -> AdapterFuture<'a, AdapterHealthStatus> {
        Box::pin(async move {
            let (client_opt, local_state, local_detail, local_delivered, local_errors, uptime) =
                self.inspect_runtime_health(Instant::now()).await;
            match (&local_state, client_opt) {
                (PluginLifecycleState::Healthy, Some(client)) => {
                    match client
                        .health(HealthRequest {
                            instance_id: self.instance_id_ref().to_owned(),
                        })
                        .await
                    {
                        Ok(resp) => {
                            let status = AdapterHealthStatus {
                                state: map_proto_health(resp.state),
                                detail: resp.detail,
                                uptime_secs: resp
                                    .uptime
                                    .and_then(|d| u64::try_from(d.seconds.max(0)).ok())
                                    .unwrap_or(uptime),
                                delivered_total: resp.delivered_total.max(local_delivered),
                                error_total: resp.error_total.max(local_errors),
                            };
                            self.update_status_snapshot(status.clone());
                            Ok(status)
                        }
                        Err(err) => {
                            self.handle_call_error(&err).await;
                            let status = AdapterHealthStatus {
                                state: ConnectorHealth::Degraded,
                                detail: err.to_string(),
                                uptime_secs: uptime,
                                delivered_total: local_delivered,
                                error_total: local_errors.saturating_add(1),
                            };
                            self.update_status_snapshot(status.clone());
                            Ok(status)
                        }
                    }
                }
                _ => {
                    let status = AdapterHealthStatus {
                        state: lifecycle_to_connector_health(&local_state),
                        detail: local_detail,
                        uptime_secs: uptime,
                        delivered_total: local_delivered,
                        error_total: local_errors,
                    };
                    self.update_status_snapshot(status.clone());
                    Ok(status)
                }
            }
        })
    }
}

#[must_use]
pub const fn lifecycle_to_connector_health(state: &PluginLifecycleState) -> ConnectorHealth {
    match state {
        PluginLifecycleState::Stopped => ConnectorHealth::Paused,
        PluginLifecycleState::Starting | PluginLifecycleState::DegradedRestarting { .. } => {
            ConnectorHealth::Degraded
        }
        PluginLifecycleState::Healthy => ConnectorHealth::Healthy,
        PluginLifecycleState::Failing { .. } => ConnectorHealth::Failing,
        PluginLifecycleState::Misconfigured { .. } => ConnectorHealth::Misconfigured,
    }
}

fn map_proto_health(raw: i32) -> ConnectorHealth {
    match ProtoHealthState::try_from(raw) {
        Ok(ProtoHealthState::Healthy) => ConnectorHealth::Healthy,
        Ok(ProtoHealthState::Lagging) => ConnectorHealth::Lagging,
        Ok(ProtoHealthState::Failing) => ConnectorHealth::Failing,
        Ok(ProtoHealthState::Paused) => ConnectorHealth::Paused,
        Ok(ProtoHealthState::Misconfigured) => ConnectorHealth::Misconfigured,
        Ok(ProtoHealthState::AtRisk) => ConnectorHealth::AtRisk,
        _ => ConnectorHealth::Degraded,
    }
}
