// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `IntegrationAdapter` implementation, `DescribeResponse` checks, and health translation.

use std::net::IpAddr;
use std::time::Instant;

use grdr_egress::{is_valid_dns_suffix, matches_dns_suffix};
use grdr_proto::canonical::common_types::ProtoTimestamp;
use grdr_proto::canonical::plugin::{
    ActRequest, ConfigEntry, DeliverRequest, DeliveryItem, DescribeResponse, HealthRequest,
    PluginHealthState as ProtoHealthState, PollRequest,
};
use jiff::Timestamp;

use crate::IntegrationError;
use crate::adapter::{
    AdapterActRequest, AdapterActResponse, AdapterDeliverRequest, AdapterDeliverResponse,
    AdapterFuture, AdapterHealthStatus, AdapterKind, AdapterPollRequest, AdapterPollResponse,
    AdapterPolledEvent, IntegrationAdapter, validate_adapter_scope,
};
use crate::manifest::ConnectorHealth;
use crate::plugin_creds::PluginCredentialKind;
use crate::plugin_grpc::sanitize_plugin_text;
use crate::plugin_host::{GrpcPluginConfig, GrpcPluginHost, PluginLifecycleState};

const KNOWN_PLUGIN_CAPABILITIES: &[&str] = &[
    "deliver",
    "poll",
    "act",
    "health",
    "credential",
    "transform",
    "plan",
    "apply",
];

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
            validate_adapter_scope(
                self.organisation_id_ref(),
                self.instance_id_ref(),
                &req.organisation_id,
                &req.instance_id,
                "grpc plugin deliver",
            )?;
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
                    export_record: i.export_record.clone(),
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
            let error_message = sanitize_plugin_text(&resp.error_message, self.error_max_chars());
            Ok(AdapterDeliverResponse {
                accepted_count: resp.accepted_count,
                rejected_count: resp.rejected_count,
                rejected_keys: resp.rejected_keys,
                retryable: resp.retryable,
                error_message,
            })
        })
    }

    fn poll<'a>(&'a self, req: &'a AdapterPollRequest) -> AdapterFuture<'a, AdapterPollResponse> {
        Box::pin(async move {
            validate_adapter_scope(
                self.organisation_id_ref(),
                self.instance_id_ref(),
                &req.organisation_id,
                &req.instance_id,
                "grpc plugin poll",
            )?;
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
            self.record_verified_work().await;
            let events = resp
                .events
                .into_iter()
                .map(|ev| {
                    let ts = ev.observed_at.ok_or_else(|| {
                        IntegrationError::MalformedPayload(format!(
                            "polled event `{}` missing observed_at",
                            ev.event_id
                        ))
                    })?;
                    let observed_at = Timestamp::new(ts.seconds, ts.nanos).map_err(|_| {
                        IntegrationError::MalformedPayload(format!(
                            "polled event `{}` has invalid observed_at",
                            ev.event_id
                        ))
                    })?;
                    Ok(AdapterPolledEvent {
                        event_id: ev.event_id,
                        source_kind: ev.source_kind,
                        observed_at,
                        payload_json: ev.payload_json,
                    })
                })
                .collect::<Result<Vec<_>, IntegrationError>>()?;
            Ok(AdapterPollResponse {
                events,
                next_cursor: resp.next_cursor,
                has_more: resp.has_more,
            })
        })
    }

    fn act<'a>(&'a self, req: &'a AdapterActRequest) -> AdapterFuture<'a, AdapterActResponse> {
        Box::pin(async move {
            validate_adapter_scope(
                self.organisation_id_ref(),
                self.instance_id_ref(),
                &req.organisation_id,
                &req.instance_id,
                "grpc plugin act",
            )?;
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
            self.record_verified_work().await;
            let summary = sanitize_plugin_text(&resp.summary, self.error_max_chars());
            Ok(AdapterActResponse {
                succeeded: resp.succeeded,
                external_action_id: resp.external_action_id,
                summary,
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
                                detail: sanitize_plugin_text(&resp.detail, self.error_max_chars()),
                                uptime_secs: uptime,
                                delivered_total: local_delivered,
                                error_total: local_errors,
                            };
                            let status = self.record_remote_health(resp.state, status).await;
                            Ok(status)
                        }
                        Err(err) => Ok(self.handle_health_error(&err, false).await),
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

pub fn validate_describe_response(
    describe: &DescribeResponse,
    config: &GrpcPluginConfig,
) -> Result<(), IntegrationError> {
    if describe.plugin_id != config.registration.plugin_id {
        return Err(IntegrationError::PluginBinaryUntrusted(format!(
            "plugin reported id `{}` != configured `{}`",
            describe.plugin_id, config.registration.plugin_id
        )));
    }
    if describe.capabilities.is_empty() {
        return Err(IntegrationError::InvalidManifest(format!(
            "plugin `{}` declared no capabilities",
            describe.plugin_id
        )));
    }
    for cap in &describe.capabilities {
        if !KNOWN_PLUGIN_CAPABILITIES.contains(&cap.as_str()) {
            return Err(IntegrationError::InvalidManifest(format!(
                "plugin `{}` declared unknown capability `{cap}`",
                describe.plugin_id
            )));
        }
    }
    for &raw_kind in &describe.supported_credentials {
        let _ = PluginCredentialKind::from_proto(raw_kind)?;
    }
    if config.root_credential.is_some() {
        let expected_proto = config.registration.credential_kind.to_proto() as i32;
        if !describe.supported_credentials.contains(&expected_proto) {
            return Err(IntegrationError::InvalidManifest(format!(
                "plugin `{}` does not support configured credential kind {:?}",
                describe.plugin_id, config.registration.credential_kind
            )));
        }
    }
    validate_declared_egress_hosts(
        &describe.plugin_id,
        &describe.allowed_egress_hosts,
        &config.registration.allowed_egress_hosts,
        config.egress.host_constraints(),
        config.egress.host_constraints_blocked(),
    )
}

fn validate_declared_egress_hosts(
    plugin_id: &str,
    declared: &[String],
    reg_allowed: &[String],
    org_constraints: &[String],
    org_constraints_blocked: bool,
) -> Result<(), IntegrationError> {
    if org_constraints_blocked {
        return Err(IntegrationError::PluginBinaryUntrusted(format!(
            "plugin `{plugin_id}` egress policy blocked all hosts after disjoint constraint intersection"
        )));
    }
    for raw_host in declared {
        let trimmed = raw_host.trim();
        let valid_target = trimmed.parse::<IpAddr>().is_ok() || is_valid_dns_suffix(trimmed);
        if !valid_target {
            return Err(IntegrationError::InvalidManifest(format!(
                "plugin `{plugin_id}` declared invalid allowed_egress_host `{raw_host}`"
            )));
        }
        if !reg_allowed.is_empty() && !host_matches_allowlist(trimmed, reg_allowed) {
            return Err(IntegrationError::PluginBinaryUntrusted(format!(
                "plugin `{plugin_id}` declared unapproved egress host `{raw_host}`"
            )));
        }
        if !org_constraints.is_empty() && !host_matches_allowlist(trimmed, org_constraints) {
            return Err(IntegrationError::PluginBinaryUntrusted(format!(
                "plugin `{plugin_id}` egress host `{raw_host}` blocked by org policy"
            )));
        }
    }
    Ok(())
}

fn host_matches_allowlist(host: &str, allowlist: &[String]) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return allowlist
            .iter()
            .filter_map(|item| item.trim().parse::<IpAddr>().ok())
            .any(|allowed_ip| allowed_ip == ip);
    }
    allowlist
        .iter()
        .any(|suffix| matches_dns_suffix(host, suffix))
}

#[must_use]
pub fn lifecycle_to_connector_health(state: &PluginLifecycleState) -> ConnectorHealth {
    match state {
        PluginLifecycleState::Healthy => ConnectorHealth::Healthy,
        PluginLifecycleState::Starting | PluginLifecycleState::DegradedRestarting { .. } => {
            ConnectorHealth::Degraded
        }
        PluginLifecycleState::Failing { .. } => ConnectorHealth::Failing,
        PluginLifecycleState::Stopped => ConnectorHealth::Paused,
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
        Ok(ProtoHealthState::Degraded | ProtoHealthState::Unspecified) | Err(_) => {
            ConnectorHealth::Degraded
        }
    }
}
