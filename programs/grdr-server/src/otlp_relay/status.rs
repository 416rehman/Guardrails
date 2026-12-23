// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the Console shows about OTLP fan-out, read from the intake and the outbox as they are
//! now: the collectors an organisation declared, whether telemetry export is allowed, and the
//! spans accepted in the last 24 hours.

use std::net::IpAddr;

use grdr_model::OtlpFanoutConfig;
use grdr_ports::OrgId;
use jiff::Timestamp;
use url::{Host, Url};

use crate::store::AppState;
use crate::store::outbox::OutboxWorker;

const LOOPBACK_NAME: &str = "localhost";
/// The server offers OTLP/HTTP only; the gRPC port reads zero so no endpoint is shown for it.
const GRPC_NOT_OFFERED: u16 = 0;

impl AppState {
    /// Whether the operator ceiling and the organisation setting both allow telemetry export.
    pub(crate) async fn telemetry_export_allowed(&self) -> bool {
        let guard = self.inner.read().await;
        guard
            .operator_ceiling()
            .telemetry_export(guard.otlp_config.enabled)
    }

    /// The fan-out as it stands for `org_id`. It reads as enabled only when export is allowed and
    /// at least one collector can receive batches, so the Console never reports a fan-out that
    /// would drop what it is sent.
    pub(crate) async fn otlp_fanout_status(&self, org_id: &str) -> OtlpFanoutConfig {
        let allowed = self.telemetry_export_allowed().await;
        let (targets, accepted_spans_24h) = self.relay_targets_and_spans(org_id);
        let (bind_address, http_port) = self.intake_address();
        OtlpFanoutConfig {
            enabled: allowed && !targets.is_empty(),
            grpc_port: GRPC_NOT_OFFERED,
            http_port,
            loopback_only: is_loopback(&bind_address),
            bind_address,
            downstream_targets: targets,
            accepted_spans_24h,
        }
    }

    /// The collectors of `org_id` as scheme, host and port (the rest of a destination's address
    /// can carry a credential and is never shown), and the spans handed to them in the last 24
    /// hours.
    fn relay_targets_and_spans(&self, org_id: &str) -> (Vec<String>, u64) {
        let found = OrgId::new(org_id).and_then(|org| {
            let worker = OutboxWorker::for_app_state(self)?;
            let destinations = worker.all_relay_destinations(&org)?;
            Ok((
                destinations,
                worker
                    .accepted_spans
                    .last_24h(org_id, Timestamp::now().as_second()),
            ))
        });
        let (destinations, spans) = match found {
            Ok(found) => found,
            Err(err) => {
                tracing::warn!(code = %err.code, "OTLP collectors could not be listed");
                return (Vec::new(), 0);
            }
        };
        let mut targets: Vec<String> = destinations
            .iter()
            .filter_map(|dest| display_origin(&dest.endpoint_url))
            .collect();
        targets.sort();
        targets.dedup();
        (targets, spans)
    }

    /// The host and port senders reach the intake on: the server's public origin.
    fn intake_address(&self) -> (String, u16) {
        self.device_endpoint
            .origin
            .as_deref()
            .and_then(|origin| Url::parse(origin).ok())
            .map(|url| {
                (
                    url.host_str().unwrap_or_default().to_owned(),
                    url.port_or_known_default().unwrap_or_default(),
                )
            })
            .unwrap_or_default()
    }
}

fn display_origin(endpoint: &str) -> Option<String> {
    let url = Url::parse(endpoint).ok()?;
    let host = url.host()?;
    let authority = match (host, url.port()) {
        (Host::Ipv6(ip), Some(port)) => format!("[{ip}]:{port}"),
        (Host::Ipv6(ip), None) => format!("[{ip}]"),
        (host, Some(port)) => format!("{host}:{port}"),
        (host, None) => host.to_string(),
    };
    Some(format!("{}://{authority}", url.scheme()))
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case(LOOPBACK_NAME)
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collectors_show_scheme_host_and_port_only() {
        assert_eq!(
            display_origin("https://user:secret@otel.example:4318/team/token?k=v"),
            Some("https://otel.example:4318".to_owned())
        );
        assert_eq!(
            display_origin("http://[::1]:4318/x"),
            Some("http://[::1]:4318".to_owned())
        );
        assert_eq!(display_origin("not a url"), None);
    }

    #[test]
    fn loopback_hosts_are_recognised() {
        for host in ["localhost", "127.0.0.1", "::1", "[::1]"] {
            assert!(is_loopback(host), "{host}");
        }
        for host in ["otel.example", "10.0.0.5", ""] {
            assert!(!is_loopback(host), "{host}");
        }
    }
}
