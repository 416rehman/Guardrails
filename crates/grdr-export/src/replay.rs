// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;
use std::time::Duration;

use grdr_ports::{LakeRecord, OrgId};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::ExportError;
use crate::codecs::{StreamExportEnvelope, build_stream_envelope};
use crate::egress::{EgressPolicy, validate_resolved_addrs, validate_syslog_host_and_port};
use crate::mapping::{MappingSchemaRef, find_mapping_manifest};
use crate::redaction::embedded_brand_identity;
use crate::syslog::{format_rfc5424_syslog, frame_rfc6587_octet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LakeReplayPlan {
    pub destination_id: String,
    pub organisation_id: OrgId,
    pub stream: String,
    pub from_seq: u64,
    pub through_seq: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LakeReplayBatch {
    pub plan: LakeReplayPlan,
    pub envelopes: Vec<StreamExportEnvelope>,
    pub skipped_below_cursor: usize,
    pub new_high_water_seq: u64,
}

pub fn build_rustls_client_config() -> Result<ClientConfig, ExportError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ExportError::SinkUnavailable(format!("TLS protocol init failed: {e}")))?
        .with_platform_verifier()
        .map_err(|e| {
            ExportError::SinkUnavailable(format!("TLS platform verifier init failed: {e}"))
        })?;
    Ok(builder.with_no_client_auth())
}

#[must_use]
pub fn format_syslog_message(
    body: &str,
    pri: u8,
    hostname: &str,
    timestamp_iso: &str,
    dedup_key: &str,
) -> String {
    format_rfc5424_syslog(
        body,
        embedded_brand_identity(),
        pri,
        hostname,
        timestamp_iso,
        dedup_key,
    )
}

pub async fn deliver_syslog_rfc5425(
    host: &str,
    port: u16,
    policy: &EgressPolicy,
    use_tls: bool,
    rfc5424_messages: &[String],
) -> Result<usize, ExportError> {
    let clean_host = validate_syslog_host_and_port(host, port, policy)?;
    let io_timeout = Duration::from_millis(policy.timeout_ms.max(100));

    let resolved_iter = tokio::time::timeout(
        io_timeout,
        tokio::net::lookup_host((clean_host.as_str(), port)),
    )
    .await
    .map_err(|_| ExportError::SinkUnavailable("syslog DNS lookup timed out".to_owned()))?
    .map_err(|e| ExportError::SinkUnavailable(format!("syslog DNS lookup failed: {e}")))?;
    let resolved: Vec<std::net::SocketAddr> = resolved_iter.collect();
    validate_resolved_addrs(&resolved, policy.allow_private_ranges)?;
    let addr = *resolved
        .first()
        .ok_or_else(|| ExportError::SinkUnavailable("no resolved syslog address".to_owned()))?;

    let mut payload = Vec::new();
    for msg in rfc5424_messages {
        let framed = frame_rfc6587_octet(msg)?;
        payload.extend_from_slice(&framed);
    }
    let total_bytes = payload.len();

    let stream = tokio::time::timeout(io_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| ExportError::SinkUnavailable("syslog TCP connect timed out".to_owned()))?
        .map_err(|e| ExportError::SinkUnavailable(format!("syslog TCP connect failed: {e}")))?;
    if use_tls {
        let tls_cfg = build_rustls_client_config()?;
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(clean_host)
            .map_err(|e| ExportError::SinkUnavailable(format!("invalid TLS SNI host: {e}")))?;
        let mut tls_stream =
            tokio::time::timeout(io_timeout, connector.connect(server_name, stream))
                .await
                .map_err(|_| {
                    ExportError::SinkUnavailable("syslog TLS handshake timed out".to_owned())
                })?
                .map_err(|e| {
                    ExportError::SinkUnavailable(format!("syslog TLS handshake failed: {e}"))
                })?;
        tokio::time::timeout(io_timeout, tls_stream.write_all(&payload))
            .await
            .map_err(|_| ExportError::SinkUnavailable("syslog TLS write timed out".to_owned()))?
            .map_err(|e| ExportError::SinkUnavailable(format!("syslog TLS write failed: {e}")))?;
        tokio::time::timeout(io_timeout, tls_stream.flush())
            .await
            .map_err(|_| ExportError::SinkUnavailable("syslog TLS flush timed out".to_owned()))?
            .map_err(|e| ExportError::SinkUnavailable(format!("syslog TLS flush failed: {e}")))?;
    } else {
        if !policy.allow_private_ranges {
            return Err(ExportError::SinkUnavailable(
                "syslog transport requires TLS (RFC 5425) unless allow_private_ranges is enabled"
                    .to_owned(),
            ));
        }
        let mut tcp = stream;
        tokio::time::timeout(io_timeout, tcp.write_all(&payload))
            .await
            .map_err(|_| ExportError::SinkUnavailable("syslog TCP write timed out".to_owned()))?
            .map_err(|e| ExportError::SinkUnavailable(format!("syslog TCP write failed: {e}")))?;
        tokio::time::timeout(io_timeout, tcp.flush())
            .await
            .map_err(|_| ExportError::SinkUnavailable("syslog TCP flush timed out".to_owned()))?
            .map_err(|e| ExportError::SinkUnavailable(format!("syslog TCP flush failed: {e}")))?;
    }
    Ok(total_bytes)
}

pub fn replay_lake_records(
    plan: &LakeReplayPlan,
    records: &[LakeRecord],
    cursor_high_water_seq: Option<u64>,
) -> Result<LakeReplayBatch, ExportError> {
    if plan.from_seq > plan.through_seq {
        return Err(ExportError::Serialization(
            "replay range from_seq must not exceed through_seq".to_owned(),
        ));
    }
    let schema = find_mapping_manifest("ocsf", Some("1.9"))
        .map(|m| m.schema_ref())
        .unwrap_or_else(|| MappingSchemaRef {
            dialect: "ocsf".to_owned(),
            version: "1.9.0".to_owned(),
            mapping_rev: "ocsf-1.9.0@r7".to_owned(),
        });

    let mut matching: Vec<&LakeRecord> = records
        .iter()
        .filter(|r| r.seq >= plan.from_seq && r.seq <= plan.through_seq)
        .collect();
    matching.sort_by_key(|r| r.seq);

    let mut envelopes = Vec::new();
    let mut skipped_below_cursor = 0_usize;
    let mut high_water = cursor_high_water_seq.unwrap_or(0);

    for rec in matching {
        if let Some(hw) = cursor_high_water_seq
            && rec.seq <= hw
        {
            skipped_below_cursor = skipped_below_cursor.saturating_add(1);
            continue;
        }
        let payload =
            serde_json::to_value(rec).map_err(|e| ExportError::Serialization(e.to_string()))?;
        let env = build_stream_envelope(
            &plan.stream,
            &rec.event_id,
            rec.seq,
            plan.organisation_id.as_str(),
            true,
            schema.clone(),
            payload,
            &rec.observed_time_ms.to_string(),
        );
        envelopes.push(env);
        high_water = high_water.max(rec.seq);
    }

    Ok(LakeReplayBatch {
        plan: plan.clone(),
        envelopes,
        skipped_below_cursor,
        new_high_water_seq: high_water,
    })
}
