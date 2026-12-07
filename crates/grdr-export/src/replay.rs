// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::time::Duration;

use grdr_egress::{EgressPolicy, connect_tcp, connect_tls, pin_host_port, plaintext_permitted};
use grdr_ports::{LakeRecord, OrgId};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::ExportError;
use crate::codecs::{StreamExportEnvelope, build_stream_envelope};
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

/// Sends RFC 5424 messages over TCP, framed per RFC 6587. TLS (RFC 5425) is required unless
/// every address of the collector is inside the organisation's allowed internal ranges.
pub async fn deliver_syslog_rfc5425(
    host: &str,
    port: u16,
    policy: &EgressPolicy,
    use_tls: bool,
    rfc5424_messages: &[String],
) -> Result<usize, ExportError> {
    let timeout = policy.request_timeout();
    let target = pin_host_port(host, port, policy, timeout).await?;
    if !use_tls && !plaintext_permitted(&target.addrs, policy) {
        return Err(ExportError::SinkUnavailable(
            "syslog without TLS is only allowed inside the organisation's allowed internal ranges"
                .to_owned(),
        ));
    }
    let mut payload = Vec::new();
    for msg in rfc5424_messages {
        payload.extend_from_slice(&frame_rfc6587_octet(msg)?);
    }
    let tcp = connect_tcp(&target, timeout).await?;
    if use_tls {
        let tls_config = policy.tls_client_config()?;
        let mut tls = connect_tls(&target, tcp, tls_config, timeout).await?;
        write_all_flushed(&mut tls, &payload, timeout).await?;
        tokio::time::timeout(timeout, tls.shutdown())
            .await
            .map_err(|_| ExportError::Transient("syslog TLS shutdown timed out".to_owned()))?
            .map_err(|e| ExportError::Transient(format!("syslog TLS shutdown failed: {e}")))?;
    } else {
        let mut plain = tcp;
        write_all_flushed(&mut plain, &payload, timeout).await?;
    }
    Ok(payload.len())
}

async fn write_all_flushed<S: AsyncWrite + Unpin>(
    stream: &mut S,
    payload: &[u8],
    timeout: Duration,
) -> Result<(), ExportError> {
    tokio::time::timeout(timeout, stream.write_all(payload))
        .await
        .map_err(|_| ExportError::Transient("syslog write timed out".to_owned()))?
        .map_err(|e| ExportError::Transient(format!("syslog write failed: {e}")))?;
    tokio::time::timeout(timeout, stream.flush())
        .await
        .map_err(|_| ExportError::Transient("syslog flush timed out".to_owned()))?
        .map_err(|e| ExportError::Transient(format!("syslog flush failed: {e}")))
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
