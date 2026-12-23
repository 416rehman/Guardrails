// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Overflow gap accounting and `KitHealth` event construction for subscriber queues (`P9`).

use std::collections::BTreeMap;

use grdr_kit_schema::{
    ChannelKind, ControlPoint, GapReason, KIT_SCHEMA_REV, KitEnvelope, KitEvent, KitHealth,
    KitHealthKind, KitIdentity, KitSourceDegradationReason, KitSourceGap, KitSourceStatus,
    ProtoTimestamp, ProvenanceKind, Source, kit_event,
};
use grdr_ports::Clock;

/// Metadata template stamped onto synthesized `KitHealth` gap events.
#[derive(Debug, Clone)]
pub(crate) struct HealthEnvelopeTemplate {
    pub(crate) kit_version: String,
    pub(crate) host_id: String,
    pub(crate) user_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SourceGapAcc {
    pub(crate) control_point: i32,
    pub(crate) channel: i32,
    pub(crate) component: String,
    pub(crate) drop_count: u64,
    pub(crate) first_dropped_seq: Option<u64>,
    pub(crate) last_dropped_seq: Option<u64>,
    pub(crate) window_start: Option<ProtoTimestamp>,
    pub(crate) window_end: Option<ProtoTimestamp>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct GapTracker {
    pub(crate) total_drop_count: u64,
    pub(crate) first_dropped_seq: Option<u64>,
    pub(crate) last_dropped_seq: Option<u64>,
    pub(crate) window_start: Option<ProtoTimestamp>,
    pub(crate) window_end: Option<ProtoTimestamp>,
    pub(crate) by_source: BTreeMap<(i32, i32, String), SourceGapAcc>,
}

impl GapTracker {
    pub(crate) fn record(&mut self, dropped: &KitEvent, max_sources: usize) {
        self.total_drop_count = self.total_drop_count.saturating_add(1);
        let env = dropped.envelope.as_ref();
        let seq = env.map(|e| e.seq);
        let ts = env.and_then(|e| e.observed_time);

        if let Some(s) = seq {
            self.first_dropped_seq = Some(match self.first_dropped_seq {
                Some(prev) => prev.min(s),
                None => s,
            });
            self.last_dropped_seq = Some(match self.last_dropped_seq {
                Some(prev) => prev.max(s),
                None => s,
            });
        }
        if let Some(t) = ts {
            if self.window_start.is_none() {
                self.window_start = Some(t);
            }
            self.window_end = Some(t);
        }

        let (cp, ch, comp) = match env.and_then(|e| e.source.as_ref()) {
            Some(src) => (src.control_point, src.channel, src.component.clone()),
            None => (
                ControlPoint::Sensor as i32,
                ChannelKind::Other as i32,
                "grdr-kit".to_owned(),
            ),
        };
        let key = (cp, ch, comp.clone());
        if self.by_source.contains_key(&key) || self.by_source.len() < max_sources {
            let entry = self.by_source.entry(key).or_insert_with(|| SourceGapAcc {
                control_point: cp,
                channel: ch,
                component: comp,
                ..SourceGapAcc::default()
            });
            entry.drop_count = entry.drop_count.saturating_add(1);
            if let Some(s) = seq {
                entry.first_dropped_seq = Some(match entry.first_dropped_seq {
                    Some(prev) => prev.min(s),
                    None => s,
                });
                entry.last_dropped_seq = Some(match entry.last_dropped_seq {
                    Some(prev) => prev.max(s),
                    None => s,
                });
            }
            if let Some(t) = ts {
                if entry.window_start.is_none() {
                    entry.window_start = Some(t);
                }
                entry.window_end = Some(t);
            }
        }
    }

    pub(crate) fn peek_health_payload(&self) -> Option<KitHealth> {
        if self.total_drop_count == 0 {
            return None;
        }
        let source_gaps = self
            .by_source
            .values()
            .map(|acc| KitSourceGap {
                control_point: acc.control_point,
                channel: acc.channel,
                channel_other: Some(acc.component.clone()),
                status: KitSourceStatus::Degraded as i32,
                status_reason: KitSourceDegradationReason::Unspecified as i32,
                gap_reason: GapReason::SpoolShedding as i32,
                gap_reason_other: None,
                drop_count: acc.drop_count,
                first_dropped_seq: acc.first_dropped_seq,
                last_dropped_seq: acc.last_dropped_seq,
                window_start: acc.window_start,
                window_end: acc.window_end,
            })
            .collect();
        Some(KitHealth {
            kind: KitHealthKind::QueueOverflow as i32,
            total_drop_count: self.total_drop_count,
            first_dropped_seq: self.first_dropped_seq,
            last_dropped_seq: self.last_dropped_seq,
            window_start: self.window_start,
            window_end: self.window_end,
            source_gaps,
        })
    }

    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }
}

pub(crate) fn build_kit_health_event(
    tmpl: &HealthEnvelopeTemplate,
    clock: &dyn Clock,
    event_id: String,
    seq: u64,
    health: KitHealth,
) -> KitEvent {
    let ts = clock.now_timestamp();
    let mono_ns = clock.monotonic_ms().saturating_mul(1_000_000);
    KitEvent {
        envelope: Some(KitEnvelope {
            event_id,
            schema_rev: KIT_SCHEMA_REV,
            kit_version: tmpl.kit_version.clone(),
            host_pseudonym: tmpl.host_id.clone(),
            observed_time: Some(ProtoTimestamp {
                seconds: ts.as_second(),
                nanos: ts.subsec_nanosecond(),
            }),
            monotonic_ns: mono_ns,
            seq,
            source: Some(Source {
                control_point: ControlPoint::Sensor as i32,
                channel: ChannelKind::Other as i32,
                channel_other: Some("kit-queue".to_owned()),
                provenance: ProvenanceKind::Derived as i32,
                component: "grdr-kit".to_owned(),
                adapter: None,
                agent_version: None,
            }),
            capture_level: 0,
            redaction: None,
        }),
        identity: Some(KitIdentity {
            agent_type_id: "agt_kit".to_owned(),
            agent_instance_id: "agi_kit_health".to_owned(),
            session_stack: Vec::new(),
            tool_call_id: None,
            pid: None,
            parent_pid: None,
            executable: None,
            user_pseudonym: tmpl.user_id.clone(),
        }),
        payload: Some(kit_event::Payload::KitHealth(health)),
    }
}
