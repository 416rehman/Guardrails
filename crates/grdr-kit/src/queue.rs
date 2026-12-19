// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded per-subscriber queues and `KitHealth` overflow gap accounting (`P9`).

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use grdr_kit_schema::{
    ChannelKind, ControlPoint, GapReason, KIT_SCHEMA_REV, KitEnvelope, KitEvent, KitHealth,
    KitHealthKind, KitIdentity, KitSourceDegradationReason, KitSourceGap, KitSourceStatus,
    ProtoTimestamp, ProvenanceKind, Source, kit_event,
};
use grdr_ports::Clock;

use crate::error::KitError;
use crate::filter::CaptureFilter;

/// Metadata template stamped onto synthesized `KitHealth` gap events.
#[derive(Debug, Clone)]
pub(crate) struct HealthEnvelopeTemplate {
    pub(crate) kit_version: String,
    pub(crate) host_id: String,
    pub(crate) user_id: Option<String>,
}

/// Bounded queue and cadence settings for [`SubscriberHub`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct SubscriberHubConfig {
    pub(crate) capacity: usize,
    pub(crate) max_subscribers: usize,
    pub(crate) max_sources: usize,
    pub(crate) gap_cadence_ms: u64,
}

/// Pulling receiver handle returned by [`crate::Kit::subscribe`].
pub struct KitReceiver {
    id: u64,
    slot: Arc<SubscriberSlot>,
    hub: Arc<SubscriberHubInner>,
}

#[derive(Debug, Clone, Default)]
struct SourceGapAcc {
    control_point: i32,
    channel: i32,
    component: String,
    drop_count: u64,
    first_dropped_seq: Option<u64>,
    last_dropped_seq: Option<u64>,
    window_start: Option<ProtoTimestamp>,
    window_end: Option<ProtoTimestamp>,
}

#[derive(Debug, Clone, Default)]
struct GapTracker {
    total_drop_count: u64,
    first_dropped_seq: Option<u64>,
    last_dropped_seq: Option<u64>,
    window_start: Option<ProtoTimestamp>,
    window_end: Option<ProtoTimestamp>,
    by_source: BTreeMap<(i32, i32, String), SourceGapAcc>,
}

struct QueueState {
    capacity: usize,
    max_sources: usize,
    gap_cadence_ms: u64,
    last_gap_emitted_ms: Option<u64>,
    next_seq: u64,
    events: VecDeque<KitEvent>,
    gaps: GapTracker,
    closed: bool,
}

struct SubscriberSlot {
    state: Mutex<QueueState>,
    wakeup: Condvar,
}

#[derive(Clone)]
pub(crate) struct SubscriberHub {
    inner: Arc<SubscriberHubInner>,
}

pub(crate) struct SubscriberHubInner {
    max_subscribers: usize,
    max_sources: usize,
    capacity: usize,
    gap_cadence_ms: u64,
    filter: Arc<CaptureFilter>,
    clock: Arc<dyn Clock>,
    health_template: HealthEnvelopeTemplate,
    next_id: AtomicU64,
    state: Mutex<HubState>,
}

struct HubState {
    pre_subscribe: QueueState,
    pre_adopted: bool,
    /// Latest `AgentDetected` per live agent instance, replayed to every later subscriber.
    inventory: BTreeMap<String, KitEvent>,
    subscribers: BTreeMap<u64, Arc<SubscriberSlot>>,
    closed: bool,
}

impl GapTracker {
    fn record(&mut self, dropped: &KitEvent, max_sources: usize) {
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

    fn peek_health_payload(&self) -> Option<KitHealth> {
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

    fn clear(&mut self) {
        *self = Self::default();
    }
}

impl QueueState {
    fn new(capacity: usize, max_sources: usize, gap_cadence_ms: u64) -> Self {
        Self {
            capacity,
            max_sources,
            gap_cadence_ms,
            last_gap_emitted_ms: None,
            next_seq: 1,
            events: VecDeque::with_capacity(capacity),
            gaps: GapTracker::default(),
            closed: false,
        }
    }

    /// Stamps the per-subscriber stream sequence on enqueue, so dropped events use up numbers
    /// and `KitHealth` ranges point at the real gap in the delivered stream.
    fn push_bounded(&mut self, mut event: KitEvent) {
        if let Some(env) = event.envelope.as_mut() {
            env.seq = self.next_seq;
        }
        self.next_seq = self.next_seq.saturating_add(1);
        if self.events.len() >= self.capacity
            && let Some(dropped) = self.events.pop_front()
        {
            self.gaps.record(&dropped, self.max_sources);
        }
        self.events.push_back(event);
    }

    fn should_emit_gap(&self, now_ms: u64) -> bool {
        if self.gaps.total_drop_count == 0 {
            return false;
        }
        match self.last_gap_emitted_ms {
            None => true,
            Some(prev) => {
                now_ms.saturating_sub(prev) >= self.gap_cadence_ms || self.events.is_empty()
            }
        }
    }
}

impl SubscriberHub {
    pub(crate) fn new(
        cfg: SubscriberHubConfig,
        filter: Arc<CaptureFilter>,
        clock: Arc<dyn Clock>,
        health_template: HealthEnvelopeTemplate,
    ) -> Self {
        Self {
            inner: Arc::new(SubscriberHubInner {
                max_subscribers: cfg.max_subscribers,
                max_sources: cfg.max_sources,
                capacity: cfg.capacity,
                gap_cadence_ms: cfg.gap_cadence_ms,
                filter,
                clock,
                health_template,
                next_id: AtomicU64::new(1),
                state: Mutex::new(HubState {
                    pre_subscribe: QueueState::new(
                        cfg.capacity,
                        cfg.max_sources,
                        cfg.gap_cadence_ms,
                    ),
                    pre_adopted: false,
                    inventory: BTreeMap::new(),
                    subscribers: BTreeMap::new(),
                    closed: false,
                }),
            }),
        }
    }

    pub(crate) fn subscribe(&self) -> Result<KitReceiver, KitError> {
        let mut guard = self.inner.state.lock().map_err(|_| KitError::Internal {
            detail: "subscriber hub mutex poisoned".to_owned(),
        })?;
        if guard.closed {
            return Err(KitError::InvalidState {
                detail: "cannot subscribe after kit stop".to_owned(),
            });
        }
        if guard.subscribers.len() >= self.inner.max_subscribers {
            return Err(KitError::ResourceExceeded {
                detail: format!(
                    "active subscriber count reached max_subscribers {}",
                    self.inner.max_subscribers
                ),
            });
        }
        let replay = guard.pre_adopted;
        let mut initial_state = if !guard.pre_adopted {
            guard.pre_adopted = true;
            std::mem::replace(
                &mut guard.pre_subscribe,
                QueueState::new(
                    self.inner.capacity,
                    self.inner.max_sources,
                    self.inner.gap_cadence_ms,
                ),
            )
        } else {
            QueueState::new(
                self.inner.capacity,
                self.inner.max_sources,
                self.inner.gap_cadence_ms,
            )
        };
        if replay {
            for event in guard.inventory.values() {
                initial_state.push_bounded(event.clone());
            }
        }
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let slot = Arc::new(SubscriberSlot {
            state: Mutex::new(initial_state),
            wakeup: Condvar::new(),
        });
        guard.subscribers.insert(id, Arc::clone(&slot));
        Ok(KitReceiver {
            id,
            slot,
            hub: Arc::clone(&self.inner),
        })
    }

    /// Publishes an already capture-filtered event to active subscribers (or pre-subscribe ring).
    pub(crate) fn publish_filtered(&self, event: KitEvent) -> Result<(), KitError> {
        let guard = self.inner.state.lock();
        let mut guard = guard.map_err(|_| KitError::Internal {
            detail: "subscriber hub mutex poisoned".to_owned(),
        })?;
        if guard.closed {
            return Ok(());
        }
        track_inventory(&mut guard.inventory, &event);
        if guard.subscribers.is_empty() && !guard.pre_adopted {
            guard.pre_subscribe.push_bounded(event);
            return Ok(());
        }
        let slots: Vec<Arc<SubscriberSlot>> = guard.subscribers.values().cloned().collect();
        drop(guard);

        for slot in slots {
            if let Ok(mut q) = slot.state.lock()
                && !q.closed
            {
                q.push_bounded(event.clone());
                slot.wakeup.notify_one();
            }
        }
        Ok(())
    }

    pub(crate) fn close_all(&self) {
        let slots: Vec<Arc<SubscriberSlot>> = match self.inner.state.lock() {
            Ok(mut guard) => {
                guard.closed = true;
                guard.pre_subscribe.closed = true;
                guard.subscribers.values().cloned().collect()
            }
            Err(_) => return,
        };
        for slot in slots {
            if let Ok(mut q) = slot.state.lock() {
                q.closed = true;
                slot.wakeup.notify_all();
            }
        }
    }
}

fn track_inventory(inventory: &mut BTreeMap<String, KitEvent>, event: &KitEvent) {
    let Some(identity) = event.identity.as_ref() else {
        return;
    };
    match event.payload {
        Some(kit_event::Payload::AgentDetected(_)) => {
            inventory.insert(identity.agent_instance_id.clone(), event.clone());
        }
        Some(kit_event::Payload::AgentRemoved(_)) => {
            inventory.remove(&identity.agent_instance_id);
        }
        _ => {}
    }
}

impl KitReceiver {
    /// Returns the number of buffered events currently held in this subscriber's bounded queue.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slot.state.lock().map(|q| q.events.len()).unwrap_or(0)
    }

    /// Returns `true` when no events are currently queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Non-blocking pop of the next event (or synthesized `KitHealth` gap event upon overflow recovery).
    pub fn try_recv(&self) -> Result<Option<KitEvent>, KitError> {
        let mut q = self.slot.state.lock().map_err(|_| KitError::Internal {
            detail: "subscriber queue mutex poisoned".to_owned(),
        })?;
        self.pop_next_locked(&mut q)
    }

    /// Blocks until the next event arrives. Returns `Ok(None)` only once the kit has stopped and
    /// the queue is drained.
    pub fn recv(&self) -> Result<Option<KitEvent>, KitError> {
        let mut q = self.slot.state.lock().map_err(|_| KitError::Internal {
            detail: "subscriber queue mutex poisoned".to_owned(),
        })?;
        loop {
            if let Some(ev) = self.pop_next_locked(&mut q)? {
                return Ok(Some(ev));
            }
            if q.closed {
                return Ok(None);
            }
            q = self.slot.wakeup.wait(q).map_err(|_| KitError::Internal {
                detail: "subscriber queue condvar wait failed".to_owned(),
            })?;
        }
    }

    /// Blocks up to `timeout` waiting for the next event. Returns `Ok(None)` on timeout or after close once drained.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<Option<KitEvent>, KitError> {
        let deadline = Instant::now().checked_add(timeout);
        let mut q = self.slot.state.lock().map_err(|_| KitError::Internal {
            detail: "subscriber queue mutex poisoned".to_owned(),
        })?;
        loop {
            if let Some(ev) = self.pop_next_locked(&mut q)? {
                return Ok(Some(ev));
            }
            if q.closed {
                return Ok(None);
            }
            let wait_for = match deadline {
                Some(end) => {
                    let now = Instant::now();
                    if now >= end {
                        return Ok(None);
                    }
                    end.saturating_duration_since(now)
                }
                None => timeout,
            };
            let (next_q, _) =
                self.slot
                    .wakeup
                    .wait_timeout(q, wait_for)
                    .map_err(|_| KitError::Internal {
                        detail: "subscriber queue condvar wait failed".to_owned(),
                    })?;
            q = next_q;
        }
    }

    fn pop_next_locked(&self, q: &mut QueueState) -> Result<Option<KitEvent>, KitError> {
        let now_ms = self.hub.clock.monotonic_ms();
        if q.should_emit_gap(now_ms)
            && let Some(health) = q.gaps.peek_health_payload()
        {
            let delivery_seq = q.gaps.last_dropped_seq.unwrap_or(q.next_seq);
            let mono_ns = now_ms.saturating_mul(1_000_000);
            let event = build_kit_health_event(
                &self.hub.health_template,
                self.hub.clock.as_ref(),
                format!("evt_kit_health_{}_{mono_ns}_{delivery_seq}", self.id),
                delivery_seq,
                health,
            );
            let filtered = self.hub.filter.apply(event)?;
            q.gaps.clear();
            q.last_gap_emitted_ms = Some(now_ms);
            return Ok(Some(filtered));
        }
        Ok(q.events.pop_front())
    }
}

impl Drop for KitReceiver {
    fn drop(&mut self) {
        if let Ok(mut q) = self.slot.state.lock() {
            q.closed = true;
            self.slot.wakeup.notify_all();
        }
        if let Ok(mut guard) = self.hub.state.lock() {
            guard.subscribers.remove(&self.id);
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_kit_schema::{AgentDetected, AgentDiscoveryKind, CaptureLevel};
    use jiff::Timestamp;

    struct FixedClock;

    impl Clock for FixedClock {
        fn now_timestamp(&self) -> Timestamp {
            Timestamp::UNIX_EPOCH
        }

        fn monotonic_ms(&self) -> u64 {
            42
        }
    }

    fn dummy_event(seq: u64) -> KitEvent {
        KitEvent {
            envelope: Some(KitEnvelope {
                event_id: format!("evt_src_{seq}"),
                schema_rev: KIT_SCHEMA_REV,
                kit_version: "0.1.0".to_owned(),
                host_pseudonym: "host".to_owned(),
                observed_time: Some(ProtoTimestamp {
                    seconds: 1,
                    nanos: 0,
                }),
                monotonic_ns: seq.saturating_mul(1_000_000),
                seq,
                source: Some(Source {
                    control_point: ControlPoint::Sensor as i32,
                    channel: ChannelKind::Other as i32,
                    channel_other: Some("discovery".to_owned()),
                    provenance: ProvenanceKind::Observed as i32,
                    component: "grdr-kit".to_owned(),
                    adapter: None,
                    agent_version: None,
                }),
                capture_level: CaptureLevel::Metadata as i32,
                redaction: None,
            }),
            identity: Some(KitIdentity {
                agent_type_id: "agt_test".to_owned(),
                agent_instance_id: format!("agi_{seq}"),
                session_stack: Vec::new(),
                tool_call_id: None,
                pid: None,
                parent_pid: None,
                executable: None,
                user_pseudonym: None,
            }),
            payload: Some(kit_event::Payload::AgentDetected(AgentDetected {
                agent_slug: format!("agent-{seq}"),
                agent_version: None,
                discovery_kind: AgentDiscoveryKind::Config as i32,
                vendor_declared: false,
                install_path: None,
            })),
        }
    }

    #[test]
    fn filter_error_during_health_emission_preserves_gap_accounting() {
        let broken_filter = Arc::new(
            CaptureFilter::new(CaptureLevel::Metadata, &[], &[])
                .expect("CaptureFilter accepts empty keys until apply"),
        );
        let hub = SubscriberHub::new(
            SubscriberHubConfig {
                capacity: 2,
                max_subscribers: 4,
                max_sources: 4,
                gap_cadence_ms: 10,
            },
            broken_filter,
            Arc::new(FixedClock),
            HealthEnvelopeTemplate {
                kit_version: "0.1.0".to_owned(),
                host_id: "host".to_owned(),
                user_id: None,
            },
        );
        let rx = hub.subscribe().expect("subscribe");
        for seq in 1..=5 {
            hub.publish_filtered(dummy_event(seq)).expect("publish");
        }

        let err = rx
            .try_recv()
            .expect_err("empty key must fail CaptureFilter on KitHealth");
        assert_eq!(err.code(), crate::error::CODE_CAPTURE_FILTER);

        let guard = rx.slot.state.lock().expect("lock slot");
        assert_eq!(guard.gaps.total_drop_count, 3);
        assert_eq!(guard.gaps.first_dropped_seq, Some(1));
        assert_eq!(guard.gaps.last_dropped_seq, Some(3));
        assert_eq!(guard.last_gap_emitted_ms, None);
        assert_eq!(guard.next_seq, 6);
    }
}
