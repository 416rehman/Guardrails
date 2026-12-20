// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Live update hub: one ordered stream per organisation and one for the operator plane, a bounded
//! replay window for reconnecting clients, and single-use stream tickets (design/27 section 3.7).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use jiff::Timestamp;
use tokio::sync::broadcast;
use uuid::Uuid;

use grdr_crypto::{encode_lower_hex, fill_random, sha256_hex};
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_model::live_topic::LiveTopic;
use grdr_model::{CodedError, LiveEvent, Verdict};
use grdr_schema::limits::ServerLiveStreamLimits;

use crate::auth::{AuthContext, AuthPlane};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum LiveScope {
    Organisation(String),
    Operator,
}

impl LiveScope {
    pub(crate) fn from_auth(auth: &AuthContext) -> Result<Self, CodedError> {
        match auth.plane {
            AuthPlane::Operator => Ok(Self::Operator),
            AuthPlane::Console if !auth.tenant_id.trim().is_empty() => {
                Ok(Self::Organisation(auth.tenant_id.clone()))
            }
            AuthPlane::Console | AuthPlane::Device => Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Only an organisation or operator principal can open a live stream.",
                "Sign in to the console or the operator plane and try again.",
            )),
        }
    }

    fn organisation_id(&self) -> &str {
        match self {
            Self::Organisation(id) => id,
            Self::Operator => "",
        }
    }
}

/// One published event with the scope and permission that decide who may read it.
#[derive(Clone)]
pub(crate) struct LiveEnvelope {
    pub scope: LiveScope,
    pub permission: &'static str,
    pub event: LiveEvent,
}

/// What a ticket opens: the principal that requested it and the stream it may read.
#[derive(Clone)]
pub(crate) struct LiveGrant {
    pub auth: AuthContext,
    pub scope: LiveScope,
}

pub(crate) struct IssuedTicket {
    pub ticket: String,
    pub expires_in_seconds: u32,
}

/// How a reconnecting client catches up before it follows the live stream.
pub(crate) enum ResumePlan {
    Live,
    Replay(Vec<LiveEnvelope>),
    Resync,
}

pub(crate) struct LiveSubscription {
    pub plan: ResumePlan,
    pub latest_sequence: u64,
    pub receiver: broadcast::Receiver<LiveEnvelope>,
}

struct Stream {
    next_sequence: u64,
    retained: VecDeque<LiveEnvelope>,
}

struct TicketEntry {
    grant: LiveGrant,
    expires_at: Timestamp,
    issued_order: u64,
}

#[derive(Default)]
struct ScopeTickets {
    next_order: u64,
    entries: BTreeMap<String, TicketEntry>,
}

pub(crate) struct LiveHub {
    limits: ServerLiveStreamLimits,
    /// Random per-process marker; a cursor from before a restart names events that no longer exist.
    epoch: String,
    operator_channel: Mutex<Option<broadcast::Sender<LiveEnvelope>>>,
    org_channels: Mutex<BTreeMap<String, broadcast::Sender<LiveEnvelope>>>,
    streams: Mutex<BTreeMap<LiveScope, Stream>>,
    operator_tickets: Mutex<ScopeTickets>,
    org_tickets: Mutex<BTreeMap<String, ScopeTickets>>,
    #[cfg(test)]
    test_firehose: broadcast::Sender<LiveEnvelope>,
}

impl LiveHub {
    pub(crate) fn new(limits: ServerLiveStreamLimits) -> Result<Self, CodedError> {
        let mut epoch_bytes = [0u8; 16];
        fill_random(&mut epoch_bytes).map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "OS CSPRNG entropy failure generating live stream epoch.",
                "Check system entropy source and restart the server.",
            )
        })?;
        #[cfg(test)]
        let (test_firehose, _) = broadcast::channel(limits.channel_capacity);
        Ok(Self {
            limits,
            epoch: encode_lower_hex(&epoch_bytes),
            operator_channel: Mutex::new(None),
            org_channels: Mutex::new(BTreeMap::new()),
            streams: Mutex::new(BTreeMap::new()),
            operator_tickets: Mutex::new(ScopeTickets::default()),
            org_tickets: Mutex::new(BTreeMap::new()),
            #[cfg(test)]
            test_firehose,
        })
    }

    pub(crate) fn limits(&self) -> &ServerLiveStreamLimits {
        &self.limits
    }

    /// Orders the event in its stream, keeps it for replay and wakes subscribers in that scope.
    pub(crate) fn publish(
        &self,
        scope: LiveScope,
        permission: &'static str,
        topic: LiveTopic,
        summary: String,
        verdict: Option<Verdict>,
    ) {
        let envelope = {
            let Ok(mut streams) = self.streams.lock() else {
                return;
            };
            let stream = streams.entry(scope.clone()).or_insert_with(Stream::new);
            let event = LiveEvent {
                id: format!("evt_{}", Uuid::now_v7().simple()),
                topic: topic.wire_name().into(),
                summary,
                verdict,
                timestamp: Timestamp::now(),
                sequence: stream.next_sequence,
                organisation_id: scope.organisation_id().into(),
            };
            stream.next_sequence = stream.next_sequence.saturating_add(1);
            let envelope = LiveEnvelope {
                scope: scope.clone(),
                permission,
                event,
            };
            stream.retained.push_back(envelope.clone());
            while stream.retained.len() > self.limits.retention_window {
                stream.retained.pop_front();
            }
            envelope
        };
        match &scope {
            LiveScope::Operator => {
                if let Ok(mut slot) = self.operator_channel.lock() {
                    if let Some(tx) = slot.as_ref()
                        && tx.receiver_count() > 0
                    {
                        let _ = tx.send(envelope.clone());
                    } else {
                        *slot = None;
                    }
                }
            }
            LiveScope::Organisation(org) => {
                if let Ok(mut channels) = self.org_channels.lock() {
                    let active = channels.get(org).is_some_and(|tx| tx.receiver_count() > 0);
                    if active {
                        if let Some(tx) = channels.get(org) {
                            let _ = tx.send(envelope.clone());
                        }
                    } else {
                        channels.remove(org);
                    }
                }
            }
        }
        #[cfg(test)]
        {
            let _ = self.test_firehose.send(envelope);
        }
    }

    /// The SSE id of an event: a client sends the last one it saw to resume after it.
    pub(crate) fn cursor(&self, sequence: u64) -> String {
        format!("{}-{sequence}", self.epoch)
    }

    fn parse_cursor(&self, raw: &str) -> Option<u64> {
        let (epoch, sequence) = raw.trim().split_once('-')?;
        crate::auth::constant_time_eq(epoch, &self.epoch)
            .then(|| sequence.parse().ok())
            .flatten()
    }

    fn subscribe_channel(&self, scope: &LiveScope) -> broadcast::Receiver<LiveEnvelope> {
        match scope {
            LiveScope::Operator => {
                let mut slot = self
                    .operator_channel
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let tx = match slot.as_ref() {
                    Some(tx) => tx,
                    None => {
                        let (tx, _) = broadcast::channel(self.limits.channel_capacity);
                        slot.insert(tx)
                    }
                };
                tx.subscribe()
            }
            LiveScope::Organisation(org) => {
                let mut channels = self.org_channels.lock().unwrap_or_else(|e| e.into_inner());
                channels.retain(|_, tx| tx.receiver_count() > 0);
                let tx = channels
                    .entry(org.clone())
                    .or_insert_with(|| broadcast::channel(self.limits.channel_capacity).0);
                tx.subscribe()
            }
        }
    }

    /// Joins `scope` after the event `last_seen` names, replaying what was retained.
    pub(crate) fn subscribe(&self, scope: &LiveScope, last_seen: Option<&str>) -> LiveSubscription {
        let streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
        let receiver = self.subscribe_channel(scope);
        let stream = streams.get(scope);
        let latest = stream.map_or(0, |s| s.next_sequence.saturating_sub(1));
        let seen = last_seen.map(|raw| self.parse_cursor(raw));
        let plan = match (seen, stream) {
            (None, _) => ResumePlan::Live,
            (Some(Some(seen)), _) if seen == latest => ResumePlan::Live,
            (Some(Some(seen)), Some(stream)) if seen < latest => {
                let oldest = stream
                    .retained
                    .front()
                    .map_or(u64::MAX, |e| e.event.sequence);
                if seen.saturating_add(1) < oldest {
                    ResumePlan::Resync
                } else {
                    ResumePlan::Replay(
                        stream
                            .retained
                            .iter()
                            .filter(|e| e.event.sequence > seen)
                            .cloned()
                            .collect(),
                    )
                }
            }
            _ => ResumePlan::Resync,
        };
        LiveSubscription {
            plan,
            latest_sequence: latest,
            receiver,
        }
    }

    pub(crate) fn latest_sequence(&self, scope: &LiveScope) -> u64 {
        let streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
        streams
            .get(scope)
            .map_or(0, |s| s.next_sequence.saturating_sub(1))
    }

    pub(crate) fn issue_ticket(&self, auth: AuthContext) -> Result<IssuedTicket, CodedError> {
        let scope = LiveScope::from_auth(&auth)?;
        let ticket =
            crate::auth::random_csprng_hex("grdr.live.ticket.v1", auth.principal_id.as_bytes())
                .ok_or_else(|| {
                    CodedError::new(
                        CODE_STORE_IO,
                        "OS CSPRNG entropy failure generating live stream ticket.",
                        "Check system entropy source and retry.",
                    )
                })?;
        let now = Timestamp::now();
        let ttl = i64::try_from(self.limits.ticket_ttl_secs).unwrap_or(i64::MAX);
        let expires_at = Timestamp::from_second(now.as_second().saturating_add(ttl)).unwrap_or(now);
        let ticket_hash = sha256_hex(ticket.as_bytes());
        let entry = TicketEntry {
            grant: LiveGrant {
                auth,
                scope: scope.clone(),
            },
            expires_at,
            issued_order: 0,
        };
        match &scope {
            LiveScope::Operator => {
                let mut tickets = self
                    .operator_tickets
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                insert_ticket(
                    &mut tickets,
                    ticket_hash,
                    entry,
                    now,
                    self.limits.max_outstanding_tickets,
                );
            }
            LiveScope::Organisation(org) => {
                let mut org_tickets = self.org_tickets.lock().unwrap_or_else(|e| e.into_inner());
                prune_org_tickets(&mut org_tickets, now);
                let tickets = org_tickets.entry(org.clone()).or_default();
                insert_ticket(
                    tickets,
                    ticket_hash,
                    entry,
                    now,
                    self.limits.max_outstanding_tickets,
                );
            }
        }
        Ok(IssuedTicket {
            ticket,
            expires_in_seconds: u32::try_from(self.limits.ticket_ttl_secs).unwrap_or(u32::MAX),
        })
    }

    /// Spends a ticket: it opens one stream, once, and only on the plane it was issued for.
    pub(crate) fn consume_ticket(&self, ticket: &str, plane: AuthPlane) -> Option<LiveGrant> {
        if ticket.is_empty() {
            return None;
        }
        let now = Timestamp::now();
        let ticket_hash = sha256_hex(ticket.as_bytes());
        match plane {
            AuthPlane::Operator => {
                let mut tickets = self.operator_tickets.lock().ok()?;
                tickets.entries.retain(|_, entry| entry.expires_at > now);
                tickets
                    .entries
                    .remove(&ticket_hash)
                    .filter(|entry| entry.grant.auth.plane == AuthPlane::Operator)
                    .map(|entry| entry.grant)
            }
            AuthPlane::Console => {
                let mut org_tickets = self.org_tickets.lock().ok()?;
                prune_org_tickets(&mut org_tickets, now);
                let mut found = None;
                for tickets in org_tickets.values_mut() {
                    if let Some(entry) = tickets.entries.remove(&ticket_hash) {
                        found = Some(entry);
                        break;
                    }
                }
                org_tickets.retain(|_, tickets| !tickets.entries.is_empty());
                found
                    .filter(|entry| entry.grant.auth.plane == AuthPlane::Console)
                    .map(|entry| entry.grant)
            }
            AuthPlane::Device => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn firehose(&self) -> broadcast::Receiver<LiveEnvelope> {
        self.test_firehose.subscribe()
    }
}

fn prune_org_tickets(org_tickets: &mut BTreeMap<String, ScopeTickets>, now: Timestamp) {
    org_tickets.retain(|_, tickets| {
        tickets.entries.retain(|_, entry| entry.expires_at > now);
        !tickets.entries.is_empty()
    });
}

fn insert_ticket(
    tickets: &mut ScopeTickets,
    ticket_hash: String,
    mut entry: TicketEntry,
    now: Timestamp,
    max_outstanding: usize,
) {
    tickets
        .entries
        .retain(|_, existing| existing.expires_at > now);
    while tickets.entries.len() >= max_outstanding {
        let Some(oldest) = tickets
            .entries
            .iter()
            .min_by_key(|(_, existing)| existing.issued_order)
            .map(|(key, _)| key.clone())
        else {
            break;
        };
        tickets.entries.remove(&oldest);
    }
    entry.issued_order = tickets.next_order;
    tickets.next_order = tickets.next_order.saturating_add(1);
    tickets.entries.insert(ticket_hash, entry);
}

impl Stream {
    fn new() -> Self {
        Self {
            next_sequence: 1,
            retained: VecDeque::new(),
        }
    }
}

#[cfg(test)]
impl LiveHub {
    pub(crate) fn subscriber_count(&self) -> usize {
        let operator = self
            .operator_channel
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(broadcast::Sender::receiver_count))
            .unwrap_or(0);
        let orgs: usize = self
            .org_channels
            .lock()
            .ok()
            .map(|channels| {
                channels
                    .values()
                    .map(broadcast::Sender::receiver_count)
                    .sum()
            })
            .unwrap_or(0);
        operator.saturating_add(orgs)
    }

    pub(crate) fn org_channel_count(&self) -> usize {
        self.org_channels
            .lock()
            .ok()
            .map_or(0, |channels| channels.len())
    }

    pub(crate) fn has_raw_ticket(&self, raw: &str) -> bool {
        let in_operator = self
            .operator_tickets
            .lock()
            .ok()
            .is_some_and(|tickets| tickets.entries.contains_key(raw));
        let in_orgs = self.org_tickets.lock().ok().is_some_and(|orgs| {
            orgs.values()
                .any(|tickets| tickets.entries.contains_key(raw))
        });
        in_operator || in_orgs
    }

    pub(crate) fn has_hashed_ticket(&self, raw: &str) -> bool {
        let digest = sha256_hex(raw.as_bytes());
        let in_operator = self
            .operator_tickets
            .lock()
            .ok()
            .is_some_and(|tickets| tickets.entries.contains_key(&digest));
        let in_orgs = self.org_tickets.lock().ok().is_some_and(|orgs| {
            orgs.values()
                .any(|tickets| tickets.entries.contains_key(&digest))
        });
        in_operator || in_orgs
    }

    pub(crate) fn epoch(&self) -> &str {
        &self.epoch
    }
}
