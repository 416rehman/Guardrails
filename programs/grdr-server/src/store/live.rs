// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Live update hub: one ordered stream per organisation and one for the operator plane, a bounded
//! replay window for reconnecting clients, and single-use stream tickets (design/27 section 3.7).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use jiff::Timestamp;
use tokio::sync::broadcast;
use uuid::Uuid;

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
struct Tickets {
    next_order: u64,
    entries: BTreeMap<String, TicketEntry>,
}

pub(crate) struct LiveHub {
    limits: ServerLiveStreamLimits,
    /// Marks this process; a cursor from before a restart names events that no longer exist.
    epoch: i64,
    tx: broadcast::Sender<LiveEnvelope>,
    streams: Mutex<BTreeMap<LiveScope, Stream>>,
    tickets: Mutex<Tickets>,
}

impl LiveHub {
    pub(crate) fn new(limits: ServerLiveStreamLimits) -> Self {
        let (tx, _) = broadcast::channel(limits.channel_capacity);
        Self {
            limits,
            epoch: Timestamp::now().as_millisecond(),
            tx,
            streams: Mutex::new(BTreeMap::new()),
            tickets: Mutex::new(Tickets::default()),
        }
    }

    pub(crate) fn limits(&self) -> &ServerLiveStreamLimits {
        &self.limits
    }

    /// Orders the event in its stream, keeps it for replay and wakes every subscriber.
    pub(crate) fn publish(
        &self,
        scope: LiveScope,
        permission: &'static str,
        topic: LiveTopic,
        summary: String,
        verdict: Option<Verdict>,
    ) {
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
            scope,
            permission,
            event,
        };
        stream.retained.push_back(envelope.clone());
        while stream.retained.len() > self.limits.retention_window {
            stream.retained.pop_front();
        }
        let _ = self.tx.send(envelope);
    }

    /// The SSE id of an event: a client sends the last one it saw to resume after it.
    pub(crate) fn cursor(&self, sequence: u64) -> String {
        format!("{}-{sequence}", self.epoch)
    }

    fn parse_cursor(&self, raw: &str) -> Option<u64> {
        let (epoch, sequence) = raw.trim().split_once('-')?;
        (epoch.parse::<i64>().ok()? == self.epoch)
            .then(|| sequence.parse().ok())
            .flatten()
    }

    /// Joins `scope` after the event `last_seen` names, replaying what was retained.
    pub(crate) fn subscribe(&self, scope: &LiveScope, last_seen: Option<&str>) -> LiveSubscription {
        let streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
        let receiver = self.tx.subscribe();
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
        let mut tickets = self.tickets.lock().unwrap_or_else(|e| e.into_inner());
        tickets.entries.retain(|_, entry| entry.expires_at > now);
        while tickets.entries.len() >= self.limits.max_outstanding_tickets {
            let Some(oldest) = tickets
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.issued_order)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            tickets.entries.remove(&oldest);
        }
        let issued_order = tickets.next_order;
        tickets.next_order = tickets.next_order.saturating_add(1);
        tickets.entries.insert(
            ticket.clone(),
            TicketEntry {
                grant: LiveGrant { auth, scope },
                expires_at,
                issued_order,
            },
        );
        Ok(IssuedTicket {
            ticket,
            expires_in_seconds: u32::try_from(self.limits.ticket_ttl_secs).unwrap_or(u32::MAX),
        })
    }

    /// Spends a ticket: it opens one stream, once, and only on the plane it was issued for.
    pub(crate) fn consume_ticket(&self, ticket: &str, plane: AuthPlane) -> Option<LiveGrant> {
        let now = Timestamp::now();
        let mut tickets = self.tickets.lock().ok()?;
        tickets.entries.retain(|_, entry| entry.expires_at > now);
        tickets
            .entries
            .remove(ticket)
            .filter(|entry| entry.grant.auth.plane == plane)
            .map(|entry| entry.grant)
    }

    #[cfg(test)]
    pub(crate) fn firehose(&self) -> broadcast::Receiver<LiveEnvelope> {
        self.tx.subscribe()
    }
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
        self.tx.receiver_count()
    }
}
