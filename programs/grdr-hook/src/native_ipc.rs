// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! One OS-peer-authenticated `Decide` channel to the daemon that the browser native host keeps
//! open for the length of a browser session and re-opens once when it drops.

use std::time::{Duration, Instant};

use grdr_ipc_os::proto_io::ProtoIpcStream;
use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline, SystemConnector};
use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::frame::{IPC_WIRE_VERSION, WireFrame, WirePayload};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{
    BrowserEventAckFrame, BrowserEventFrame, BrowserHelloRequestFrame, BrowserHelloResponseFrame,
    ChannelProfileKind, DecideRequestFrame, DecideVerdictFrame, EndpointServiceKind, HelloFrame,
};
use grdr_wire::peer_auth::{AuthenticatedChannel, Profile, open};

use crate::ipc_client::recv_non_credit_frame;
use crate::ipc_transport::{
    TimeoutConfigurableStream, client_identity_policy, extract_server_claims,
    probe_product_services, remaining_dur, resolve_decide_address, verify_unix_server_path_post,
    verify_unix_server_path_pre,
};

#[cfg(unix)]
type PlatformStream = ProtoIpcStream<grdr_ipc_os::unix_domain::UnixDomainLink>;
#[cfg(windows)]
type PlatformStream = ProtoIpcStream<grdr_ipc_os::windows_pipe::WindowsNamedPipeLink>;

type Channel = AuthenticatedChannel<PlatformStream>;

const CAPABILITIES: [&str; 2] = ["decide.v1", "browser.v1"];

/// Time bounds the host applies to its daemon round trips, read from `contracts/limits.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NativeTimeouts {
    pub(crate) connect: Duration,
    pub(crate) round_trip: Duration,
    pub(crate) decide_ceiling: Duration,
}

pub(crate) struct BrowserDaemonSession {
    profile: Profile,
    socket_override: Option<String>,
    max_frame_bytes: usize,
    timeouts: NativeTimeouts,
    seq: u64,
    channel: Option<Channel>,
}

impl NativeTimeouts {
    pub(crate) fn from_embedded_limits() -> Result<Self, String> {
        let limits = embedded_limits().map_err(|err| err.to_string())?;
        Ok(Self {
            connect: Duration::from_millis(limits.connect_timeout_ms),
            round_trip: Duration::from_millis(limits.read_timeout_ms),
            decide_ceiling: Duration::from_millis(
                limits
                    .shim_hang_max_ms
                    .saturating_sub(limits.watchdog_margin_ms),
            ),
        })
    }

    /// The extension's own budget for one decision, held inside the shim's ceiling.
    pub(crate) fn decide_budget(&self, requested_ms: u32) -> Duration {
        if requested_ms == 0 {
            return self.round_trip.min(self.decide_ceiling);
        }
        Duration::from_millis(u64::from(requested_ms)).min(self.decide_ceiling)
    }
}

impl BrowserDaemonSession {
    pub(crate) fn new(
        protected: bool,
        socket_override: Option<&str>,
        timeouts: NativeTimeouts,
    ) -> Result<Self, String> {
        let max_frame_bytes = embedded_limits()
            .map_err(|err| err.to_string())?
            .max_frame_bytes;
        Ok(Self {
            profile: if protected {
                Profile::Protected
            } else {
                Profile::User
            },
            socket_override: (!protected)
                .then(|| socket_override.map(str::to_owned))
                .flatten(),
            max_frame_bytes,
            timeouts,
            seq: 0,
            channel: None,
        })
    }

    pub(crate) fn send_hello(
        &mut self,
        req: BrowserHelloRequestFrame,
    ) -> Result<BrowserHelloResponseFrame, String> {
        let timeout = self.timeouts.round_trip;
        self.round_trip(timeout, move |chan, seq, deadline| {
            send(
                chan,
                seq,
                WirePayload::BrowserHelloRequest(req.clone()),
                deadline,
            )?;
            match recv(chan, deadline)?.payload {
                Some(WirePayload::BrowserHelloResponse(resp)) => Ok(resp),
                other => Err(unexpected("BrowserHelloRequest", other)),
            }
        })
    }

    pub(crate) fn send_event(
        &mut self,
        req: BrowserEventFrame,
    ) -> Result<BrowserEventAckFrame, String> {
        let timeout = self.timeouts.round_trip;
        let expected_id = req.event_id.clone();
        self.round_trip(timeout, move |chan, seq, deadline| {
            send(chan, seq, WirePayload::BrowserEvent(req.clone()), deadline)?;
            match recv(chan, deadline)?.payload {
                Some(WirePayload::BrowserEventAck(ack)) if ack.event_id == expected_id => Ok(ack),
                other => Err(unexpected("BrowserEvent", other)),
            }
        })
    }

    pub(crate) fn send_decide(
        &mut self,
        req: DecideRequestFrame,
        timeout: Duration,
    ) -> Result<DecideVerdictFrame, String> {
        let expected_id = req.request_id.clone();
        self.round_trip(timeout, move |chan, seq, deadline| {
            send(chan, seq, WirePayload::DecideRequest(req.clone()), deadline)?;
            let mut reply = recv(chan, deadline)?.payload;
            if let Some(WirePayload::DecideAck(ack)) = &reply {
                if ack.request_id != expected_id {
                    return Err("daemon decide ack names another request".to_owned());
                }
                reply = recv(chan, deadline)?.payload;
            }
            match reply {
                Some(WirePayload::DecideVerdict(verdict)) if verdict.request_id == expected_id => {
                    Ok(verdict)
                }
                other => Err(unexpected("DecideRequest", other)),
            }
        })
    }

    fn round_trip<T>(
        &mut self,
        timeout: Duration,
        mut op: impl FnMut(&mut Channel, u64, Instant) -> Result<T, String>,
    ) -> Result<T, String> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| "daemon deadline overflow".to_owned())?;
        let mut last_error = "daemon channel unavailable".to_owned();
        for _ in 0..2 {
            let mut channel = match self.channel.take() {
                Some(open_channel) => open_channel,
                None => self.connect(deadline)?,
            };
            self.seq = self.seq.saturating_add(1);
            match op(&mut channel, self.seq, deadline) {
                Ok(out) => {
                    self.channel = Some(channel);
                    return Ok(out);
                }
                Err(err) => {
                    last_error = err;
                    if Instant::now() >= deadline {
                        break;
                    }
                }
            }
        }
        Err(last_error)
    }

    fn connect(&self, deadline: Instant) -> Result<Channel, String> {
        let addr = resolve_decide_address(self.profile, self.socket_override.as_deref())?;
        let policy = client_identity_policy(self.profile)?;
        let unix_pre = verify_unix_server_path_pre(&addr).map_err(|(_, detail)| detail)?;
        let remaining = remaining_dur(deadline).ok_or("daemon connect timed out")?;
        let connect_ms = u64::try_from(remaining.min(self.timeouts.connect).as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let clock = SystemClock::new();
        let pre_scm = probe_product_services();
        let link = SystemConnector::default()
            .connect(
                &addr,
                IpcDeadline::from_millis_capped(connect_ms, connect_ms),
                &FixedTimestampSource::new(clock.now_wall().unwrap_or(jiff::Timestamp::UNIX_EPOCH)),
            )
            .map_err(|err| format!("daemon-ipc-connect: {err}"))?;
        verify_unix_server_path_post(&addr, self.profile, unix_pre)?;
        let (claims, connected_ticks, _peer_hold) =
            extract_server_claims(&link, self.profile, &pre_scm)?;

        let mut nonce = [0u8; 32];
        grdr_wire::fill_random_bytes(&mut nonce).map_err(|err| format!("nonce-rng: {err}"))?;
        let hello = HelloFrame {
            protocol_version: IPC_WIRE_VERSION,
            service: EndpointServiceKind::Decide as i32,
            profile: match self.profile {
                Profile::Protected => ChannelProfileKind::Protected as i32,
                Profile::User => ChannelProfileKind::User as i32,
                Profile::Inherited => ChannelProfileKind::Inherited as i32,
            },
            client_nonce: nonce.to_vec(),
            pid: std::process::id(),
            capabilities: CAPABILITIES.map(str::to_owned).to_vec(),
        };
        let handshake = remaining_dur(deadline).ok_or("daemon handshake timed out")?;
        let (channel, _ready) = open(
            ProtoIpcStream::with_timeouts(link, handshake, handshake),
            &claims,
            connected_ticks,
            &policy,
            hello,
            self.max_frame_bytes,
        )
        .map_err(|err| format!("daemon-peer-auth: {err}"))?;
        Ok(channel)
    }
}

fn send(
    chan: &mut Channel,
    seq: u64,
    payload: WirePayload,
    deadline: Instant,
) -> Result<(), String> {
    let remaining = remaining_dur(deadline).ok_or("daemon send timed out")?;
    chan.stream_mut()
        .configure_io_timeouts(remaining, remaining)
        .map_err(|err| format!("daemon-set-timeout: {err}"))?;
    chan.send_frame(WireFrame::with_payload(1, seq, payload))
        .map_err(|err| format!("daemon-send: {err}"))
}

fn recv(chan: &mut Channel, deadline: Instant) -> Result<WireFrame, String> {
    recv_non_credit_frame(chan, deadline, "daemon reply timed out")
}

fn unexpected(request: &str, reply: Option<WirePayload>) -> String {
    match reply {
        Some(WirePayload::Error(err)) => format!("{}: {}", err.code, err.message),
        _ => format!("unexpected daemon reply to {request}"),
    }
}
