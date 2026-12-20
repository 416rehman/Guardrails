// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! The peer-verified local IPC channel `grdr-run` opens to a service of the product: path and
//! peer checks, then the authenticated handshake. The `Decide` gate and the proxy control
//! round trip both start here.

use std::time::{Duration, Instant};

use grdr_ipc_os::LocalEndpointAddress;
use grdr_ipc_os::proto_io::ProtoIpcStream;
use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline, SystemConnector};
use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::frame::{IPC_WIRE_VERSION, embedded_max_frame_bytes};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{ChannelProfileKind, EndpointServiceKind, HelloFrame};
use grdr_wire::peer_auth::{AuthenticatedChannel, Profile, open};
use jiff::Timestamp;

use crate::ipc_transport::{
    PeerHoldGuard, client_identity_policy, extract_server_claims, probe_product_services,
    remaining_dur, verify_unix_server_path_post, verify_unix_server_path_pre,
};

const MIN_FRAME_CAP_BYTES: usize = 1024;
const MIN_CONNECT_MS: u64 = 50;
const MAX_CONNECT_MS: u64 = 15_000;
const DEFAULT_CONNECT_MS: u64 = 2_000;

pub(crate) type PeerStream = ProtoIpcStream<<SystemConnector as Connector>::ConnectedLink>;

/// Why a channel could not be opened: the service is not there, or it is there and its identity
/// or the handshake was refused.
#[derive(Debug)]
pub(crate) enum PeerError {
    Unavailable(String),
    Refused(String),
}

pub(crate) struct PeerSession {
    pub(crate) channel: AuthenticatedChannel<PeerStream>,
    pub(crate) frame_cap: usize,
    pub(crate) deadline_at: Instant,
    _peer_hold: PeerHoldGuard,
}

pub(crate) struct PeerTarget<'a> {
    pub(crate) address: &'a LocalEndpointAddress,
    pub(crate) profile: Profile,
    pub(crate) service: EndpointServiceKind,
    pub(crate) capability: &'a str,
}

pub(crate) fn open_peer_session(
    target: &PeerTarget<'_>,
    timeout: Duration,
) -> Result<PeerSession, PeerError> {
    let PeerTarget {
        address,
        profile,
        service,
        capability,
    } = *target;
    let policy = client_identity_policy(profile)
        .map_err(|e| PeerError::Refused(format!("client identity policy invalid: {e}")))?;
    let deadline_at = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| PeerError::Unavailable("deadline overflow".into()))?;
    let max_frame_bytes = embedded_limits()
        .map(|l| l.max_frame_bytes)
        .unwrap_or_else(|_| embedded_max_frame_bytes().unwrap_or(1_048_576));

    let pre_facts = match verify_unix_server_path_pre(address) {
        Ok(facts) => facts,
        Err((true, detail)) => return Err(PeerError::Unavailable(detail)),
        Err((false, detail)) => return Err(PeerError::Refused(detail)),
    };
    let rem_ms = u64::try_from(timeout.as_millis())
        .unwrap_or(DEFAULT_CONNECT_MS)
        .clamp(MIN_CONNECT_MS, MAX_CONNECT_MS);
    let ipc_deadline = IpcDeadline::from_millis_capped(rem_ms, MAX_CONNECT_MS);
    let clock = SystemClock::new();
    let pre_scm = probe_product_services();
    let link = SystemConnector::default()
        .connect(
            address,
            ipc_deadline,
            &FixedTimestampSource::new(clock.now_wall().unwrap_or(Timestamp::UNIX_EPOCH)),
        )
        .map_err(|e| PeerError::Unavailable(format!("ipc connect failed: {e}")))?;

    verify_unix_server_path_post(address, profile, pre_facts)
        .map_err(|e| PeerError::Refused(format!("peer path check rejected: {e}")))?;
    let (claims, connected_ticks, peer_hold) = extract_server_claims(&link, profile, &pre_scm)
        .map_err(|e| PeerError::Refused(format!("peer claims rejected: {e}")))?;

    let mut nonce = [0u8; 32];
    grdr_wire::fill_random_bytes(&mut nonce)
        .map_err(|e| PeerError::Refused(format!("nonce rng failed: {e}")))?;
    let hello = HelloFrame {
        protocol_version: IPC_WIRE_VERSION,
        service: service as i32,
        profile: match profile {
            Profile::Protected => ChannelProfileKind::Protected as i32,
            Profile::User => ChannelProfileKind::User as i32,
            Profile::Inherited => ChannelProfileKind::Inherited as i32,
        },
        client_nonce: nonce.to_vec(),
        pid: std::process::id(),
        capabilities: vec![capability.to_owned()],
    };

    let io_rem = remaining_dur(deadline_at)
        .ok_or_else(|| PeerError::Unavailable("ipc handshake timed out".into()))?;
    let (channel, ready) = open(
        ProtoIpcStream::with_timeouts(link, io_rem, io_rem),
        &claims,
        connected_ticks,
        &policy,
        hello,
        max_frame_bytes,
    )
    .map_err(|e| PeerError::Refused(format!("peer auth rejected: {e}")))?;

    let frame_cap = max_frame_bytes
        .min(usize::try_from(ready.max_frame_bytes).unwrap_or(usize::MAX))
        .max(MIN_FRAME_CAP_BYTES);
    Ok(PeerSession {
        channel,
        frame_cap,
        deadline_at,
        _peer_hold: peer_hold,
    })
}
