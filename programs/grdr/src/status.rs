// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Peer-verified OS IPC channel connector and `grdr status` command (`LocalCommandKind::Status`).

mod report;

use std::process::ExitCode;
use std::time::{Duration, Instant};

use grdr_crypto::fill_random;
use grdr_ipc_os::proto_io::{ProtoIpcStream, ProtoTransportIo};
use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline, SystemConnector};
use grdr_ipc_os::{IpcError, LocalEndpointAddress};
use grdr_model::{ActionAttempt, DecisionReceipt};
use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::frame::{
    IPC_WIRE_VERSION, IpcFrameError, WireFrame, WirePayload, encode_proto_payload,
};
use grdr_wire::messages::{
    ChannelProfileKind, DecideRequestFrame, EndpointServiceKind, HelloFrame, LocalCommandKind,
    LocalRequestFrame, LocalResponseFrame, WireControlPoint,
};
use grdr_wire::peer_auth::{AuthenticatedChannel, Profile, open};
use serde::Serialize;
use uuid::Uuid;

pub(crate) use crate::brand::IpcCallError;
use crate::brand::{
    boot_mono_ms, cli_limits, client_identity_policy, extract_server_claims, ipc_budget_ms,
    probe_product_services, remaining_dur, resolve_endpoint_override, resolve_service_address,
    verify_unix_server_path_post, verify_unix_server_path_pre,
};
use crate::mcp_proxy::{model_to_wire_action, verdict_to_receipt};

const MAX_CREDIT_FRAMES_PER_WAIT: usize = 16;
const CLI_API_VERSION: &str = "grdr.cli.v1alpha1";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CliEnvelope<T: Serialize> {
    pub(crate) api_version: &'static str,
    #[serde(rename = "type")]
    pub(crate) kind: &'static str,
    pub(crate) data: T,
}

pub(crate) trait TimeoutConfigurableStream {
    fn configure_io_timeouts(
        &mut self,
        read: Duration,
        write: Duration,
    ) -> Result<(), IpcFrameError>;
}

impl<L: ProtoTransportIo> TimeoutConfigurableStream for ProtoIpcStream<L> {
    fn configure_io_timeouts(
        &mut self,
        read: Duration,
        write: Duration,
    ) -> Result<(), IpcFrameError> {
        self.set_timeouts(read, write)
    }
}

pub(crate) fn run_status(
    json: bool,
    profile: Profile,
    endpoint_override: Option<&str>,
) -> ExitCode {
    let sanitized =
        match resolve_endpoint_override(EndpointServiceKind::Local, profile, endpoint_override) {
            Ok(val) => val,
            Err(err) => {
                let code = err.exit_status().into_exit_code();
                eprintln!("{}", err.into_message());
                return code;
            }
        };

    let (_, timeout_ms) = match ipc_budget_ms() {
        Ok(b) => b,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };

    match query_local_command(
        LocalCommandKind::Status,
        "",
        Vec::new(),
        profile,
        sanitized.as_deref(),
        timeout_ms,
    ) {
        Ok(resp) if resp.ok => {
            let health = resp.health.unwrap_or_default();
            let details: serde_json::Value =
                serde_json::from_slice(&resp.payload).unwrap_or(serde_json::Value::Null);
            report::print_status_success(json, profile, &health, details)
        }
        Ok(resp) => {
            eprintln!(
                "GRDR-CLI-0005: daemon status refused ({}): {}",
                resp.error_code, resp.message
            );
            crate::check::daemon_refusal_exit_code(&resp)
        }
        Err(err @ (IpcCallError::InvalidUsage(_) | IpcCallError::Refused(_))) => {
            let code = err.exit_status().into_exit_code();
            eprintln!("{}", err.into_message());
            code
        }
        Err(IpcCallError::Unreachable(err)) => {
            eprintln!("GRDR-CLI-0005: grdr-daemon unreachable over OS IPC: {err}");
            crate::cli_term::ExitStatusCode::Unreachable.into_exit_code()
        }
        Err(IpcCallError::FailClosed(err)) => {
            eprintln!("GRDR-CLI-0005: daemon status IPC verification failed: {err}");
            crate::cli_term::ExitStatusCode::NegativeAnswer.into_exit_code()
        }
    }
}

pub(crate) fn query_local_command(
    kind: LocalCommandKind,
    argument: &str,
    payload: Vec<u8>,
    profile: Profile,
    endpoint_override: Option<&str>,
    timeout_ms: u64,
) -> Result<LocalResponseFrame, IpcCallError> {
    let limits = cli_limits().map_err(IpcCallError::FailClosed)?;
    let addr = resolve_service_address(EndpointServiceKind::Local, profile, endpoint_override)?;
    let (ack_dl, verdict_dl) = compute_deadlines(timeout_ms)?;
    let mut chan = connect_and_open(
        EndpointServiceKind::Local,
        &addr,
        profile,
        ack_dl,
        verdict_dl,
        limits.max_frame_bytes,
    )?;
    let req_id = format!("cli-local-{}", Uuid::now_v7().simple());
    chan.send_frame(WireFrame::with_payload(
        1,
        1,
        WirePayload::LocalRequest(LocalRequestFrame {
            request_id: req_id.clone(),
            kind: kind as i32,
            argument: argument.to_owned(),
            payload,
            limit: 0,
        }),
    ))
    .map_err(|e| IpcCallError::FailClosed(format!("send LocalRequest failed: {e}")))?;
    let reply = recv_non_credit_frame(&mut chan, verdict_dl, "local command deadline elapsed")
        .map_err(IpcCallError::FailClosed)?;
    match reply.payload {
        Some(WirePayload::LocalResponse(resp)) if resp.request_id == req_id => Ok(resp),
        Some(WirePayload::Error(err)) => Err(IpcCallError::FailClosed(format!(
            "{}: {}",
            err.code, err.message
        ))),
        _ => Err(IpcCallError::FailClosed(
            "unexpected LocalResponse frame".to_owned(),
        )),
    }
}

pub(crate) fn connect_and_open(
    service: EndpointServiceKind,
    addr: &LocalEndpointAddress,
    profile: Profile,
    connect_deadline: Instant,
    open_deadline: Instant,
    max_frame_bytes: usize,
) -> Result<
    AuthenticatedChannel<ProtoIpcStream<<SystemConnector as Connector>::ConnectedLink>>,
    IpcCallError,
> {
    let (_, cap_ms) = ipc_budget_ms().map_err(IpcCallError::FailClosed)?;
    let policy = client_identity_policy(profile).map_err(IpcCallError::FailClosed)?;
    let pre_facts = verify_unix_server_path_pre(addr)?;
    let rem_ms = remaining_dur(connect_deadline)
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .ok_or_else(|| IpcCallError::Unreachable("ack deadline".to_owned()))?
        .max(1);
    let wall_now = SystemClock::new()
        .now_wall()
        .map_err(|e| IpcCallError::FailClosed(format!("wall clock unavailable: {e}")))?;
    let pre_scm = probe_product_services().map_err(IpcCallError::FailClosed)?;
    let link = SystemConnector::default()
        .connect(
            addr,
            IpcDeadline::from_millis_capped(rem_ms, cap_ms),
            &FixedTimestampSource::new(wall_now),
        )
        .map_err(|err| match err {
            IpcError::Unavailable(_) | IpcError::DeadlineExceeded { .. } => {
                IpcCallError::Unreachable(format!("daemon IPC connect: {err}"))
            }
            other => IpcCallError::FailClosed(format!("daemon IPC connect error: {other}")),
        })?;
    verify_unix_server_path_post(addr, profile, pre_facts).map_err(IpcCallError::FailClosed)?;
    let (claims, ticks, _hold) =
        extract_server_claims(&link, profile, &pre_scm).map_err(IpcCallError::FailClosed)?;
    let mut nonce = [0u8; 16];
    fill_random(&mut nonce).map_err(|e| IpcCallError::FailClosed(format!("CSPRNG failed: {e}")))?;
    let cap = if service == EndpointServiceKind::Local {
        "local.v1"
    } else {
        "decide.v1"
    };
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
        capabilities: vec![cap.to_owned()],
    };
    let io_open = remaining_dur(open_deadline)
        .ok_or_else(|| IpcCallError::Unreachable("open timeout".to_owned()))?;
    let (chan, _ready) = open(
        ProtoIpcStream::with_timeouts(link, io_open, io_open),
        &claims,
        ticks,
        &policy,
        hello,
        max_frame_bytes,
    )
    .map_err(|err| IpcCallError::FailClosed(format!("peer auth failed: {err}")))?;
    Ok(chan)
}

pub(crate) fn recv_non_credit_frame<
    S: grdr_wire::peer_auth::FrameStream + TimeoutConfigurableStream,
>(
    chan: &mut AuthenticatedChannel<S>,
    deadline: Instant,
    label: &str,
) -> Result<WireFrame, String> {
    for _ in 0..MAX_CREDIT_FRAMES_PER_WAIT {
        let rem = remaining_dur(deadline).ok_or_else(|| label.to_owned())?;
        chan.stream_mut()
            .configure_io_timeouts(rem, rem)
            .map_err(|e| format!("configure IPC timeout: {e}"))?;
        let frame = chan.recv_frame().map_err(|e| format!("recv frame: {e}"))?;
        match &frame.payload {
            Some(WirePayload::CreditGrant(_)) | Some(WirePayload::Heartbeat(_)) => continue,
            _ => return Ok(frame),
        }
    }
    Err("exceeded non-verdict control frame budget".to_owned())
}

pub(crate) fn compute_deadlines(timeout_ms: u64) -> Result<(Instant, Instant), IpcCallError> {
    let (ack_cap, _) = ipc_budget_ms().map_err(IpcCallError::FailClosed)?;
    let ack_ms = ack_cap.min(timeout_ms).max(1);
    let now = Instant::now();
    let ack = now
        .checked_add(Duration::from_millis(ack_ms))
        .ok_or_else(|| IpcCallError::FailClosed("ack deadline overflow".to_owned()))?;
    let verdict = now
        .checked_add(Duration::from_millis(timeout_ms))
        .ok_or_else(|| IpcCallError::FailClosed("verdict deadline overflow".to_owned()))?;
    Ok((ack, verdict))
}

pub(crate) fn call_decide_ipc(
    attempt: &ActionAttempt,
    profile: Profile,
    endpoint_override: Option<&str>,
) -> Result<DecisionReceipt, IpcCallError> {
    let limits = cli_limits().map_err(IpcCallError::FailClosed)?;
    let (_, budget_ms) = ipc_budget_ms().map_err(IpcCallError::FailClosed)?;
    let max_frame = limits.max_frame_bytes;
    let raw_payload = serde_json::to_vec(attempt)
        .map_err(|e| IpcCallError::FailClosed(format!("serialize ActionAttempt: {e}")))?;
    let emitted_mono_ms = boot_mono_ms(&SystemClock::new()).map_err(IpcCallError::FailClosed)?;
    let frame = WireFrame::with_payload(
        1,
        1,
        WirePayload::DecideRequest(DecideRequestFrame {
            request_id: attempt.id.clone(),
            hook_seq: 1,
            agent: attempt.agent_name.clone(),
            control_point: WireControlPoint::Hook as i32,
            action_class: model_to_wire_action(attempt.action_class) as i32,
            session_id: attempt.session_id.clone(),
            target: attempt.target.clone(),
            summary: attempt.summary.clone(),
            command_line: attempt.target.clone(),
            cwd: String::new(),
            sha256: String::new(),
            emitted_mono_ms,
            tool_name: attempt.skill_used.clone().unwrap_or_default(),
            raw_payload,
            ..Default::default()
        }),
    );
    encode_proto_payload(&frame, max_frame)
        .map_err(|err| IpcCallError::FailClosed(format!("request frame exceeds cap: {err}")))?;
    let addr = resolve_service_address(EndpointServiceKind::Decide, profile, endpoint_override)?;
    let (ack_dl, verdict_dl) = compute_deadlines(budget_ms)?;
    let mut chan = connect_and_open(
        EndpointServiceKind::Decide,
        &addr,
        profile,
        ack_dl,
        ack_dl,
        max_frame,
    )?;
    chan.send_frame(frame)
        .map_err(|e| IpcCallError::FailClosed(format!("send DecideRequest failed: {e}")))?;
    let first = recv_non_credit_frame(&mut chan, ack_dl, "ack deadline elapsed")
        .map_err(IpcCallError::FailClosed)?;
    let vframe = match first.payload {
        Some(WirePayload::DecideVerdict(v)) if v.request_id == attempt.id => v,
        Some(WirePayload::DecideAck(ack)) if ack.request_id == attempt.id => {
            let second = recv_non_credit_frame(&mut chan, verdict_dl, "verdict deadline elapsed")
                .map_err(IpcCallError::FailClosed)?;
            match second.payload {
                Some(WirePayload::DecideVerdict(v)) if v.request_id == attempt.id => v,
                Some(WirePayload::Error(err)) => {
                    return Err(IpcCallError::FailClosed(format!(
                        "daemon-{}: {}",
                        err.code, err.message
                    )));
                }
                _ => {
                    return Err(IpcCallError::FailClosed(
                        "unexpected verdict frame".to_owned(),
                    ));
                }
            }
        }
        Some(WirePayload::Error(err)) => {
            return Err(IpcCallError::FailClosed(format!(
                "daemon-{}: {}",
                err.code, err.message
            )));
        }
        _ => {
            return Err(IpcCallError::FailClosed(
                "unexpected response frame".to_owned(),
            ));
        }
    };
    let now = SystemClock::new().now_wall().unwrap_or(attempt.timestamp);
    Ok(verdict_to_receipt(attempt, vframe, now))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_rejects_protected_override_and_obsolete_http_url() {
        assert_eq!(
            run_status(true, Profile::User, Some("http://127.0.0.1:8788")),
            ExitCode::from(2)
        );
        assert_eq!(
            run_status(true, Profile::Protected, Some("custom-pipe")),
            ExitCode::from(4)
        );
        assert_eq!(
            run_status(true, Profile::Protected, Some("http://127.0.0.1:8788")),
            ExitCode::from(2)
        );
        assert_eq!(
            run_status(true, Profile::Protected, None),
            ExitCode::from(5)
        );
    }
    #[test]
    fn local_command_budget_exceeds_connect_ack_window() {
        let (ack_cap, total_ms) = ipc_budget_ms().expect("limits.toml loads");
        assert!(
            total_ms > ack_cap,
            "local command budget ({total_ms} ms) must exceed initial connect/ack cap ({ack_cap} ms)"
        );
        let (ack_dl, verdict_dl) = compute_deadlines(total_ms).expect("deadlines compute");
        assert!(
            verdict_dl > ack_dl,
            "open handshake deadline must exceed the initial connect deadline for Local/Doctor probes"
        );
    }
}
