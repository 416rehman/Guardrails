// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! OS-specific endpoint path checks, named pipe SDDL DACLs, Unix domain socket binding,
//! and worker-side kernel peer credential verification (`1500 ms` handshake budget).

use std::time::Duration;

use grdr_ipc_os::proto_io::ProtoIpcStream;
#[cfg(unix)]
use grdr_os_clock::{Clock, SystemClock};
#[cfg(windows)]
use grdr_os_service::pipe_dacl::{
    NamedPipeAccessRight, PipeMandatoryLabel, PipeSecurityProfile, build_named_pipe_dacl,
};

#[cfg(windows)]
use grdr_wire::endpoint::ResolvedEndpoint;
#[cfg(windows)]
use grdr_wire::frame::embedded_max_frame_bytes;
use grdr_wire::messages::{EndpointServiceKind, HandoverStage};
#[cfg(unix)]
use grdr_wire::peer_auth::accept;
use grdr_wire::peer_auth::{AuthenticatedChannel, OsPeerClaims, Profile, ServerIdentityPolicy};
#[cfg(windows)]
use grdr_wire::peer_auth::{Evidence, Refusal, accept_deferred_windows};
use thiserror::Error;

use crate::local_dispatch::authorize_client;
use crate::sensor_ingest::admit_sensor_ingest_peer;
#[cfg(windows)]
use crate::sensor_ingest::protected_sensor_windows_principal_allowed;
#[cfg(unix)]
use crate::sensor_ingest::verify_unix_hold_alive;
#[cfg(unix)]
pub use crate::unix_endpoint::{BoundEndpoint, bind_platform_endpoint};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(1_500);
const MIN_STANDARD_INTEGRITY_RID: u32 = 0x2000;
const MIN_PROTECTED_SENSOR_INTEGRITY_RID: u32 = 0x3000;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IpcServerError {
    #[error("GRDR-DAEM-0003: endpoint IPC server failed: {0}")]
    Failed(String),
}

#[cfg(windows)]
pub type PlatformChannelStream =
    ProtoIpcStream<grdr_ipc_os::windows_pipe_server::WindowsServerPipeStream>;
#[cfg(unix)]
pub type PlatformChannelStream = ProtoIpcStream<grdr_ipc_os::unix_domain::UnixDomainLink>;

#[derive(Clone)]
pub struct AuthContext {
    pub service: EndpointServiceKind,
    pub profile: Profile,
    pub policy: ServerIdentityPolicy,
    pub max_frame_bytes: usize,
}

#[cfg(windows)]
pub struct BoundEndpoint {
    pub auth: AuthContext,
    pub endpoint_label: String,
    pub acceptor: grdr_ipc_os::windows_pipe_server::WindowsNamedPipeAcceptor,
}

#[cfg(windows)]
pub fn bind_platform_endpoint(
    service: EndpointServiceKind,
    profile: Profile,
    resolved: &ResolvedEndpoint,
) -> Result<BoundEndpoint, IpcServerError> {
    use grdr_ipc_os::windows_pipe_server::WindowsNamedPipeAcceptor;

    let pipe_name = resolved
        .pipe_name
        .as_deref()
        .ok_or_else(|| IpcServerError::Failed("missing Windows named pipe endpoint".to_string()))?;
    let (sddl, allowed_sids) = build_windows_pipe_security(pipe_name, service, profile)?;
    let acceptor = WindowsNamedPipeAcceptor::bind(pipe_name, &sddl)
        .map_err(|err| IpcServerError::Failed(format!("bind `{pipe_name}` failed: {err}")))?;
    let policy = server_identity_policy(profile, service, allowed_sids);
    let max_frame_bytes = embedded_max_frame_bytes().unwrap_or(1_048_576);
    Ok(BoundEndpoint {
        auth: AuthContext {
            service,
            profile,
            policy,
            max_frame_bytes,
        },
        endpoint_label: pipe_name.to_string(),
        acceptor,
    })
}

#[cfg(windows)]
pub fn authenticate_accepted_stream(
    stream: grdr_ipc_os::windows_pipe_server::WindowsServerPipeStream,
    auth: &AuthContext,
    digest: &str,
    epoch: u64,
) -> Result<
    (
        AuthenticatedChannel<PlatformChannelStream>,
        crate::state::AuthenticatedClientInfo,
    ),
    String,
> {
    let connected_at = stream.connected_at_100ns();
    let (pre_claims, proc_hold) =
        grdr_peer_os::win_peer::read_windows_pipe_client_pre(stream.borrowed_handle())
            .map_err(|e| format!("GRDR-DAEM-0004: pre-auth peer failed: {e}"))?;
    let expected_pid = pre_claims.pid;
    let expected_sid = pre_claims.peer_sid.clone();
    let win_elevated_admin = grdr_peer_os::windows_handle_is_elevated_admin(
        std::os::windows::io::AsHandle::as_handle(&proc_hold),
    )
    .ok();
    let mut policy = auth.policy.clone();
    if auth.profile == Profile::Protected {
        if is_anonymous_or_guest_sid(&expected_sid) {
            return Err("GRDR-DAEM-0004: anonymous or guest SID refused".to_string());
        }
        if auth.service == EndpointServiceKind::SensorIngest
            && !protected_sensor_windows_principal_allowed(
                &expected_sid,
                &auth.policy.allowed_windows_sids,
                win_elevated_admin,
            )
        {
            return Err(
                "GRDR-DAEM-0004: protected sensor ingest requires privileged local principal"
                    .to_string(),
            );
        }
        policy.allowed_windows_sids = vec![expected_sid.clone()];
    }

    let proto = ProtoIpcStream::with_timeouts(stream, HANDSHAKE_TIMEOUT, HANDSHAKE_TIMEOUT);
    let pending = accept_deferred_windows(proto, connected_at, &policy)
        .map_err(|r| format!("GRDR-DAEM-0004: peer rejected ({}): {r}", r.code()))?;
    let (chan, _hello) = pending
        .first_frame_with_claims(
            auth.service,
            digest,
            epoch,
            HandoverStage::Normal,
            auth.max_frame_bytes,
            Some(|s: &mut PlatformChannelStream| {
                let verified = grdr_peer_os::win_peer::verify_windows_pipe_client_post_read(
                    s.get_ref().borrowed_handle(),
                    &proc_hold,
                    expected_pid,
                    &expected_sid,
                )
                .map_err(|err| {
                    Refusal::UnauthenticatedPeer(Evidence::MissingPeerToken {
                        detail: err.to_string(),
                    })
                })?;
                if auth.service == EndpointServiceKind::SensorIngest {
                    admit_sensor_ingest_peer(Some(verified.pid), verified.peer_started_at_100ns)?;
                }
                Ok(OsPeerClaims::Windows(verified))
            }),
        )
        .map_err(|r| format!("handshake refused ({}): {r}", r.code()))?;
    let info = authorize_client(
        &chan,
        auth.service,
        pre_claims.peer_started_at_100ns,
        win_elevated_admin,
    );
    drop(proc_hold);
    Ok((chan, info))
}

#[cfg(windows)]
fn is_anonymous_or_guest_sid(sid: &str) -> bool {
    sid.trim().is_empty() || matches!(sid, "S-1-5-7" | "S-1-5-32-546") || sid.ends_with("-501")
}

#[cfg(windows)]
fn build_windows_pipe_security(
    pipe_name: &str,
    service: EndpointServiceKind,
    profile: Profile,
) -> Result<(String, Vec<String>), IpcServerError> {
    let client_rights = [
        NamedPipeAccessRight::FileReadData,
        NamedPipeAccessRight::FileWriteData,
        NamedPipeAccessRight::FileReadAttributes,
        NamedPipeAccessRight::ReadControl,
        NamedPipeAccessRight::Synchronize,
    ];
    let current_sid = grdr_peer_os::win_peer::current_process_sid().ok();
    let (dacl_profile, allowed_sids) = match (profile, current_sid) {
        (Profile::Protected, cur_opt) => {
            let service_sid = cur_opt.clone().unwrap_or_else(|| "S-1-5-18".to_string());
            let mandatory_label = match service {
                EndpointServiceKind::Decide => PipeMandatoryLabel::Low,
                EndpointServiceKind::SensorIngest => PipeMandatoryLabel::High,
                _ => PipeMandatoryLabel::Medium,
            };
            let mut sids = vec!["S-1-5-18".to_string()];
            if let Some(cur) = cur_opt {
                sids.push(cur);
            }
            (
                PipeSecurityProfile::ProtectedService {
                    service_sid,
                    mandatory_label,
                },
                sids,
            )
        }
        (_, Some(user_sid)) => (
            PipeSecurityProfile::UserSession {
                user_sid: user_sid.clone(),
            },
            vec![user_sid],
        ),
        (_, None) => {
            return Err(IpcServerError::Failed(
                "unable to query current process user SID for named pipe DACL".to_string(),
            ));
        }
    };

    let spec = build_named_pipe_dacl(pipe_name, &dacl_profile, &client_rights)
        .map_err(|err| IpcServerError::Failed(format!("pipe DACL failed: {err}")))?;
    Ok((spec.sddl, allowed_sids))
}

#[cfg(unix)]
pub fn authenticate_accepted_stream(
    link: grdr_ipc_os::unix_domain::UnixDomainLink,
    auth: &AuthContext,
    digest: &str,
    epoch: u64,
) -> Result<
    (
        AuthenticatedChannel<PlatformChannelStream>,
        crate::state::AuthenticatedClientInfo,
    ),
    String,
> {
    let clock = SystemClock::new();
    let stamp = grdr_peer_os::unix_peer::UnixConnectStamp {
        boot_uptime_ms: clock
            .boot_uptime()
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
        wall_unix_us: clock
            .now_wall()
            .ok()
            .and_then(|t| u64::try_from(t.as_microsecond()).ok())
            .unwrap_or(0),
    };
    let peer_hold = grdr_peer_os::unix_peer::read_unix_socket_peer(link.borrowed_fd(), stamp)
        .map_err(|e| format!("GRDR-DAEM-0004: unix peer check failed: {e}"))?;
    let mut policy = auth.policy.clone();
    if auth.profile == Profile::Protected {
        if peer_hold.claims.uid == u32::MAX {
            return Err("GRDR-DAEM-0004: unverified unix uid refused".to_string());
        }
        if auth.service != EndpointServiceKind::SensorIngest {
            policy.allowed_client_uids = vec![peer_hold.claims.uid];
        }
    }

    let claims = OsPeerClaims::Unix(peer_hold.claims.clone());
    let stream = ProtoIpcStream::with_timeouts(link, HANDSHAKE_TIMEOUT, HANDSHAKE_TIMEOUT);
    let pending = accept(stream, &claims, stamp.for_platform(), &policy)
        .map_err(|r| format!("GRDR-DAEM-0004: unix peer refused ({}): {r}", r.code()))?;
    let (chan, _hello) = if auth.service == EndpointServiceKind::SensorIngest {
        pending
            .first_frame_with_claims(
                auth.service,
                digest,
                epoch,
                HandoverStage::Normal,
                auth.max_frame_bytes,
                Some(|_s: &mut PlatformChannelStream| {
                    verify_unix_hold_alive(&peer_hold)?;
                    admit_sensor_ingest_peer(
                        peer_hold.claims.pid,
                        peer_hold.chain_started_at_ticks(),
                    )?;
                    verify_unix_hold_alive(&peer_hold)?;
                    Ok(claims.clone())
                }),
            )
            .map_err(|r| format!("handshake refused ({}): {r}", r.code()))?
    } else {
        pending
            .first_frame(
                auth.service,
                digest,
                epoch,
                HandoverStage::Normal,
                auth.max_frame_bytes,
            )
            .map_err(|r| format!("handshake refused ({}): {r}", r.code()))?
    };
    let info = authorize_client(
        &chan,
        auth.service,
        peer_hold.chain_started_at_ticks(),
        None,
    );
    drop(peer_hold);
    Ok((chan, info))
}

pub(crate) fn server_identity_policy(
    profile: Profile,
    service: EndpointServiceKind,
    allowed_windows_sids: Vec<String>,
) -> ServerIdentityPolicy {
    let uid = grdr_peer_os::unix_peer::current_effective_ids().map_or(u32::MAX, |ids| ids.0);
    let allowed_client_uids = match profile {
        Profile::Protected | Profile::Inherited => vec![uid, 0],
        Profile::User => vec![uid],
    };
    let minimum_integrity_rid =
        if profile == Profile::Protected && service == EndpointServiceKind::SensorIngest {
            MIN_PROTECTED_SENSOR_INTEGRITY_RID
        } else {
            MIN_STANDARD_INTEGRITY_RID
        };
    ServerIdentityPolicy {
        profile,
        allowed_client_uids,
        allowed_windows_sids,
        minimum_integrity_rid,
        reject_app_container: service != EndpointServiceKind::Decide,
        require_start_time_before_connect: true,
        require_open_as_self_pipe_check: cfg!(windows),
        require_kernel_peer_token: cfg!(unix),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensor_ingest_policy_enforces_protected_high_integrity_and_rejects_app_container() {
        let protected = server_identity_policy(
            Profile::Protected,
            EndpointServiceKind::SensorIngest,
            vec!["S-1-5-18".into()],
        );
        assert_eq!(
            protected.minimum_integrity_rid,
            MIN_PROTECTED_SENSOR_INTEGRITY_RID
        );
        assert!(protected.reject_app_container);

        let user = server_identity_policy(
            Profile::User,
            EndpointServiceKind::SensorIngest,
            vec!["S-1-5-21-1".into()],
        );
        assert_eq!(user.minimum_integrity_rid, MIN_STANDARD_INTEGRITY_RID);
        assert!(user.reject_app_container);

        let decide = server_identity_policy(
            Profile::Protected,
            EndpointServiceKind::Decide,
            vec!["S-1-5-18".into()],
        );
        assert_eq!(decide.minimum_integrity_rid, MIN_STANDARD_INTEGRITY_RID);
        assert!(!decide.reject_app_container);
    }
}
