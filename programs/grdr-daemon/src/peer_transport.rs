// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! OS-specific endpoint path checks, named pipe SDDL DACLs, Unix domain socket binding,
//! and worker-side kernel peer credential verification (`1500 ms` handshake budget).

use std::time::Duration;

use grdr_ipc_os::proto_io::ProtoIpcStream;
#[cfg(unix)]
use grdr_os_clock::{Clock, SystemClock};
#[cfg(any(windows, test))]
use grdr_os_service::pipe_dacl::{
    AppContainerClients, NamedPipeAccessRight, PipeMandatoryLabel, PipeSecurityProfile,
    build_named_pipe_dacl,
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

use crate::sensor_ingest::admit_sensor_ingest_peer;
#[cfg(windows)]
use crate::sensor_ingest::protected_sensor_windows_principal_allowed;
#[cfg(unix)]
use crate::sensor_ingest::verify_unix_hold_alive;
#[cfg(unix)]
pub use crate::unix_endpoint::{BoundEndpoint, bind_platform_endpoint};

use crate::local_dispatch::authorize_client;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(1_500);
/// Contained hooks (AppContainer, Low integrity) must still reach a Protected `Decide` pipe.
const MIN_CONTAINED_HOOK_INTEGRITY_RID: u32 = 0x1000;
pub(crate) const MIN_STANDARD_INTEGRITY_RID: u32 = 0x2000;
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
    state: &crate::state::DaemonState,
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
        chan.peer().pid().map(|pid| {
            std::sync::Arc::new(grdr_peer_os::peer_hold::PeerProcessHold::from_windows(
                pid,
                chan.peer()
                    .started_at_ticks()
                    .or(pre_claims.peer_started_at_100ns)
                    .unwrap_or(0),
                proc_hold,
            ))
        }),
        state,
    );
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
    let current_sid = grdr_peer_os::win_peer::current_process_sid().ok();
    build_windows_pipe_security_for_token(pipe_name, service, profile, current_sid.as_deref())
}

#[cfg(any(windows, test))]
fn build_windows_pipe_security_for_token(
    pipe_name: &str,
    service: EndpointServiceKind,
    profile: Profile,
    current_sid: Option<&str>,
) -> Result<(String, Vec<String>), IpcServerError> {
    let client_rights = [
        NamedPipeAccessRight::FileReadData,
        NamedPipeAccessRight::FileWriteData,
        NamedPipeAccessRight::FileReadAttributes,
        NamedPipeAccessRight::ReadControl,
        NamedPipeAccessRight::Synchronize,
    ];
    if profile == Profile::Protected {
        let identities = grdr_wire::windows_identity::DeclaredWindowsIdentities::embedded()
            .map_err(|err| {
                IpcServerError::Failed(format!(
                    "GRDR-DAEM-0021: declared Windows service identity manifest invalid: {err}"
                ))
            })?;
        let Some(token_sid) = current_sid else {
            return Err(IpcServerError::Failed(
                "GRDR-DAEM-0021: unable to read daemon token SID for Protected pipe".to_string(),
            ));
        };
        if !identities.daemon_token_matches(token_sid) {
            let expected = identities
                .daemon()
                .map(|d| d.account_sid.as_str())
                .unwrap_or("<missing>");
            return Err(IpcServerError::Failed(format!(
                "GRDR-DAEM-0021: daemon process token `{token_sid}` does not match declared Protected identity `{expected}`"
            )));
        }
        let owner_sid = identities
            .daemon()
            .map(|d| d.account_sid.clone())
            .ok_or_else(|| {
                IpcServerError::Failed(
                    "GRDR-DAEM-0021: declared Windows daemon identity missing".to_string(),
                )
            })?;
        let mandatory_label = PipeMandatoryLabel::for_minimum_integrity(minimum_integrity_rid(
            Profile::Protected,
            service,
        ));
        let app_container_clients = if admits_contained_hooks(Profile::Protected, service) {
            AppContainerClients::AllPackages
        } else {
            AppContainerClients::Refused
        };
        let spec = grdr_os_service::pipe_dacl::build_declared_protected_pipe_dacl(
            pipe_name,
            &owner_sid,
            mandatory_label,
            app_container_clients,
            &client_rights,
            identities,
        )
        .map_err(|err| IpcServerError::Failed(format!("pipe DACL failed: {err}")))?;
        return Ok((spec.sddl, identities.daemon_pipe_and_service_sids()));
    }

    let Some(user_sid) = current_sid else {
        return Err(IpcServerError::Failed(
            "unable to query current process user SID for named pipe DACL".to_string(),
        ));
    };
    let dacl_profile = PipeSecurityProfile::UserSession {
        user_sid: user_sid.to_string(),
    };
    let allowed_sids = vec![user_sid.to_string()];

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
    state: &crate::state::DaemonState,
) -> Result<
    (
        AuthenticatedChannel<PlatformChannelStream>,
        crate::state::AuthenticatedClientInfo,
    ),
    String,
> {
    let stamp = connect_stamp();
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
    let expected_started_at_ticks = peer_hold.chain_started_at_ticks();
    confirm_peer_unchanged(&peer_hold)?;
    let info = authorize_client(
        &chan,
        auth.service,
        expected_started_at_ticks,
        None,
        grdr_peer_os::peer_hold::PeerProcessHold::from_unix(peer_hold).map(std::sync::Arc::new),
        state,
    );
    Ok((chan, info))
}

#[cfg(unix)]
fn connect_stamp() -> grdr_peer_os::unix_peer::UnixConnectStamp {
    let clock = SystemClock::new();
    grdr_peer_os::unix_peer::UnixConnectStamp {
        boot_uptime_ms: clock
            .boot_uptime()
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
        wall_unix_us: clock
            .now_wall()
            .ok()
            .and_then(|t| u64::try_from(t.as_microsecond()).ok())
            .unwrap_or(0),
    }
}

/// The caller's access was judged by pid; the held pidfd or pid version proves that pid still
/// names the process that connected.
#[cfg(unix)]
fn confirm_peer_unchanged(peer_hold: &grdr_peer_os::unix_peer::UnixPeerHold) -> Result<(), String> {
    verify_unix_hold_alive(peer_hold).map_err(|r| {
        format!(
            "GRDR-DAEM-0004: peer changed during authorization ({}): {r}",
            r.code()
        )
    })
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
    ServerIdentityPolicy {
        profile,
        allowed_client_uids,
        allowed_windows_sids,
        minimum_integrity_rid: minimum_integrity_rid(profile, service),
        reject_app_container: !admits_contained_hooks(profile, service),
        require_start_time_before_connect: true,
        require_open_as_self_pipe_check: cfg!(windows),
        require_kernel_peer_token: cfg!(unix),
    }
}

/// Whether contained hooks (AppContainer and Low integrity) may connect: only to a Protected
/// `Decide` pipe. The integrity floor, the pipe's mandatory label, its AppContainer ACE and the
/// peer policy all follow this one answer.
const fn admits_contained_hooks(profile: Profile, service: EndpointServiceKind) -> bool {
    matches!(
        (profile, service),
        (Profile::Protected, EndpointServiceKind::Decide)
    )
}

/// The lowest integrity level a client may run at; the Protected pipe's mandatory label is
/// derived from the same value.
const fn minimum_integrity_rid(profile: Profile, service: EndpointServiceKind) -> u32 {
    if admits_contained_hooks(profile, service) {
        return MIN_CONTAINED_HOOK_INTEGRITY_RID;
    }
    match (profile, service) {
        (Profile::Protected, EndpointServiceKind::SensorIngest) => {
            MIN_PROTECTED_SENSOR_INTEGRITY_RID
        }
        _ => MIN_STANDARD_INTEGRITY_RID,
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
        assert_eq!(decide.minimum_integrity_rid, 0x1000);
        assert!(!decide.reject_app_container);

        let local = server_identity_policy(
            Profile::Protected,
            EndpointServiceKind::Local,
            vec!["S-1-5-18".into()],
        );
        assert!(local.minimum_integrity_rid >= 0x2000);
        assert!(local.reject_app_container);
        let user_decide = server_identity_policy(
            Profile::User,
            EndpointServiceKind::Decide,
            vec!["S-1-5-21-1".into()],
        );
        assert_eq!(
            user_decide.minimum_integrity_rid,
            MIN_STANDARD_INTEGRITY_RID
        );
        assert!(user_decide.reject_app_container);
    }

    #[cfg(windows)]
    #[test]
    fn only_the_protected_decide_pipe_admits_app_containers() {
        let pipe = r"\\.\pipe\grdr-test-ac";
        for service in [
            EndpointServiceKind::Decide,
            EndpointServiceKind::Local,
            EndpointServiceKind::SensorIngest,
        ] {
            let (protected, allowed) = build_windows_pipe_security_for_token(
                pipe,
                service,
                Profile::Protected,
                Some("S-1-5-18"),
            )
            .expect("sddl");
            assert!(allowed.contains(&"S-1-5-18".to_string()));
            assert_eq!(
                protected.contains(";;;AC)"),
                service == EndpointServiceKind::Decide,
                "{service:?}: {protected}"
            );
            let (user, _) = build_windows_pipe_security_for_token(
                pipe,
                service,
                Profile::User,
                Some("S-1-5-21-7-8-9-1001"),
            )
            .expect("sddl");
            assert!(!user.contains(";;;AC)"), "{service:?}: {user}");
        }
    }

    #[test]
    fn protected_pipe_refuses_mismatched_and_missing_process_tokens() {
        let pipe = r"\\.\pipe\grdr-test-guard";
        let daemon_svc_sid =
            grdr_wire::windows_identity::derive_windows_service_sid("grdr-daemon").unwrap();
        for bad_sid in [
            None,
            Some("S-1-5-21-7-8-9-1001"),
            Some("S-1-5-19"),
            Some("S-1-5-20"),
            Some(daemon_svc_sid.as_str()),
        ] {
            let err = build_windows_pipe_security_for_token(
                pipe,
                EndpointServiceKind::Local,
                Profile::Protected,
                bad_sid,
            )
            .expect_err("non-declared token must refuse Protected pipe setup");
            assert!(err.to_string().contains("GRDR-DAEM-0021"), "{err}");
        }
    }

    /// The child half of `a_peer_that_exits_during_authorization_is_refused`: connects to the
    /// socket the parent names and waits to be killed.
    #[cfg(unix)]
    #[test]
    #[ignore = "run by a_peer_that_exits_during_authorization_is_refused as its peer"]
    fn peer_exit_helper_connects_and_waits() {
        let Some(path) = std::env::var_os(PEER_SOCKET_ENV) else {
            return;
        };
        let _stream = std::os::unix::net::UnixStream::connect(path).expect("connect");
        std::thread::sleep(Duration::from_secs(60));
    }

    #[cfg(unix)]
    const PEER_SOCKET_ENV: &str = "GRDR_TEST_PEER_SOCKET";

    #[cfg(unix)]
    #[test]
    fn a_peer_that_exits_during_authorization_is_refused() {
        use std::os::fd::AsFd as _;

        let dir = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!(".grdr-pt-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("p.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let mut child = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "peer_transport::tests::peer_exit_helper_connects_and_waits",
                "--ignored",
                "--test-threads=1",
            ])
            .env(PEER_SOCKET_ENV, &path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn peer");
        let (stream, _) = listener.accept().expect("accept");
        let hold = grdr_peer_os::unix_peer::read_unix_socket_peer(stream.as_fd(), connect_stamp())
            .expect("peer hold");
        assert_eq!(hold.claims.pid, Some(child.id()));
        assert!(confirm_peer_unchanged(&hold).is_ok());

        child.kill().expect("kill peer");
        child.wait().expect("reap peer");
        let refused = confirm_peer_unchanged(&hold).expect_err("an exited peer is refused");
        assert!(
            refused.contains("peer changed during authorization"),
            "{refused}"
        );
        drop(stream);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn low_integrity_decide_peer_passes_the_protected_policy_and_fails_local() {
        let low_peer = grdr_wire::peer_auth::WindowsPeerClaims {
            pid: 4242,
            peer_sid: "S-1-5-21-7-8-9-1001".into(),
            integrity_rid: 0x1000,
            is_app_container: true,
            logon_session: None,
            thread_token_open_as_self: true,
            peer_started_at_100ns: Some(1),
            server_pid_from_pipe: None,
            pipe_owner_sid: None,
            scm_pre_pids: Vec::new(),
            scm_post_pids: Vec::new(),
            scm_state: grdr_wire::peer_auth::ScmServiceState::Unknown,
            scm_expected_sid: None,
        };
        let allowed = vec![low_peer.peer_sid.clone()];
        let claims = OsPeerClaims::Windows(low_peer);
        let decide = server_identity_policy(
            Profile::Protected,
            EndpointServiceKind::Decide,
            allowed.clone(),
        );
        assert!(grdr_wire::peer_policy::verify_client_peer(&claims, 2, &decide).is_ok());
        let local = server_identity_policy(Profile::Protected, EndpointServiceKind::Local, allowed);
        assert!(grdr_wire::peer_policy::verify_client_peer(&claims, 2, &local).is_err());
    }
}
