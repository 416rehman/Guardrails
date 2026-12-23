// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! OS peer-authenticated local IPC transport for `HookBrokerEngine` verdict providers.

use std::time::{Duration, Instant};

use grdr_broker::{PeerAuthenticatedTransport, ProviderEvalError};
use grdr_model::InstallProfile;

use crate::state::now_wall;

const MAX_PROVIDER_REQUEST_BYTES: usize = 65_536;

/// OS peer-authenticated local IPC transport (`SO_PEERCRED` / `getpeereid` on Unix domain
/// sockets, overlapped `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` named pipes with server
/// process token + owner SID verification on Windows). Rejects unauthenticated HTTP and refuses
/// `mtls://` until mTLS client identity is configured.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OsIpcTransport {
    profile: InstallProfile,
}

impl OsIpcTransport {
    pub(crate) const fn new(profile: InstallProfile) -> Self {
        Self { profile }
    }
}

impl PeerAuthenticatedTransport for OsIpcTransport {
    fn call(
        &self,
        endpoint: &str,
        request_bytes: &[u8],
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<Vec<u8>, ProviderEvalError> {
        if request_bytes.len() > MAX_PROVIDER_REQUEST_BYTES {
            return Err(ProviderEvalError::MalformedResponse(
                "provider IPC request exceeds maximum size".to_owned(),
            ));
        }
        if endpoint.starts_with("mtls://") {
            return Err(ProviderEvalError::Unavailable(
                "mTLS provider transport is not configured on this daemon".to_owned(),
            ));
        }
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return Err(ProviderEvalError::Timeout);
        };
        #[cfg(unix)]
        if let Some(rest) = endpoint.strip_prefix("unix:///") {
            return call_unix_socket(
                rest,
                self.profile,
                request_bytes,
                deadline,
                max_response_bytes,
            );
        }
        #[cfg(windows)]
        if endpoint.starts_with(r"\\.\pipe\") {
            return call_windows_pipe(
                endpoint,
                self.profile,
                request_bytes,
                timeout,
                deadline,
                max_response_bytes,
            );
        }
        let _ = (timeout, deadline, max_response_bytes);
        Err(ProviderEvalError::Unavailable(
            "unsupported peer-authenticated provider endpoint on this OS".to_owned(),
        ))
    }
}

fn map_ipc_err(err: grdr_ipc_os::IpcError) -> ProviderEvalError {
    match err {
        grdr_ipc_os::IpcError::DeadlineExceeded { .. } => ProviderEvalError::Timeout,
        other => ProviderEvalError::Unavailable(other.to_string()),
    }
}

fn encode_length_prefixed(payload: &[u8]) -> Result<Vec<u8>, ProviderEvalError> {
    let len = u32::try_from(payload.len())
        .map_err(|_| ProviderEvalError::MalformedResponse("request exceeds u32 length".into()))?;
    let mut out = Vec::with_capacity(payload.len().saturating_add(4));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn validate_response_len(
    len_buf: [u8; 4],
    max_response_bytes: usize,
) -> Result<usize, ProviderEvalError> {
    let resp_len = usize::try_from(u32::from_be_bytes(len_buf)).map_err(|_| {
        ProviderEvalError::MalformedResponse("provider IPC response length invalid".into())
    })?;
    if resp_len == 0 || resp_len > max_response_bytes {
        return Err(ProviderEvalError::MalformedResponse(
            "provider IPC response empty or exceeds bound".into(),
        ));
    }
    Ok(resp_len)
}

#[cfg(unix)]
fn call_unix_socket(
    path_without_leading_slash: &str,
    profile: InstallProfile,
    request_bytes: &[u8],
    deadline: Instant,
    max_response_bytes: usize,
) -> Result<Vec<u8>, ProviderEvalError> {
    use std::path::PathBuf;

    let path = PathBuf::from(format!("/{path_without_leading_slash}"));
    grdr_peer_os::fs_open::check_no_ancestor_symlinks(&path).map_err(|err| {
        ProviderEvalError::Unavailable(format!("provider socket path rejected: {err}"))
    })?;
    let stream = grdr_ipc_os::unix_domain_connect::connect_unix_deadline(&path, deadline)
        .map_err(map_ipc_err)?;
    let mut link =
        grdr_ipc_os::UnixDomainLink::from_stream(stream, now_wall()).map_err(map_ipc_err)?;
    let (peer_uid, _) = grdr_peer_os::unix_peer::read_unix_socket_peer_ids(link.borrowed_fd())
        .map_err(|err| {
            ProviderEvalError::Unavailable(format!("read provider peer credentials failed: {err}"))
        })?;
    let Some((my_uid, _)) = grdr_peer_os::unix_peer::current_effective_ids() else {
        return Err(ProviderEvalError::Unavailable(
            "cannot resolve current effective uid".to_owned(),
        ));
    };
    let peer_trusted = match profile {
        InstallProfile::User => peer_uid == my_uid,
        InstallProfile::Protected => peer_uid == 0 || peer_uid == my_uid,
    };
    if !peer_trusted {
        return Err(ProviderEvalError::Unavailable(format!(
            "provider socket peer uid {peer_uid} rejected"
        )));
    }
    let framed = encode_length_prefixed(request_bytes)?;
    link.write_all_raw_until(&framed, deadline)
        .map_err(map_ipc_err)?;
    let mut len_buf = [0u8; 4];
    link.read_exact_raw_until(&mut len_buf, deadline)
        .map_err(map_ipc_err)?;
    let resp_len = validate_response_len(len_buf, max_response_bytes)?;
    let mut buf = vec![0u8; resp_len];
    link.read_exact_raw_until(&mut buf, deadline)
        .map_err(map_ipc_err)?;
    Ok(buf)
}

#[cfg(windows)]
fn call_windows_pipe(
    endpoint: &str,
    profile: InstallProfile,
    request_bytes: &[u8],
    timeout: Duration,
    deadline: Instant,
    max_response_bytes: usize,
) -> Result<Vec<u8>, ProviderEvalError> {
    use grdr_ipc_os::{
        Connector as _, FixedTimestampSource, IpcDeadline, LocalEndpointAddress,
        WindowsNamedPipeConnector,
    };

    let timeout_ms = u64::try_from(timeout.as_millis().max(1)).unwrap_or(u64::MAX);
    let ipc_deadline = IpcDeadline::from_millis_capped(timeout_ms, timeout_ms);
    let addr = LocalEndpointAddress::WindowsPipe {
        pipe_name: endpoint.to_owned(),
    };
    let clock = FixedTimestampSource::new(now_wall());
    let link = WindowsNamedPipeConnector::default()
        .connect(&addr, ipc_deadline, &clock)
        .map_err(map_ipc_err)?;
    // Use Profile::User here so win_peer always inspects the live server process token and
    // is_app_container flag (Profile::Protected skips token inspection when service_names is empty).
    let claims = grdr_peer_os::win_peer::read_windows_pipe_server(
        link.borrowed_handle(),
        grdr_wire::peer_auth::Profile::User,
        &[],
        &[],
    )
    .map_err(|err| {
        ProviderEvalError::Unavailable(format!("verify provider named pipe peer failed: {err}"))
    })?;
    if claims.is_app_container {
        return Err(ProviderEvalError::Unavailable(
            "provider named pipe server running in AppContainer rejected".to_owned(),
        ));
    }
    let my_sid = grdr_peer_os::win_peer::current_process_sid().map_err(|err| {
        ProviderEvalError::Unavailable(format!("resolve current process SID failed: {err}"))
    })?;
    let owner_sid = claims.pipe_owner_sid.as_deref().unwrap_or("");
    let proc_sid = claims.peer_sid.as_str();
    let sid_trusted = |sid: &str| match profile {
        InstallProfile::User => sid == my_sid,
        InstallProfile::Protected => sid == my_sid || sid == "S-1-5-18" || sid == "S-1-5-32-544",
    };
    if !sid_trusted(owner_sid) || !sid_trusted(proc_sid) {
        return Err(ProviderEvalError::Unavailable(format!(
            "provider named pipe identity rejected (owner={owner_sid}, proc={proc_sid})"
        )));
    }
    let framed = encode_length_prefixed(request_bytes)?;
    link.write_all_raw_until(&framed, deadline)
        .map_err(map_ipc_err)?;
    let mut len_buf = [0u8; 4];
    link.read_exact_raw_until(&mut len_buf, deadline)
        .map_err(map_ipc_err)?;
    let resp_len = validate_response_len(len_buf, max_response_bytes)?;
    let mut buf = vec![0u8; resp_len];
    link.read_exact_raw_until(&mut buf, deadline)
        .map_err(map_ipc_err)?;
    Ok(buf)
}
