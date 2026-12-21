// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! OS-peer-authenticated IPC listeners with handshakes outside the accept loop.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use grdr_ipc_os::Acceptor;
use grdr_wire::endpoint::{EndpointOverrides, PlatformKind, ResolvedEndpoint, resolve_endpoint};
use grdr_wire::messages::EndpointServiceKind;
use grdr_wire::peer_auth::Profile;

use crate::DaemonError;
use crate::local_dispatch::handle_authenticated_client;
use crate::peer_transport::{
    BoundEndpoint, IpcServerError, authenticate_accepted_stream, bind_platform_endpoint,
};
use crate::state::DaemonState;

const ACCEPT_SLICE: Duration = Duration::from_millis(250);
const MAX_CONCURRENT_IPC_CLIENTS: usize = 32;

struct ActiveWorkerPermit(Arc<AtomicUsize>);

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdoptedListenerOrigin {
    Systemd,
    #[cfg(target_os = "macos")]
    Launchd,
}

#[cfg(unix)]
pub(crate) struct AdoptedListener {
    pub(crate) listener: std::os::unix::net::UnixListener,
    pub(crate) origin: AdoptedListenerOrigin,
}

#[cfg(unix)]
pub(crate) type PreservedUnixListeners =
    Vec<(EndpointServiceKind, std::os::unix::net::UnixListener)>;

#[cfg(unix)]
type ListenerExit = Option<(EndpointServiceKind, std::os::unix::net::UnixListener)>;
#[cfg(windows)]
type ListenerExit = ();

pub type ListenerThread = JoinHandle<Result<ListenerExit, IpcServerError>>;

impl Drop for ActiveWorkerPermit {
    fn drop(&mut self) {
        let _ = self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn start_listeners(
    profile: Profile,
    services: &[(EndpointServiceKind, Option<&str>)],
    state: &DaemonState,
    stop: &Arc<AtomicBool>,
    preserve_for_handover: &Arc<AtomicBool>,
) -> Result<Vec<ListenerThread>, DaemonError> {
    let endpoints = services
        .iter()
        .copied()
        .map(|(service, endpoint_override)| {
            let resolved = resolve_service_endpoint(service, profile, endpoint_override)?;
            bind_platform_endpoint(service, profile, &resolved)
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| DaemonError::InitFailed(err.to_string()))?;

    let mut listeners = Vec::with_capacity(endpoints.len());
    for bound in endpoints {
        #[cfg(unix)]
        let mut bound = bound;
        #[cfg(unix)]
        if let Some(gap) = bound.adoption_gap.take() {
            state.report_endpoint_gap(gap);
        }
        let state = state.clone();
        let listener_stop = Arc::clone(stop);
        let preserve = Arc::clone(preserve_for_handover);
        let name = format!("ipc-{:?}", bound.auth.service);
        match std::thread::Builder::new().name(name).spawn(move || {
            let active_workers = Arc::new(AtomicUsize::new(0));
            let result =
                serve_platform_loop(bound, &state, &listener_stop, &preserve, &active_workers);
            listener_stop.store(true, Ordering::SeqCst);
            result
        }) {
            Ok(listener) => listeners.push(listener),
            Err(err) => {
                stop.store(true, Ordering::SeqCst);
                join_listeners(listeners)?;
                return Err(DaemonError::InitFailed(format!(
                    "start IPC listener: {err}"
                )));
            }
        }
    }
    Ok(listeners)
}

pub fn join_listeners(listeners: Vec<ListenerThread>) -> Result<(), DaemonError> {
    let mut result = Ok(());
    for listener in listeners {
        let joined = match listener.join() {
            Ok(res) => res
                .map(|_| ())
                .map_err(|err| DaemonError::RuntimeFailed(err.to_string())),
            Err(_) => Err(DaemonError::RuntimeFailed(
                "IPC listener panicked".to_string(),
            )),
        };
        result = result.and(joined);
    }
    result
}

#[cfg(unix)]
pub(crate) fn join_listeners_for_handover(
    listeners: Vec<ListenerThread>,
) -> Result<PreservedUnixListeners, DaemonError> {
    let mut preserved = Vec::with_capacity(listeners.len());
    let mut first_err: Option<DaemonError> = None;
    for listener in listeners {
        match listener.join() {
            Ok(Ok(Some(pair))) => preserved.push(pair),
            Ok(Ok(None)) => {}
            Ok(Err(err)) => {
                if first_err.is_none() {
                    first_err = Some(DaemonError::RuntimeFailed(err.to_string()));
                }
            }
            Err(_) => {
                if first_err.is_none() {
                    first_err = Some(DaemonError::RuntimeFailed(
                        "IPC listener panicked".to_string(),
                    ));
                }
            }
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(preserved)
}

fn resolve_service_endpoint(
    service: EndpointServiceKind,
    profile: Profile,
    endpoint_override: Option<&str>,
) -> Result<ResolvedEndpoint, IpcServerError> {
    if profile == Profile::Protected && endpoint_override.is_some() {
        return Err(IpcServerError::Failed(
            "Protected profile prohibits explicit endpoint overrides".to_string(),
        ));
    }

    let mut overrides = EndpointOverrides {
        home_dir: std::env::var_os("HOME").map(std::path::PathBuf::from),
        xdg_runtime_dir: std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from),
        local_app_data: std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from),
        #[cfg(windows)]
        windows_user_sid: (profile != Profile::Protected)
            .then(|| grdr_peer_os::win_peer::current_process_sid().ok())
            .flatten(),
        ..EndpointOverrides::default()
    };

    if profile != Profile::Protected {
        let env_key = match service {
            EndpointServiceKind::Decide => Some("GRDR_DECIDE_ENDPOINT"),
            EndpointServiceKind::Local => Some("GRDR_LOCAL_ENDPOINT"),
            EndpointServiceKind::SensorIngest => Some("GRDR_SENSOR_INGEST_ENDPOINT"),
            _ => None,
        };
        let raw_override = endpoint_override.map(str::to_owned).or_else(|| {
            env_key
                .and_then(|k| std::env::var(k).ok())
                .filter(|v| !v.trim().is_empty())
        });
        if let Some(raw) = raw_override {
            if cfg!(windows) {
                overrides.env_override_pipe_name = Some(raw);
            } else {
                overrides.env_override_unix_path = Some(std::path::PathBuf::from(raw));
            }
        }
    }

    let platform = if cfg!(windows) {
        PlatformKind::Windows
    } else if cfg!(target_os = "macos") {
        PlatformKind::MacOs
    } else {
        PlatformKind::Linux
    };

    resolve_endpoint(service, profile, &overrides, platform)
        .map_err(|err| IpcServerError::Failed(format!("resolve endpoint: {err}")))
}

#[cfg(any(target_os = "macos", all(unix, test)))]
fn is_absent_launchd_socket_error(detail: &str) -> bool {
    detail
        .rsplit_once("errno ")
        .and_then(|(_, rest)| rest.split(|c: char| !c.is_ascii_digit()).next())
        .is_some_and(|code| matches!(code, "2" | "3"))
}

#[cfg(unix)]
pub(crate) fn adopt_service_listener(
    service: EndpointServiceKind,
) -> Result<Option<AdoptedListener>, IpcServerError> {
    let (name, optional_if_absent) = match service {
        EndpointServiceKind::Decide => ("decide", false),
        EndpointServiceKind::Local => ("local", false),
        EndpointServiceKind::SensorIngest => ("sensor_ingest", true),
        _ => return Ok(None),
    };
    if let Some(listener) = try_adopt_systemd_listener(name, optional_if_absent)? {
        return Ok(Some(AdoptedListener {
            listener,
            origin: AdoptedListenerOrigin::Systemd,
        }));
    }
    #[cfg(target_os = "macos")]
    {
        match grdr_os_service::unix_control::activate_macos_sockets(name) {
            Ok(fds) => {
                if let Some(fd) = fds.into_iter().next() {
                    return Ok(Some(AdoptedListener {
                        listener: std::os::unix::net::UnixListener::from(fd),
                        origin: AdoptedListenerOrigin::Launchd,
                    }));
                }
            }
            Err(err) => {
                let detail = err.to_string();
                // ENOENT / ESRCH occur normally outside launchd or for unconfigured sockets.
                if !is_absent_launchd_socket_error(&detail) {
                    tracing::warn!(
                        socket = name,
                        error = %detail,
                        "launchd socket adoption failed; falling back to direct bind"
                    );
                }
            }
        }
    }
    Ok(None)
}

#[cfg(unix)]
fn try_adopt_systemd_listener(
    expected_name: &str,
    optional_if_absent: bool,
) -> Result<Option<std::os::unix::net::UnixListener>, IpcServerError> {
    let raw_fds = std::env::var("LISTEN_FDS").ok();
    if raw_fds.as_deref().is_none_or(|v| v.trim().is_empty()) {
        return Ok(None);
    }
    let cfg = grdr_os_service::lifecycle::ServiceActivationConfig {
        expected_pid: Some(std::process::id()),
        listen_fds_raw: raw_fds,
        listen_pid_raw: std::env::var("LISTEN_PID").ok(),
        listen_fdnames_raw: std::env::var("LISTEN_FDNAMES").ok(),
        launchd_socket_names: Vec::new(),
        notify_socket: std::env::var("NOTIFY_SOCKET").ok(),
    };
    let adopted = grdr_os_service::lifecycle::parse_systemd_listen_fds(&cfg).map_err(|err| {
        IpcServerError::Failed(format!("systemd socket activation invalid: {err}"))
    })?;
    if let Some(found) = adopted
        .iter()
        .find(|l| l.endpoint_name.eq_ignore_ascii_case(expected_name) && l.descriptor_id.is_some())
        && let Some(raw_fd) = found.descriptor_id
    {
        let listener = grdr_peer_os::adopt_unix_listener_fd(raw_fd).map_err(|err| {
            IpcServerError::Failed(format!(
                "systemd inherited socket `{expected_name}` invalid: {err}"
            ))
        })?;
        return Ok(Some(listener));
    }
    if !adopted.is_empty() && !optional_if_absent {
        return Err(IpcServerError::Failed(format!(
            "systemd LISTEN_FDNAMES missing expected socket `{expected_name}`"
        )));
    }
    Ok(None)
}

#[cfg(windows)]
fn serve_platform_loop(
    mut bound: BoundEndpoint,
    state: &DaemonState,
    stop: &Arc<AtomicBool>,
    _preserve_for_handover: &Arc<AtomicBool>,
    active_workers: &Arc<AtomicUsize>,
) -> Result<(), IpcServerError> {
    let auth = Arc::new(bound.auth.clone());
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    while !stop.load(Ordering::SeqCst) && !grdr_os_service::unix_control::shutdown_requested() {
        reap_finished_workers(&mut workers);
        let stream = match bound.acceptor.accept(ACCEPT_SLICE) {
            Ok(s) => s,
            Err(grdr_ipc_os::IpcError::DeadlineExceeded { .. }) => continue,
            Err(grdr_ipc_os::IpcError::Stopped) => break,
            Err(err) => {
                tracing::warn!(error = %err, "pipe accept error on `{}`", bound.endpoint_label);
                continue;
            }
        };

        let Some(permit) = try_acquire_worker_permit(active_workers) else {
            state.record_ipc_drop();
            tracing::warn!("IPC concurrency cap reached; dropping incoming client");
            continue;
        };
        let auth_ref = Arc::clone(&auth);
        let st = state.clone();
        let stop_ref = Arc::clone(stop);
        if let Ok(handle) = std::thread::Builder::new()
            .name(format!("ipc-{:?}", auth.service))
            .spawn(move || {
                let _permit = permit;
                let (digest, epoch) = st.floor_snapshot();
                match authenticate_accepted_stream(stream, &auth_ref, &digest, epoch, &st) {
                    Ok((chan, client)) => {
                        handle_authenticated_client(chan, auth_ref.service, &st, &stop_ref, client)
                    }
                    Err(reason) => tracing::warn!("{reason}"),
                }
            })
        {
            workers.push(handle);
        }
    }
    bound.acceptor.stop();
    join_all_workers(workers);
    Ok(())
}

#[cfg(unix)]
fn serve_platform_loop(
    mut bound: BoundEndpoint,
    state: &DaemonState,
    stop: &Arc<AtomicBool>,
    preserve_for_handover: &Arc<AtomicBool>,
    active_workers: &Arc<AtomicUsize>,
) -> Result<ListenerExit, IpcServerError> {
    use grdr_ipc_os::transport::{FixedTimestampSource, IpcDeadline};
    use grdr_os_clock::{Clock, SystemClock};
    let clock = SystemClock::new();
    let cap_ms = u64::try_from(ACCEPT_SLICE.as_millis()).unwrap_or(250);
    let auth = Arc::new(bound.auth.clone());
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    while !stop.load(Ordering::SeqCst) && !grdr_os_service::unix_control::shutdown_requested() {
        reap_finished_workers(&mut workers);
        let Ok(now_ts) = clock.now_wall() else {
            return Err(IpcServerError::Failed(
                "system wall clock unavailable during accept loop".to_string(),
            ));
        };
        let link = match bound.acceptor.accept(
            IpcDeadline::from_millis_capped(cap_ms, 2_000),
            &FixedTimestampSource::new(now_ts),
        ) {
            Ok(l) => l,
            Err(grdr_ipc_os::IpcError::DeadlineExceeded { .. }) => continue,
            Err(grdr_ipc_os::IpcError::Stopped) => break,
            Err(err) => {
                tracing::warn!(error = %err, "unix accept error on `{}`", bound.endpoint_label);
                continue;
            }
        };

        let Some(permit) = try_acquire_worker_permit(active_workers) else {
            state.record_ipc_drop();
            tracing::warn!("IPC concurrency cap reached; dropping incoming client");
            continue;
        };
        let auth_ref = Arc::clone(&auth);
        let st = state.clone();
        let stop_ref = Arc::clone(stop);
        if let Ok(handle) = std::thread::Builder::new()
            .name(format!("ipc-{:?}", auth.service))
            .spawn(move || {
                let _permit = permit;
                let (digest, epoch) = st.floor_snapshot();
                match authenticate_accepted_stream(link, &auth_ref, &digest, epoch, &st) {
                    Ok((chan, client)) => {
                        handle_authenticated_client(chan, auth_ref.service, &st, &stop_ref, client)
                    }
                    Err(reason) => tracing::warn!("{reason}"),
                }
            })
        {
            workers.push(handle);
        }
    }
    bound.acceptor.stop();
    join_all_workers(workers);
    if preserve_for_handover.load(Ordering::SeqCst) {
        return Ok(Some(bound.disarm_unlink_and_take_listener()));
    }
    Ok(None)
}

fn reap_finished_workers(workers: &mut Vec<JoinHandle<()>>) {
    let mut idx = 0usize;
    while idx < workers.len() {
        let finished = workers.get(idx).is_some_and(JoinHandle::is_finished);
        if finished {
            let handle = workers.swap_remove(idx);
            if handle.join().is_err() {
                tracing::warn!("IPC worker thread panicked");
            }
        } else {
            idx = idx.saturating_add(1);
        }
    }
}

fn join_all_workers(workers: Vec<JoinHandle<()>>) {
    for handle in workers {
        if handle.join().is_err() {
            tracing::warn!("IPC worker thread panicked during shutdown");
        }
    }
}

fn try_acquire_worker_permit(counter: &Arc<AtomicUsize>) -> Option<ActiveWorkerPermit> {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        if current >= MAX_CONCURRENT_IPC_CLIENTS {
            return None;
        }
        match counter.compare_exchange(
            current,
            current.saturating_add(1),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(ActiveWorkerPermit(Arc::clone(counter))),
            Err(observed) => current = observed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_profile_rejects_sensor_ingest_endpoint_override() {
        let override_raw = if cfg!(windows) {
            r"\\.\pipe\grdr-override-ingest"
        } else {
            "/tmp/grdr-override-ingest.sock"
        };
        let res = resolve_service_endpoint(
            EndpointServiceKind::SensorIngest,
            Profile::Protected,
            Some(override_raw),
        );
        assert!(
            res.is_err(),
            "Protected profile must refuse sensor-ingest override"
        );
    }

    #[cfg(unix)]
    #[test]
    fn launchd_absent_socket_check_matches_exact_errno_boundary() {
        assert!(is_absent_launchd_socket_error(
            "launch_activate_socket('decide') failed with errno 2"
        ));
        assert!(is_absent_launchd_socket_error(
            "launch_activate_socket('local') failed with errno 3"
        ));
        assert!(is_absent_launchd_socket_error(
            "launch_activate_socket('local') failed with errno 2 (ENOENT)"
        ));
        assert!(!is_absent_launchd_socket_error(
            "launch_activate_socket('decide') failed with errno 22"
        ));
        assert!(!is_absent_launchd_socket_error(
            "launch_activate_socket('decide') failed with errno 35"
        ));
        assert!(!is_absent_launchd_socket_error("unexpected launchd error"));
    }
}
