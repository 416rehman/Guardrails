// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The optional fronts of the kernel node, each on its own thread so none waits for the daemon
//! tick: the fanotify hold, whose deadlines run from the moment an open is read, the DNS
//! interposer for one cgroup, and the gVisor `seccheck` consumer (`node_seccheck`). A front that
//! cannot start costs only its own coverage.

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use grdr_sensor_linux::cgroup_dns::{DnsInterposerListener, RelayOutcome};
use grdr_sensor_linux::ebpf_decoder::cgroup_session_id;
use grdr_sensor_linux::fanotify_broker::{
    FanotifyBrokerConfig, FanotifyFailMode, FanotifyMetaEvent,
};
use grdr_sensor_linux::fanotify_sys::FanotifyBroker;
use grdr_sensor_linux::kernel_clock::monotonic_ns;
use grdr_sensor_linux::kernel_maps::PolicyMaps;
use grdr_wire::messages::{DecideRequestFrame, WireActionClass, WireControlPoint, WireVerdict};

use crate::node_settings::{DNS_CGROUP_ENV, DnsFrontSettings};
use crate::state::DaemonState;

const UNATTRIBUTED_SESSION: &str = "sensor";

/// Who an open of a marked path belongs to.
pub(crate) enum OpenOwner {
    Session(String),
    /// The pid cannot be mapped to a lineage entry, so the open is held as if it were a session's.
    Unresolvable,
    Outside,
}

/// Maps the pid fanotify reports to a lineage entry. The table is keyed by the tgid of the initial
/// pid namespace, so outside it no pid can be mapped.
#[derive(Clone)]
pub(crate) struct SessionLookup {
    pub(crate) maps: Arc<Mutex<PolicyMaps>>,
    pub(crate) initial_pid_namespace: bool,
}

enum LineageRead {
    Session(u64),
    Outside,
    /// The table could not be read: its lock is poisoned or the map lookup failed.
    Unavailable,
}

pub(crate) struct FanotifyFrontSettings {
    pub(crate) paths: Vec<PathBuf>,
    pub(crate) hold_timeout_ms: u64,
    pub(crate) poll_ms: i32,
}

/// A thread that runs until it is dropped.
pub(crate) struct FrontThread {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl SessionLookup {
    pub(crate) fn owner_of(&self, pid: i32) -> OpenOwner {
        classify_owner(self.initial_pid_namespace, pid, |tgid| {
            let Ok(maps) = self.maps.lock() else {
                return LineageRead::Unavailable;
            };
            match maps.lineage(tgid) {
                Ok(Some(slot)) => LineageRead::Session(slot.cgroup_id),
                Ok(None) => LineageRead::Outside,
                Err(_) => LineageRead::Unavailable,
            }
        })
    }
}

/// Decides who owns an open. A pid that cannot be placed is held like a session's: fail closed.
fn classify_owner(
    initial_pid_namespace: bool,
    pid: i32,
    read_lineage: impl FnOnce(u32) -> LineageRead,
) -> OpenOwner {
    let Some(tgid) = u32::try_from(pid).ok().filter(|tgid| *tgid != 0) else {
        return OpenOwner::Unresolvable;
    };
    if !initial_pid_namespace {
        return OpenOwner::Unresolvable;
    }
    match read_lineage(tgid) {
        LineageRead::Session(cgroup_id) => OpenOwner::Session(cgroup_session_id(cgroup_id)),
        LineageRead::Outside => OpenOwner::Outside,
        LineageRead::Unavailable => OpenOwner::Unresolvable,
    }
}

impl FrontThread {
    pub(crate) fn spawn(body: impl FnOnce(&AtomicBool) + Send + 'static) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        Self {
            stop,
            thread: Some(std::thread::spawn(move || body(&thread_stop))),
        }
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }
}

impl Drop for FrontThread {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            tracing::warn!("a node sensor front thread panicked");
        }
    }
}

fn decide_fanotify_open(
    event: &FanotifyMetaEvent,
    owner: OpenOwner,
    decide: impl FnOnce(&DecideRequestFrame) -> Result<i32, String>,
) -> Option<bool> {
    let Some(target) = event
        .path
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
    else {
        return Some(false);
    };
    let session_id = match owner {
        OpenOwner::Session(id) => id,
        OpenOwner::Unresolvable | OpenOwner::Outside => UNATTRIBUTED_SESSION.to_string(),
    };
    let frame = DecideRequestFrame {
        request_id: uuid::Uuid::now_v7().to_string(),
        control_point: WireControlPoint::Sensor as i32,
        action_class: WireActionClass::FileRead as i32,
        session_id,
        target: target.to_string(),
        summary: "fanotify open permission".to_string(),
        ..DecideRequestFrame::default()
    };
    match decide(&frame) {
        Ok(verdict) => Some(verdict == WireVerdict::Allow as i32),
        Err(err) => {
            tracing::warn!(error = %err, "fanotify open decision failed; failing closed");
            Some(false)
        }
    }
}

fn open_decider(
    lookup: SessionLookup,
    state: DaemonState,
) -> impl Fn(&FanotifyMetaEvent) -> Option<bool> + Send + Sync + 'static {
    move |event| {
        let owner = lookup.owner_of(event.pid);
        decide_fanotify_open(event, owner, |frame| {
            state
                .decide_sensor_request(frame)
                .map(|verdict| verdict.verdict)
        })
    }
}

/// Holds the opens of the marked paths for sessions. An open by a process outside every session
/// is allowed at once; one the lookup cannot place is held like a session's, and a session open
/// is denied when its decision does not arrive within the hold timeout.
pub(crate) fn start_fanotify_front(
    settings: FanotifyFrontSettings,
    lookup: SessionLookup,
    state: DaemonState,
) -> Result<FrontThread, String> {
    let mut broker = FanotifyBroker::open(FanotifyBrokerConfig {
        mark_paths: settings.paths,
        hold_timeout_ms: settings.hold_timeout_ms,
        fail_mode: FanotifyFailMode::Closed,
        pre_content: false,
    })
    .map_err(|err| err.to_string())?;
    let poll_backoff = Duration::from_millis(u64::try_from(settings.poll_ms).unwrap_or(0));
    Ok(FrontThread::spawn(move |stop| {
        let in_session =
            |event: &FanotifyMetaEvent| !matches!(lookup.owner_of(event.pid), OpenOwner::Outside);
        while !stop.load(Ordering::SeqCst) {
            let decide = open_decider(lookup.clone(), state.clone());
            if let Err(err) = broker.poll_and_respond(settings.poll_ms, in_session, decide) {
                tracing::warn!(error = %err, "fanotify poll failed");
                std::thread::sleep(poll_backoff);
            }
        }
    }))
}

/// Fronts one cgroup, usually the pod the daemon runs beside, with the DNS interposer. Every
/// answer it relays is recorded for that cgroup and copied to the kernel `dns_map`. `workers`
/// threads relay at once. A query a peer got wrong or sent too fast is dropped, and a query the
/// upstream could not answer fails alone, both without a pause: the upstream has its own timeout.
/// Only a failure of this host makes a worker wait `failure_backoff`.
pub(crate) fn start_dns_front(
    settings: &DnsFrontSettings,
    maps: &Arc<Mutex<PolicyMaps>>,
    workers: usize,
    failure_backoff: Duration,
) -> Result<Vec<FrontThread>, String> {
    let cgroup_id = std::fs::metadata(&settings.cgroup)
        .map_err(|err| format!("{DNS_CGROUP_ENV} `{}`: {err}", settings.cgroup.display()))?
        .ino();
    let listener = DnsInterposerListener::bind(settings.listen, settings.upstream)
        .map_err(|err| err.to_string())?;
    (0..workers.max(1))
        .map(|_| {
            let worker = listener.worker().map_err(|err| err.to_string())?;
            let maps = Arc::clone(maps);
            Ok(FrontThread::spawn(move |stop| {
                relay_until_stopped(&worker, cgroup_id, &maps, failure_backoff, stop);
            }))
        })
        .collect()
}

fn relay_until_stopped(
    listener: &DnsInterposerListener,
    cgroup_id: u64,
    maps: &Mutex<PolicyMaps>,
    failure_backoff: Duration,
    stop: &AtomicBool,
) {
    while !stop.load(Ordering::SeqCst) {
        let relayed = monotonic_ns().and_then(|now_ns| {
            listener.forward_once_with_sync(cgroup_id, now_ns, |table| {
                if !table.has_pending_delta() {
                    return Ok(());
                }
                let mut guard =
                    maps.lock()
                        .map_err(|_| grdr_sensor_linux::SensorError::KernelProbe {
                            path: "dns_map".into(),
                            detail: "policy maps lock poisoned".into(),
                        })?;
                table.sync_pending_to_bpf_map(&mut *guard)?;
                Ok(())
            })
        });
        match relayed {
            Ok(RelayOutcome::Idle | RelayOutcome::Dropped | RelayOutcome::Relayed(_)) => {}
            Ok(RelayOutcome::UpstreamFailed(why)) => {
                tracing::warn!(?why, "DNS upstream did not answer a query");
            }
            Err(err) => {
                tracing::warn!(error = %err, "DNS interposer relay or dns_map sync failed");
                std::thread::sleep(failure_backoff);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(initial: bool, pid: i32, read: LineageRead) -> OpenOwner {
        classify_owner(initial, pid, |_| read)
    }

    #[test]
    fn a_pid_in_the_lineage_table_belongs_to_its_cgroup_session() {
        let OpenOwner::Session(id) = owner(true, 4242, LineageRead::Session(77)) else {
            panic!("a tracked pid is a session's");
        };
        assert_eq!(id, "sess-cg-77");
    }

    #[test]
    fn a_pid_outside_every_session_is_outside() {
        assert!(matches!(
            owner(true, 4242, LineageRead::Outside),
            OpenOwner::Outside
        ));
    }

    #[test]
    fn a_pid_that_cannot_be_placed_is_held_like_a_session() {
        for (initial, pid, read) in [
            (true, 0, LineageRead::Outside),
            (true, -1, LineageRead::Outside),
            (false, 4242, LineageRead::Session(77)),
            (false, 4242, LineageRead::Outside),
            (true, 4242, LineageRead::Unavailable),
        ] {
            assert!(
                matches!(owner(initial, pid, read), OpenOwner::Unresolvable),
                "pid {pid} in the initial namespace {initial}"
            );
        }
    }

    #[test]
    fn fanotify_open_decider_fails_closed_when_path_is_missing_empty_or_decide_errors() {
        let missing = FanotifyMetaEvent {
            mask: 0,
            pid: 42,
            fd: 3,
            path: None,
            has_perm_flag: true,
        };
        assert_eq!(
            decide_fanotify_open(&missing, OpenOwner::Session("s1".into()), |_| {
                panic!("decide must not be called with missing path")
            }),
            Some(false)
        );

        let blank = FanotifyMetaEvent {
            mask: 0,
            pid: 42,
            fd: 3,
            path: Some("   ".into()),
            has_perm_flag: true,
        };
        assert_eq!(
            decide_fanotify_open(&blank, OpenOwner::Session("s1".into()), |_| {
                panic!("decide must not be called with blank path")
            }),
            Some(false)
        );

        let present = FanotifyMetaEvent {
            mask: 0,
            pid: 42,
            fd: 3,
            path: Some("/home/dev/.claude.json".into()),
            has_perm_flag: true,
        };
        assert_eq!(
            decide_fanotify_open(&present, OpenOwner::Session("s1".into()), |_| {
                Err("engine unreachable".into())
            }),
            Some(false)
        );
        assert_eq!(
            decide_fanotify_open(&present, OpenOwner::Session("s1".into()), |_| {
                Ok(WireVerdict::Block as i32)
            }),
            Some(false)
        );
        assert_eq!(
            decide_fanotify_open(&present, OpenOwner::Session("s1".into()), |frame| {
                assert_eq!(frame.target, "/home/dev/.claude.json");
                Ok(WireVerdict::Allow as i32)
            }),
            Some(true)
        );
    }
}
