// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The two optional fronts of the Linux kernel node, each on its own thread so neither waits for
//! the sensor poll tick: the fanotify hold and the per-cgroup DNS interposer. Both fronts require a
//! [`MediatePermit`] proving [`crate::config::SensorMode::Mediate`] is active.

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

use crate::config::{
    DnsFrontConfig, MediatePermit, OpenDecider, OpenDecisionRequest, SensorHostLimits, SensorMode,
};
use crate::coverage::{SensorCoverage, SensorReason, SensorReasonCode, SensorReport};

const UNATTRIBUTED_SESSION: &str = "sensor";
const FANOTIFY_SUMMARY: &str = "fanotify open permission";
const FANOTIFY_SOURCE: &str = "linux-fanotify";
const DNS_SOURCE: &str = "linux-dns";
const OBSERVE_FRONT_DETAIL: &str = "not started in observe mode";

/// Who an open of a marked path belongs to.
pub(crate) enum OpenOwner {
    Session(String),
    Unresolvable,
    Outside,
}

#[derive(Clone)]
pub(crate) struct SessionLookup {
    pub(crate) maps: Arc<Mutex<PolicyMaps>>,
    pub(crate) initial_pid_namespace: bool,
}

enum LineageRead {
    Session(u64),
    Outside,
    Unavailable,
}

pub(crate) struct FanotifyFrontSettings {
    pub(crate) paths: Vec<PathBuf>,
    pub(crate) hold_timeout_ms: u64,
    pub(crate) poll_ms: i32,
}

/// Thread handle that stops on drop.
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

impl FrontThread {
    pub(crate) fn spawn(body: impl FnOnce(&AtomicBool) + Send + 'static) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        Self {
            stop,
            thread: Some(std::thread::spawn(move || body(&thread_stop))),
        }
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

fn decide_fanotify_open(
    event: &FanotifyMetaEvent,
    owner: OpenOwner,
    decide: impl FnOnce(OpenDecisionRequest<'_>) -> Result<bool, String>,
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
    let request_id = uuid::Uuid::now_v7().to_string();
    let request = OpenDecisionRequest {
        request_id: &request_id,
        pid: u32::try_from(event.pid).unwrap_or(0),
        session_id: &session_id,
        target,
        summary: FANOTIFY_SUMMARY,
    };
    match decide(request) {
        Ok(allow) => Some(allow),
        Err(err) => {
            tracing::warn!(error = %err, "fanotify open decision failed; failing closed");
            Some(false)
        }
    }
}

fn open_decider(
    lookup: SessionLookup,
    decider: Arc<dyn OpenDecider>,
) -> impl Fn(&FanotifyMetaEvent) -> Option<bool> + Send + Sync + 'static {
    move |event| {
        let owner = lookup.owner_of(event.pid);
        decide_fanotify_open(event, owner, |req| decider.decide_open(req))
    }
}

/// Holds opens on marked paths for sessions in `Mediate` mode.
pub(crate) fn start_fanotify_front(
    settings: FanotifyFrontSettings,
    lookup: SessionLookup,
    permit: &MediatePermit<'_>,
) -> Result<FrontThread, String> {
    let decider = Arc::clone(permit.decider());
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
            let decide = open_decider(lookup.clone(), Arc::clone(&decider));
            if let Err(err) = broker.poll_and_respond(settings.poll_ms, in_session, decide) {
                tracing::warn!(error = %err, "fanotify poll failed");
                std::thread::sleep(poll_backoff);
            }
        }
    }))
}

/// Starts the per-cgroup DNS interposer threads in `Mediate` mode.
pub(crate) fn start_dns_front(
    settings: &DnsFrontConfig,
    maps: &Arc<Mutex<PolicyMaps>>,
    workers: usize,
    failure_backoff: Duration,
    _permit: &MediatePermit<'_>,
) -> Result<Vec<FrontThread>, String> {
    let cgroup_id = std::fs::metadata(&settings.cgroup)
        .map_err(|err| format!("GRDR_DNS_CGROUP `{}`: {err}", settings.cgroup.display()))?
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

fn front_outcome(
    source: &str,
    started: Result<Vec<FrontThread>, String>,
    failed: SensorReasonCode,
    degraded: Option<SensorReasonCode>,
) -> (Vec<FrontThread>, SensorReport) {
    match started {
        Ok(fronts) => {
            let coverage = degraded.map_or(SensorCoverage::Full, |code| {
                SensorCoverage::Reduced(SensorReason::new(code))
            });
            (fronts, SensorReport::new(source, coverage))
        }
        Err(detail) => (
            Vec::new(),
            SensorReport::new(
                source,
                SensorCoverage::Unavailable(SensorReason::with_detail(failed, &detail)),
            ),
        ),
    }
}

pub(crate) fn observe_front_reports(
    fanotify_paths: &[PathBuf],
    dns: Option<&DnsFrontConfig>,
) -> Vec<SensorReport> {
    let mut reports = Vec::new();
    if !fanotify_paths.is_empty() {
        reports.push(SensorReport::new(
            FANOTIFY_SOURCE,
            SensorCoverage::Unavailable(SensorReason::with_detail(
                SensorReasonCode::NotStartedObserveMode,
                OBSERVE_FRONT_DETAIL,
            )),
        ));
    }
    if dns.is_some() {
        reports.push(SensorReport::new(
            DNS_SOURCE,
            SensorCoverage::Unavailable(SensorReason::with_detail(
                SensorReasonCode::NotStartedObserveMode,
                OBSERVE_FRONT_DETAIL,
            )),
        ));
    }
    reports
}

pub(crate) fn configure_fronts(
    fanotify_paths: &[PathBuf],
    dns: Option<&DnsFrontConfig>,
    limits: &SensorHostLimits,
    mode: &SensorMode,
    initial_pid_namespace: bool,
    maps: Option<&Arc<Mutex<PolicyMaps>>>,
) -> (Vec<FrontThread>, Vec<SensorReport>) {
    let Some(permit) = mode.mediate_permit() else {
        return (Vec::new(), observe_front_reports(fanotify_paths, dns));
    };
    let Some(maps) = maps else {
        return (Vec::new(), Vec::new());
    };
    let mut fronts = Vec::new();
    let mut reports = Vec::new();
    if !fanotify_paths.is_empty() {
        let started = start_fanotify_front(
            FanotifyFrontSettings {
                paths: fanotify_paths.to_vec(),
                hold_timeout_ms: limits.fanotify_hold_max_ms,
                poll_ms: limits.fanotify_poll_ms,
            },
            SessionLookup {
                maps: Arc::clone(maps),
                initial_pid_namespace,
            },
            &permit,
        )
        .map(|front| vec![front]);
        let degraded = (!initial_pid_namespace).then_some(SensorReasonCode::FanotifyPidsUnmapped);
        let (front, report) = front_outcome(
            FANOTIFY_SOURCE,
            started,
            SensorReasonCode::FanotifyFailed,
            degraded,
        );
        fronts.extend(front);
        reports.push(report);
    }
    if let Some(dns_cfg) = dns {
        let started = start_dns_front(
            dns_cfg,
            maps,
            limits.dns_workers,
            limits.dns_failure_backoff,
            &permit,
        );
        let (front, report) =
            front_outcome(DNS_SOURCE, started, SensorReasonCode::DnsFrontFailed, None);
        fronts.extend(front);
        reports.push(report);
    }
    (fronts, reports)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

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
            decide_fanotify_open(&present, OpenOwner::Session("s1".into()), |_| Ok(false)),
            Some(false)
        );
        assert_eq!(
            decide_fanotify_open(&present, OpenOwner::Session("s1".into()), |req| {
                assert_eq!(req.target, "/home/dev/.claude.json");
                assert_eq!(req.session_id, "s1");
                assert!(!req.request_id.is_empty());
                Ok(true)
            }),
            Some(true)
        );
    }

    #[test]
    fn a_front_that_fails_to_start_is_unavailable_with_its_cause() {
        let (front, report) = front_outcome(
            FANOTIFY_SOURCE,
            Err("fanotify_init: EPERM".to_string()),
            SensorReasonCode::FanotifyFailed,
            None,
        );
        assert!(front.is_empty());
        let SensorCoverage::Unavailable(reason) = report.coverage else {
            panic!("a failed front is unavailable");
        };
        assert_eq!(reason.code, SensorReasonCode::FanotifyFailed);
        assert!(reason.detail.contains("EPERM"));
    }

    #[test]
    fn observe_mode_starts_neither_front_and_reports_them_not_started_by_mode() {
        let limits = SensorHostLimits::from_embedded().expect("embedded limits");
        let fanotify_paths = vec![PathBuf::from("/tmp")];
        let dns = DnsFrontConfig {
            listen: SocketAddr::from(([127, 0, 0, 1], 5353)),
            upstream: SocketAddr::from(([127, 0, 0, 1], 53)),
            cgroup: PathBuf::from("/sys/fs/cgroup"),
        };

        let (fronts, reports) = configure_fronts(
            &fanotify_paths,
            Some(&dns),
            &limits,
            &SensorMode::Observe,
            true,
            None,
        );

        assert!(
            fronts.is_empty(),
            "observe mode must start no front threads"
        );
        assert_eq!(reports.len(), 2);
        assert_eq!(
            reports.first().map(|r| r.source.as_str()),
            Some(FANOTIFY_SOURCE)
        );
        assert_eq!(reports.get(1).map(|r| r.source.as_str()), Some(DNS_SOURCE));
        for report in &reports {
            let SensorCoverage::Unavailable(reason) = &report.coverage else {
                panic!("expected unavailable by mode: {report:?}");
            };
            assert_eq!(reason.code, SensorReasonCode::NotStartedObserveMode);
        }
    }
}
