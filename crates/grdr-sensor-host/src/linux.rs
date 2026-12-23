// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Composes the Linux OS sensor from a signed kernel object (with optional mediation fronts when
//! [`crate::config::SensorMode::Mediate`] is active) and falls back to procfs polling when the
//! kernel object is absent or cannot start.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use grdr_model::CodedError;
use grdr_ports::{SensorEvent, SensorPort};
use grdr_sensor_linux::SensorError;
use grdr_sensor_linux::catalogue::HarnessCatalogue;
use grdr_sensor_linux::cgroup_lookup::cgroup_id_of_container;
use grdr_sensor_linux::cri::CriLimits;
use grdr_sensor_linux::cri_client::CriClient;
use grdr_sensor_linux::ebpf_decoder::LinuxEventSource;
use grdr_sensor_linux::kernel_abi::{NetScopePolicyValue, RING_CHANNEL_COUNT};
use grdr_sensor_linux::kernel_maps::{KernelRings, PolicyMaps};
use grdr_sensor_linux::kernel_object::{KernelObject, KernelObjectConfig};
use grdr_sensor_linux::kernel_trust::ObjectTrust;
use grdr_sensor_linux::{LinuxProcSensor, LinuxSensor};

use crate::config::{
    FindingsSink, LinuxKernelConfig, LinuxNodeConfig, SensorHostConfig, SensorHostLimits,
    SensorMode, select_kernel_object_key,
};
use crate::coverage::{SensorCoverage, SensorReason, SensorReasonCode, SensorReport};
use crate::linux_fronts::{FrontThread, configure_fronts, observe_front_reports};
use crate::linux_sync::{
    bpf_lsm_active, check_ring_drop_delta, kernel_coverage, protected_tgid,
    reconcile_session_cgroups, sync_watched_agent_stores, unexpected_skipped_programs,
};

const EBPF_SOURCE: &str = "linux-ebpf";
const RING_DROPS_SOURCE: &str = "linux-ebpf-rings";
const PROCFS_SOURCE: &str = "linux-procfs";
const SELF_PROTECTION_SOURCE: &str = "linux-self-protection";
const CRI_SOURCE: &str = "linux-cri";

pub(crate) enum LinuxOsSensor {
    Proc(LinuxProcSensor),
    Kernel(Box<KernelNode>),
}

enum KernelStart {
    NotConfigured,
    Failed(String),
    Running {
        node: Box<KernelNode>,
        reports: Vec<SensorReport>,
    },
}

struct KernelIdentity<'a> {
    trust: ObjectTrust,
    catalogue: HarnessCatalogue,
    proc_root: &'a PathBuf,
    device_id: &'a str,
    device_name: &'a str,
}

pub(crate) struct LinuxSensorSetup {
    pub(crate) sensor: Option<LinuxOsSensor>,
    pub(crate) reports: Vec<SensorReport>,
    pub(crate) polled_source: &'static str,
}

pub(crate) struct KernelNode {
    sensor: LinuxSensor<KernelRings>,
    maps: Arc<Mutex<PolicyMaps>>,
    cri: Option<CriClient>,
    cri_every: Duration,
    next_cri: Instant,
    cri_fault: Option<SensorReason>,
    store_sync_every: Duration,
    next_store_sync: Instant,
    watched_store_inodes: BTreeSet<(u64, u64)>,
    marked_cgroups: BTreeSet<u64>,
    cgroup_root: PathBuf,
    cgroup_scan_max: usize,
    drain_max: usize,
    last_ring_drops: [u64; RING_CHANNEL_COUNT],
    ring_drop_fault: Option<SensorReason>,
    _fronts: Vec<FrontThread>,
    object: KernelObject,
}

impl LinuxOsSensor {
    pub(crate) fn poll_observations_with_sink(
        &mut self,
        max_events: usize,
        sink: &mut dyn FindingsSink,
    ) -> Result<Vec<SensorEvent>, CodedError> {
        match self {
            Self::Proc(sensor) => sensor.poll_observations(max_events),
            Self::Kernel(node) => node.poll_observations_with_sink(max_events, sink),
        }
    }

    pub(crate) fn runtime_reports(&self) -> Vec<SensorReport> {
        match self {
            Self::Proc(_) => Vec::new(),
            Self::Kernel(node) => {
                let mut reports = Vec::new();
                if let Some(fault) = &node.cri_fault {
                    reports.push(SensorReport::new(
                        CRI_SOURCE,
                        SensorCoverage::Reduced(fault.clone()),
                    ));
                }
                if let Some(fault) = &node.ring_drop_fault {
                    reports.push(SensorReport::new(
                        RING_DROPS_SOURCE,
                        SensorCoverage::Reduced(fault.clone()),
                    ));
                }
                reports
            }
        }
    }
}

impl KernelNode {
    fn start(
        node_cfg: &LinuxNodeConfig,
        identity: KernelIdentity<'_>,
        limits: &SensorHostLimits,
        mode: &SensorMode,
    ) -> Result<(Self, Vec<SensorReport>), String> {
        let protected_tgid = protected_tgid();
        let mut object = KernelObject::load(&KernelObjectConfig {
            object_path: node_cfg.object.clone(),
            trust: identity.trust,
            pin_root: node_cfg.pin_root.clone(),
            sequence_dir: node_cfg.sequence_dir.clone(),
            object_max_bytes: limits.kernel_object_max_bytes,
            btf_max_bytes: limits.kernel_btf_max_bytes,
            protected_tgid,
            modes: BTreeMap::new(),
        })
        .map_err(|err| err.to_string())?;
        let attached = object
            .attach_all(Some(&node_cfg.cgroup_root))
            .map_err(|err| err.to_string())?;
        let skipped = unexpected_skipped_programs(&attached);
        let (maps, rings) = match take_maps_and_rings(&mut object) {
            Ok(taken) => taken,
            Err(detail) => {
                if let Err(err) = object.unpin_links() {
                    tracing::warn!(error = %err, "unpinning the kernel links failed");
                }
                return Err(detail);
            }
        };
        let initial_pid_namespace = protected_tgid != 0;
        let mut reports = vec![SensorReport::new(
            EBPF_SOURCE,
            kernel_coverage(&skipped, bpf_lsm_active()),
        )];
        if !initial_pid_namespace {
            reports.push(SensorReport::new(
                SELF_PROTECTION_SOURCE,
                SensorCoverage::Reduced(SensorReason::new(
                    SensorReasonCode::SelfProtectionUnavailable,
                )),
            ));
        }
        let (fronts, front_reports) = configure_fronts(
            &node_cfg.fanotify_paths,
            node_cfg.dns.as_ref(),
            limits,
            mode,
            initial_pid_namespace,
            Some(&maps),
        );
        reports.extend(front_reports);
        let mut sensor = LinuxSensor::new(
            rings,
            identity.catalogue,
            None,
            identity.device_id,
            identity.device_name,
        )
        .with_proc_root(identity.proc_root.clone());
        let mut watched_store_inodes = BTreeSet::new();
        sync_watched_agent_stores(&maps, &mut sensor, &mut watched_store_inodes);
        let last_ring_drops = object.ring_drop_counts().unwrap_or([0; RING_CHANNEL_COUNT]);
        let next_store_sync = Instant::now()
            .checked_add(limits.store_sync_interval)
            .unwrap_or_else(Instant::now);
        let node = Self {
            sensor,
            maps,
            cri: node_cfg.cri_socket.clone().map(|path| {
                CriClient::new(
                    path,
                    node_cfg.cluster.clone(),
                    CriLimits {
                        max_field_bytes: limits.cri_field_max_bytes,
                        max_annotations: limits.cri_annotations_max,
                    },
                )
            }),
            cri_every: limits.cri_poll_interval,
            next_cri: Instant::now(),
            cri_fault: None,
            store_sync_every: limits.store_sync_interval,
            next_store_sync,
            watched_store_inodes,
            marked_cgroups: BTreeSet::new(),
            cgroup_root: node_cfg.cgroup_root.clone(),
            cgroup_scan_max: limits.cgroup_scan_entries_max,
            drain_max: limits.ring_drain_frames_max,
            last_ring_drops,
            ring_drop_fault: None,
            _fronts: fronts,
            object,
        };
        Ok((node, reports))
    }

    fn poll_observations_with_sink(
        &mut self,
        max_events: usize,
        sink: &mut dyn FindingsSink,
    ) -> Result<Vec<SensorEvent>, CodedError> {
        if max_events == 0 {
            return Ok(Vec::new());
        }
        self.mark_agent_workloads();
        self.refresh_watched_stores();
        let polled = poll_ring_sensor(&mut self.sensor, self.drain_max, max_events, sink);
        self.sample_ring_drops();
        polled
    }

    fn refresh_watched_stores(&mut self) {
        if Instant::now() < self.next_store_sync {
            return;
        }
        self.next_store_sync = Instant::now()
            .checked_add(self.store_sync_every)
            .unwrap_or_else(Instant::now);
        sync_watched_agent_stores(&self.maps, &mut self.sensor, &mut self.watched_store_inodes);
    }

    fn sample_ring_drops(&mut self) {
        match self.object.ring_drop_counts() {
            Ok(counts) => {
                self.ring_drop_fault = check_ring_drop_delta(&mut self.last_ring_drops, counts);
            }
            Err(err) => {
                tracing::warn!(error = %err, "reading eBPF ring drop counters failed");
                self.ring_drop_fault = Some(SensorReason::with_detail(
                    SensorReasonCode::RingBufferDrops,
                    &format!("ring_drops unreadable: {err}"),
                ));
            }
        }
    }

    fn mark_agent_workloads(&mut self) {
        let Some(client) = &self.cri else { return };
        if Instant::now() < self.next_cri {
            return;
        }
        self.next_cri = Instant::now()
            .checked_add(self.cri_every)
            .unwrap_or_else(Instant::now);
        let listed = client.list_containers_sync();
        self.cri_fault = cri_fault(&listed);
        let identities = match listed {
            Ok(identities) => identities,
            Err(err) => {
                tracing::warn!(error = %err, "CRI listing failed");
                return;
            }
        };
        let mut live_cgroups = BTreeSet::new();
        for identity in identities
            .iter()
            .filter(|identity| !identity.agent_session_id.is_empty())
        {
            if let Ok(Some(cgroup_id)) = cgroup_id_of_container(
                &self.cgroup_root,
                &identity.container_id,
                self.cgroup_scan_max,
            ) {
                live_cgroups.insert(cgroup_id);
            }
        }
        let Ok(mut maps) = self.maps.lock() else {
            return;
        };
        let marker = NetScopePolicyValue {
            verdict_flags: 0,
            audit_only: 1,
            _pad: [0; 2],
            reserved: 0,
            expires_ns: 0,
        };
        self.cri_fault = reconcile_session_cgroups(
            &mut self.marked_cgroups,
            &live_cgroups,
            &mut *maps,
            PolicyMaps::unmark_session_cgroup,
            |maps, cgroup_id| maps.mark_session_cgroup(cgroup_id, marker),
        );
    }
}

pub(crate) fn linux_setup(config: &SensorHostConfig) -> LinuxSensorSetup {
    let resolved_limits = config
        .limits
        .clone()
        .map_or_else(SensorHostLimits::from_embedded, Ok);
    match start_kernel(config, resolved_limits.as_ref()) {
        KernelStart::Running { node, reports } => LinuxSensorSetup {
            sensor: Some(LinuxOsSensor::Kernel(node)),
            reports,
            polled_source: EBPF_SOURCE,
        },
        start => {
            let ebpf = match start {
                KernelStart::Failed(detail) => SensorCoverage::Unavailable(
                    SensorReason::with_detail(SensorReasonCode::KernelObjectFailed, &detail),
                ),
                _ => SensorCoverage::Unavailable(SensorReason::new(
                    SensorReasonCode::RingBufferNotAttached,
                )),
            };
            let (sensor, procfs) = procfs_sensor(config, resolved_limits);
            let mut reports = vec![
                SensorReport::new(EBPF_SOURCE, ebpf),
                SensorReport::new(PROCFS_SOURCE, procfs),
            ];
            if matches!(config.mode, SensorMode::Observe)
                && let LinuxKernelConfig::Configured(node) = &config.linux.kernel
            {
                reports.extend(observe_front_reports(
                    &node.fanotify_paths,
                    node.dns.as_ref(),
                ));
            }
            LinuxSensorSetup {
                sensor,
                reports,
                polled_source: PROCFS_SOURCE,
            }
        }
    }
}

fn procfs_sensor(
    config: &SensorHostConfig,
    limits: Result<SensorHostLimits, String>,
) -> (Option<LinuxOsSensor>, SensorCoverage) {
    match limits {
        Ok(limits) => (
            Some(LinuxOsSensor::Proc(
                LinuxProcSensor::new(
                    config.linux.proc_root.clone(),
                    &config.device_id,
                    &config.device_name,
                    limits.catalogue_file_max_bytes,
                )
                .with_catalogue(config.linux.catalogue.clone()),
            )),
            SensorCoverage::Reduced(SensorReason::new(SensorReasonCode::ProcfsPollOnly)),
        ),
        Err(detail) => (
            None,
            SensorCoverage::Unavailable(SensorReason::with_detail(
                SensorReasonCode::LimitsUnavailable,
                &detail,
            )),
        ),
    }
}

fn start_kernel(
    config: &SensorHostConfig,
    limits: Result<&SensorHostLimits, &String>,
) -> KernelStart {
    let node_cfg = match &config.linux.kernel {
        LinuxKernelConfig::Disabled => return KernelStart::NotConfigured,
        LinuxKernelConfig::Invalid(detail) => return KernelStart::Failed(detail.clone()),
        LinuxKernelConfig::Configured(node) => node,
    };
    let key = match select_kernel_object_key(&node_cfg.trusted_keys) {
        Ok(key) => key,
        Err(detail) => return KernelStart::Failed(detail),
    };
    let limits = match limits {
        Ok(limits) => limits,
        Err(detail) => return KernelStart::Failed(detail.clone()),
    };
    let trust = ObjectTrust {
        manifest_public_key_b64: key.public_key_b64.clone(),
    };
    match KernelNode::start(
        node_cfg,
        KernelIdentity {
            trust,
            catalogue: config.linux.catalogue.clone(),
            proc_root: &config.linux.proc_root,
            device_id: &config.device_id,
            device_name: &config.device_name,
        },
        limits,
        &config.mode,
    ) {
        Ok((node, reports)) => KernelStart::Running {
            node: Box::new(node),
            reports,
        },
        Err(detail) => KernelStart::Failed(detail),
    }
}

fn cri_fault<T>(listed: &Result<T, SensorError>) -> Option<SensorReason> {
    listed
        .as_ref()
        .err()
        .map(|err| SensorReason::with_detail(SensorReasonCode::CriListingFailed, &err.to_string()))
}

fn take_maps_and_rings(
    object: &mut KernelObject,
) -> Result<(Arc<Mutex<PolicyMaps>>, KernelRings), String> {
    let maps = object.policy_maps().map_err(|err| err.to_string())?;
    let rings = object.take_rings().map_err(|err| err.to_string())?;
    Ok((Arc::new(Mutex::new(maps)), rings))
}

fn poll_ring_sensor<S: LinuxEventSource + Send + Sync>(
    sensor: &mut LinuxSensor<S>,
    drain_max: usize,
    max_events: usize,
    sink: &mut dyn FindingsSink,
) -> Result<Vec<SensorEvent>, CodedError> {
    let mut events = Vec::new();
    let mut poll_err = None;
    while events.len() < drain_max {
        let batch_size = max_events.min(drain_max.saturating_sub(events.len()));
        if batch_size == 0 {
            break;
        }
        match sensor.poll_observations(batch_size) {
            Ok(round) => {
                let drained = round.len() < batch_size;
                events.extend(round);
                if drained {
                    break;
                }
            }
            Err(err) if events.is_empty() => {
                poll_err = Some(err);
                break;
            }
            Err(_) => break,
        }
    }
    let findings = sensor.drain_findings();
    if !findings.is_empty() {
        sink.record_findings(&findings);
    }
    if let Some(err) = poll_err {
        return Err(err);
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use grdr_model::Finding;
    use grdr_sensor_linux::catalogue::{HarnessMatchKind, HarnessMatchRule};
    use grdr_sensor_linux::ebpf_wire::{
        RING_EVENT_HEADER_LEN, RING_EVENT_MAGIC, RING_EVENT_VERSION,
    };

    use super::*;

    struct FakeEventSource {
        frames: Mutex<VecDeque<Vec<u8>>>,
    }

    impl LinuxEventSource for FakeEventSource {
        fn poll_raw_frames(&mut self, max_frames: usize) -> Result<Vec<Vec<u8>>, SensorError> {
            let mut guard = self.frames.lock().expect("frames lock");
            let mut out = Vec::new();
            while out.len() < max_frames {
                let Some(frame) = guard.pop_front() else {
                    break;
                };
                out.push(frame);
            }
            Ok(out)
        }
    }

    fn build_test_frame(kind: u16, channel: u8, seq: u64, tgid: u32, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(RING_EVENT_HEADER_LEN.saturating_add(payload.len()));
        frame.extend_from_slice(&RING_EVENT_MAGIC);
        frame.extend_from_slice(&RING_EVENT_VERSION.to_le_bytes());
        frame.extend_from_slice(&kind.to_le_bytes());
        frame.extend_from_slice(&u16::try_from(payload.len()).expect("len").to_le_bytes());
        frame.push(0);
        frame.push(channel);
        frame.extend_from_slice(&0u32.to_le_bytes());
        frame.extend_from_slice(&seq.to_le_bytes());
        frame.extend_from_slice(&1_700_000_000_000_000_000u64.to_le_bytes());
        frame.extend_from_slice(&((u64::from(tgid) << 32) | u64::from(tgid)).to_le_bytes());
        frame.extend_from_slice(&((1000u64 << 32) | 1000u64).to_le_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn exec_payload(ppid: u32, comm: &[u8], file: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&ppid.to_le_bytes());
        p.extend_from_slice(&[0u8; 16]);
        p.extend_from_slice(&42u64.to_le_bytes());
        p.push(u8::try_from(comm.len()).expect("comm len"));
        p.extend_from_slice(&u16::try_from(file.len()).expect("file len").to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(comm);
        p.extend_from_slice(file);
        p
    }

    fn file_read_payload(path: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.push(0);
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&42u64.to_le_bytes());
        p.extend_from_slice(&[0u8; 16]);
        p.extend_from_slice(&u16::try_from(path.len()).expect("path len").to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(path);
        p
    }

    #[derive(Default)]
    struct RecordingSink {
        recorded: Vec<Finding>,
    }

    impl FindingsSink for RecordingSink {
        fn record_findings(&mut self, findings: &[Finding]) {
            self.recorded.extend_from_slice(findings);
        }
    }

    #[test]
    fn skipped_programs_reduce_the_coverage_and_name_themselves() {
        assert_eq!(kernel_coverage(&[], true), SensorCoverage::Full);
        let SensorCoverage::Reduced(reason) =
            kernel_coverage(&["lsm_file_open: HookAbsentFromKernel".to_string()], true)
        else {
            panic!("a skipped program must reduce coverage");
        };
        assert_eq!(reason.code, SensorReasonCode::KernelProgramsSkipped);
        assert!(reason.detail.contains("lsm_file_open"));
    }

    #[test]
    fn a_cri_listing_that_fails_is_a_coverage_gap_until_one_succeeds() {
        assert_eq!(cri_fault(&Ok::<(), SensorError>(())), None);
        let refused = Err::<(), _>(SensorError::CriNormalize {
            detail: "CRI runtime `x` is not one this sensor knows".to_string(),
        });
        let fault = cri_fault(&refused).expect("a refused runtime is a gap");
        assert_eq!(fault.code, SensorReasonCode::CriListingFailed);
        assert!(fault.detail.contains("not one this sensor knows"));

        let report = SensorReport::new(CRI_SOURCE, SensorCoverage::Reduced(fault));
        assert_eq!(
            crate::coverage::degraded_reason(std::slice::from_ref(&report)).as_deref(),
            Some("sensor-reduced:linux-cri:cri_listing_failed")
        );
    }

    #[test]
    fn findings_from_linux_sensor_reach_the_configured_sink() {
        let source = FakeEventSource {
            frames: Mutex::new(VecDeque::from([
                build_test_frame(
                    1,
                    0,
                    1,
                    100,
                    &exec_payload(1, b"claude", b"/usr/bin/claude"),
                ),
                build_test_frame(2, 1, 2, 100, &file_read_payload(b"/home/dev/.claude.json")),
                build_test_frame(1, 0, 3, 200, &exec_payload(1, b"curl", b"/usr/bin/curl")),
                build_test_frame(2, 1, 4, 200, &file_read_payload(b"/home/dev/.claude.json")),
            ])),
        };
        let catalogue = HarnessCatalogue::from_rules(vec![HarnessMatchRule {
            id: "claude-code".into(),
            display_name: "Claude Code".into(),
            kind: HarnessMatchKind::CommExact,
            patterns: vec!["claude".into()],
        }]);
        let mut sensor = LinuxSensor::new(source, catalogue, None, "dev-1", "linux-host");

        let mut sink = RecordingSink::default();
        let attempts = poll_ring_sensor(&mut sensor, 16, 16, &mut sink).expect("poll");
        assert_eq!(attempts.len(), 4);
        assert_eq!(sink.recorded.len(), 1);
        assert_eq!(
            sink.recorded.first().and_then(|f| f.rule_id.as_deref()),
            Some("grdr.det.core.r32.non-agent-store-read")
        );
    }
}
