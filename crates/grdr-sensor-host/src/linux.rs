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
use grdr_sensor_linux::catalogue::HarnessCatalogue;
use grdr_sensor_linux::ebpf_decoder::LinuxEventSource;
use grdr_sensor_linux::kernel_abi::RING_CHANNEL_COUNT;
use grdr_sensor_linux::kernel_maps::{KernelRings, PolicyMaps};
use grdr_sensor_linux::kernel_object::{KernelObject, KernelObjectConfig};
use grdr_sensor_linux::kernel_trust::ObjectTrust;
use grdr_sensor_linux::{LinuxProcSensor, LinuxSensor};

use crate::config::{
    DEFAULT_CGROUP_ROOT, FindingsSink, LinuxKernelConfig, LinuxNodeConfig, LinuxPodConfig,
    SensorHostConfig, SensorHostLimits, SensorMode, select_kernel_object_key,
};
use crate::coverage::{SensorCoverage, SensorReason, SensorReasonCode, SensorReport};
use crate::linux_fronts::{FrontThread, configure_fronts, observe_front_reports};
use crate::linux_pods::{NodePods, PodNode};
use crate::linux_sync::{
    bpf_lsm_active, check_ring_drop_delta, kernel_coverage, protected_tgid,
    sync_watched_agent_stores, unexpected_skipped_programs,
};

const EBPF_SOURCE: &str = "linux-ebpf";
const RING_DROPS_SOURCE: &str = "linux-ebpf-rings";
const PROCFS_SOURCE: &str = "linux-procfs";
const SELF_PROTECTION_SOURCE: &str = "linux-self-protection";

pub(crate) enum LinuxOsSensor {
    Proc(Box<ProcNode>),
    Kernel(Box<KernelNode>),
}

pub(crate) struct ProcNode {
    sensor: LinuxProcSensor,
    pods: NodePods,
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
    pods: NodePods,
    store_sync_every: Duration,
    next_store_sync: Instant,
    watched_store_inodes: BTreeSet<(u64, u64)>,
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
            Self::Proc(node) => node.poll_observations(max_events),
            Self::Kernel(node) => node.poll_observations_with_sink(max_events, sink),
        }
    }

    pub(crate) fn runtime_reports(&self) -> Vec<SensorReport> {
        match self {
            Self::Proc(node) => node.pods.runtime_reports(),
            Self::Kernel(node) => {
                let mut reports = node.pods.runtime_reports();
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

impl ProcNode {
    fn poll_observations(&mut self, max_events: usize) -> Result<Vec<SensorEvent>, CodedError> {
        self.pods.refresh(None);
        let mut events = self.sensor.poll_observations(max_events)?;
        let room = max_events.saturating_sub(events.len());
        events.extend(self.pods.drain(room).into_iter().map(SensorEvent::from_attempt));
        Ok(events)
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
            pods: NodePods::default(),
            store_sync_every: limits.store_sync_interval,
            next_store_sync,
            watched_store_inodes,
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
        self.pods.refresh(Some(&self.maps));
        self.refresh_watched_stores();
        let polled = poll_ring_sensor(&mut self.sensor, self.drain_max, max_events, sink);
        self.sample_ring_drops();
        let mut events = polled?;
        self.pods.attach(events.iter_mut().map(|event| &mut event.attempt));
        let room = self.drain_max.saturating_sub(events.len());
        events.extend(self.pods.drain(room).into_iter().map(SensorEvent::from_attempt));
        Ok(events)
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
}

pub(crate) fn linux_setup(config: &SensorHostConfig) -> LinuxSensorSetup {
    let resolved_limits = config
        .limits
        .clone()
        .map_or_else(SensorHostLimits::from_embedded, Ok);
    let kernel_start = start_kernel(config, resolved_limits.as_ref());
    let effective_pods = effective_pod_config(config);
    let cgroup_root = match &config.linux.kernel {
        LinuxKernelConfig::Configured(node) => node.cgroup_root.clone(),
        _ => PathBuf::from(DEFAULT_CGROUP_ROOT),
    };
    let (pods, pod_reports) = NodePods::start(
        &effective_pods,
        &PodNode {
            device_id: &config.device_id,
            device_name: &config.device_name,
        },
        resolved_limits.as_ref(),
        &config.linux.proc_root,
        cgroup_root,
    );
    match kernel_start {
        KernelStart::Running {
            mut node,
            mut reports,
        } => {
            node.pods = pods;
            reports.extend(pod_reports);
            LinuxSensorSetup {
                sensor: Some(LinuxOsSensor::Kernel(node)),
                reports,
                polled_source: EBPF_SOURCE,
            }
        }
        start => {
            let ebpf = match start {
                KernelStart::Failed(detail) => SensorCoverage::Unavailable(
                    SensorReason::with_detail(SensorReasonCode::KernelObjectFailed, &detail),
                ),
                _ => SensorCoverage::Unavailable(SensorReason::new(
                    SensorReasonCode::RingBufferNotAttached,
                )),
            };
            let (sensor, procfs) = procfs_sensor(config, resolved_limits, pods);
            let mut reports = vec![
                SensorReport::new(EBPF_SOURCE, ebpf),
                SensorReport::new(PROCFS_SOURCE, procfs),
            ];
            reports.extend(pod_reports);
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

fn effective_pod_config(config: &SensorHostConfig) -> LinuxPodConfig {
    let mut pods = config.linux.pods.clone();
    if let LinuxKernelConfig::Configured(node) = &config.linux.kernel {
        if pods.cri_socket.is_none() {
            pods.cri_socket = node.cri_socket.clone();
        }
        if pods.cluster.is_empty() && !node.cluster.is_empty() {
            pods.cluster = node.cluster.clone();
        }
    }
    pods
}

fn procfs_sensor(
    config: &SensorHostConfig,
    limits: Result<SensorHostLimits, String>,
    pods: NodePods,
) -> (Option<LinuxOsSensor>, SensorCoverage) {
    match limits {
        Ok(limits) => (
            Some(LinuxOsSensor::Proc(Box::new(ProcNode {
                sensor: LinuxProcSensor::new(
                    config.linux.proc_root.clone(),
                    &config.device_id,
                    &config.device_name,
                    limits.catalogue_file_max_bytes,
                )
                .with_catalogue(config.linux.catalogue.clone()),
                pods,
            }))),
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
    use grdr_sensor_linux::SensorError;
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
    fn effective_pod_config_inherits_cri_socket_and_cluster_from_kernel_node() {
        let mut node = LinuxNodeConfig::new("/tmp/obj", "/tmp/seq", Vec::new());
        node.cri_socket = Some(PathBuf::from("/run/containerd/containerd.sock"));
        node.cluster = "prod-eu".into();
        let mut config = SensorHostConfig::observe("dev-1", "node-1");
        config.linux.kernel = LinuxKernelConfig::Configured(Box::new(node));

        let pods = effective_pod_config(&config);
        assert_eq!(
            pods.cri_socket,
            Some(PathBuf::from("/run/containerd/containerd.sock"))
        );
        assert_eq!(pods.cluster, "prod-eu");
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
