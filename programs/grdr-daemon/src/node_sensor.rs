// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The Linux sensor of the daemon. [`linux_setup`] picks the signed kernel object when one is
//! configured and falls back to the procfs sensor, reporting the cause as a coverage gap.
//! [`KernelNode`] loads and attaches the object, drains its rings, ties CRI containers to
//! session cgroups and attaches each pod to its events (`node_workloads`); the fanotify hold, the
//! DNS interposer and the gVisor `seccheck` consumer run beside it on their own threads
//! (`node_fronts`, `node_seccheck`). Kernel enforcement stays off: every family runs in observe mode until the D-63
//! review passes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use grdr_model::{ActionAttempt, CodedError, KeyPurpose, keys_for};
use grdr_ports::SensorPort;
use grdr_sensor_linux::catalogue::HarnessCatalogue;
use grdr_sensor_linux::cri::CriLimits;
use grdr_sensor_linux::cri_client::CriClient;
use grdr_sensor_linux::kernel_abi::RING_CHANNEL_COUNT;
use grdr_sensor_linux::kernel_maps::{KernelRings, PolicyMaps};
use grdr_sensor_linux::kernel_object::{KernelObject, KernelObjectConfig};
use grdr_sensor_linux::kernel_trust::ObjectTrust;
use grdr_sensor_linux::limits::{linux_sensor, sensor_limit, sensor_limit_usize};
use grdr_sensor_linux::seccheck::SeccheckNode;
use grdr_sensor_linux::{LinuxProcSensor, LinuxSensor};
use grdr_wire::limits::embedded_limits;

use crate::catalogue_guard::build_linux_harness_catalogue;
use crate::node_fronts::{
    FanotifyFrontSettings, FrontThread, SessionLookup, start_dns_front, start_fanotify_front,
};
use crate::node_seccheck::{SeccheckBounds, SeccheckFeed, seccheck_loss, start_seccheck_front};
use crate::node_sensor_sync::{
    bpf_lsm_active, check_ring_drop_delta, kernel_coverage, protected_tgid,
    sync_watched_agent_stores, unexpected_skipped_programs,
};
use crate::node_settings::{KERNEL_OBJECT_KEY_ID, NodeSensorSettings};
use crate::node_workloads::{ContainerWorkloads, NodeWorkloads};
use crate::sensor_health::{SensorCoverage, SensorReason, SensorReasonCode, SensorReport};
use crate::sensor_loop::OsSensorSetup;
use crate::state::DaemonState;

const PIN_ROOT: &str = "/sys/fs/bpf/grdr";
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const EBPF_SOURCE: &str = "linux-ebpf";
const RING_DROPS_SOURCE: &str = "linux-ebpf-rings";
const PROCFS_SOURCE: &str = "linux-procfs";
const SELF_PROTECTION_SOURCE: &str = "linux-self-protection";
const FANOTIFY_SOURCE: &str = "linux-fanotify";
const DNS_SOURCE: &str = "linux-dns";
const CRI_SOURCE: &str = "linux-cri";
const SECCHECK_SOURCE: &str = "linux-seccheck";
const STORE_SYNC_INTERVAL: Duration = Duration::from_secs(30);

/// What `PlatformSensor` polls on Linux.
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

/// What identifies this node to the object loader and to the events it decodes.
struct KernelIdentity<'a> {
    trust: ObjectTrust,
    sequence_dir: PathBuf,
    catalogue: HarnessCatalogue,
    device_id: &'a str,
    device_name: &'a str,
}

pub(crate) struct KernelNode {
    sensor: LinuxSensor<KernelRings>,
    maps: Arc<Mutex<PolicyMaps>>,
    state: DaemonState,
    workloads: Option<NodeWorkloads>,
    seccheck: Option<SeccheckFeed>,
    seccheck_lost: u64,
    seccheck_fault: Option<SensorReason>,
    next_store_sync: Instant,
    watched_store_inodes: BTreeSet<(u64, u64)>,
    drain_max: usize,
    last_ring_drops: [u64; RING_CHANNEL_COUNT],
    ring_drop_fault: Option<SensorReason>,
    _fronts: Vec<FrontThread>,
    object: KernelObject,
}

/// Builds the Linux sensor and its startup coverage. A kernel object that is configured but
/// cannot run leaves the procfs sensor in place and reports why.
pub(crate) fn linux_setup(
    device_id: &str,
    device_name: &str,
    state: &DaemonState,
) -> OsSensorSetup {
    let catalogue = build_linux_harness_catalogue();
    match start_kernel(device_id, device_name, state, catalogue.clone()) {
        KernelStart::Running { node, reports } => OsSensorSetup {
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
            let (sensor, procfs) = procfs_sensor(device_id, device_name, catalogue);
            OsSensorSetup {
                sensor,
                reports: vec![
                    SensorReport::new(EBPF_SOURCE, ebpf),
                    SensorReport::new(PROCFS_SOURCE, procfs),
                ],
                polled_source: PROCFS_SOURCE,
            }
        }
    }
}

/// A front that did not start is unavailable; one that runs but cannot place the pids it sees is
/// reduced. Either way the rest of the kernel node keeps running.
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

fn procfs_sensor(
    device_id: &str,
    device_name: &str,
    catalogue: HarnessCatalogue,
) -> (Option<LinuxOsSensor>, SensorCoverage) {
    match embedded_limits() {
        Ok(limits) => (
            Some(LinuxOsSensor::Proc(
                LinuxProcSensor::new(
                    PathBuf::from("/proc"),
                    device_id,
                    device_name,
                    limits.catalogue_file_max_bytes,
                )
                .with_catalogue(catalogue),
            )),
            SensorCoverage::Reduced(SensorReason::new(SensorReasonCode::ProcfsPollOnly)),
        ),
        Err(err) => (
            None,
            SensorCoverage::Unavailable(SensorReason::with_detail(
                SensorReasonCode::LimitsUnavailable,
                &err.to_string(),
            )),
        ),
    }
}

fn start_kernel(
    device_id: &str,
    device_name: &str,
    state: &DaemonState,
    catalogue: HarnessCatalogue,
) -> KernelStart {
    let settings = match NodeSensorSettings::from_env() {
        Ok(Some(settings)) => settings,
        Ok(None) => return KernelStart::NotConfigured,
        Err(detail) => return KernelStart::Failed(detail),
    };
    let (trust, sequence_dir) = match trusted_release_key(state) {
        Ok(found) => found,
        Err(detail) => return KernelStart::Failed(detail),
    };
    match KernelNode::start(
        &settings,
        KernelIdentity {
            trust,
            sequence_dir,
            catalogue,
            device_id,
            device_name,
        },
        state,
    ) {
        Ok((node, reports)) => KernelStart::Running {
            node: Box::new(node),
            reports,
        },
        Err(detail) => KernelStart::Failed(detail),
    }
}

/// The release key of kernel objects comes from the daemon's trusted-key store, not from the
/// environment, together with the directory that remembers the highest sequence accepted.
fn trusted_release_key(state: &DaemonState) -> Result<(ObjectTrust, PathBuf), String> {
    let data = state
        .inner
        .lock()
        .map_err(|_| "daemon state lock poisoned".to_string())?;
    let key = keys_for(&data.trusted_keys, KeyPurpose::KernelObject)
        .into_iter()
        .find(|key| key.key_id == KERNEL_OBJECT_KEY_ID)
        .ok_or_else(|| {
            format!("no `{KERNEL_OBJECT_KEY_ID}` key trusted for the kernel object in the store")
        })?;
    Ok((
        ObjectTrust {
            manifest_public_key_b64: key.public_key_b64.clone(),
        },
        data.state_dir.clone(),
    ))
}

impl LinuxOsSensor {
    /// Coverage gaps that appear while the sensor runs, after the startup reports.
    pub(crate) fn runtime_reports(&self) -> Vec<SensorReport> {
        match self {
            Self::Proc(_) => Vec::new(),
            Self::Kernel(node) => {
                let mut reports = Vec::new();
                if let Some(fault) = node.workloads.as_ref().and_then(NodeWorkloads::fault) {
                    reports.push(SensorReport::new(
                        CRI_SOURCE,
                        SensorCoverage::Reduced(fault.clone()),
                    ));
                }
                if let Some(fault) = &node.seccheck_fault {
                    reports.push(SensorReport::new(
                        SECCHECK_SOURCE,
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

impl SensorPort for LinuxOsSensor {
    fn sensor_name(&self) -> &'static str {
        match self {
            Self::Proc(sensor) => sensor.sensor_name(),
            Self::Kernel(node) => node.sensor.sensor_name(),
        }
    }

    fn poll_events(&mut self, max_events: usize) -> Result<Vec<ActionAttempt>, CodedError> {
        match self {
            Self::Proc(sensor) => sensor.poll_events(max_events),
            Self::Kernel(node) => node.poll_events(max_events),
        }
    }
}

impl KernelNode {
    /// Loads and attaches the object, then starts what hangs off it. The reports say which part
    /// has less than full coverage. Only the object and its maps are fatal: a step that fails
    /// after the programs attach unpins them first.
    fn start(
        settings: &NodeSensorSettings,
        identity: KernelIdentity<'_>,
        state: &DaemonState,
    ) -> Result<(Self, Vec<SensorReport>), String> {
        let limits = linux_sensor().map_err(|err| err.to_string())?;
        let protected_tgid = protected_tgid();
        let mut object = KernelObject::load(&KernelObjectConfig {
            object_path: settings.object.clone(),
            trust: identity.trust,
            pin_root: PathBuf::from(PIN_ROOT),
            sequence_dir: identity.sequence_dir,
            object_max_bytes: u64::from(limits.kernel_object_max_bytes),
            btf_max_bytes: u64::from(limits.kernel_btf_max_bytes),
            protected_tgid,
            modes: BTreeMap::new(),
        })
        .map_err(|err| err.to_string())?;
        let attached = object
            .attach_all(Some(Path::new(CGROUP_ROOT)))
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
        let mut fronts = Vec::new();
        if !settings.fanotify_paths.is_empty() {
            let started = start_fanotify_front(
                FanotifyFrontSettings {
                    paths: settings.fanotify_paths.clone(),
                    hold_timeout_ms: u64::from(limits.fanotify_hold_max_ms),
                    poll_ms: i32::try_from(limits.fanotify_poll_ms).unwrap_or(i32::MAX),
                },
                SessionLookup {
                    maps: Arc::clone(&maps),
                    initial_pid_namespace,
                },
                state.clone(),
            )
            .map(|front| vec![front]);
            let degraded =
                (!initial_pid_namespace).then_some(SensorReasonCode::FanotifyPidsUnmapped);
            let (front, report) = front_outcome(
                FANOTIFY_SOURCE,
                started,
                SensorReasonCode::FanotifyFailed,
                degraded,
            );
            fronts.extend(front);
            reports.push(report);
        }
        if let Some(dns) = &settings.dns {
            let backoff = Duration::from_millis(u64::from(limits.dns_failure_backoff_ms));
            let started = start_dns_front(
                dns,
                &maps,
                limits.dns_workers.try_into().unwrap_or(1),
                backoff,
            );
            let (front, report) =
                front_outcome(DNS_SOURCE, started, SensorReasonCode::DnsFrontFailed, None);
            fronts.extend(front);
            reports.push(report);
        }
        let node_name = if settings.node.is_empty() {
            identity.device_name.to_string()
        } else {
            settings.node.clone()
        };
        let containers = ContainerWorkloads::default();
        let mut seccheck = None;
        if let Some(socket) = &settings.seccheck_socket {
            let feed =
                SeccheckFeed::new(usize::try_from(limits.seccheck_queue_max).unwrap_or(usize::MAX));
            let started = start_seccheck_front(
                socket,
                SeccheckNode {
                    device_id: identity.device_id.to_string(),
                    device_name: identity.device_name.to_string(),
                    cluster: settings.cluster.clone(),
                    node: node_name.clone(),
                },
                Arc::clone(&containers),
                feed.clone(),
                SeccheckBounds::from_limits(limits),
            )
            .map(|front| vec![front]);
            let (front, report) = front_outcome(
                SECCHECK_SOURCE,
                started,
                SensorReasonCode::SeccheckFrontFailed,
                None,
            );
            if !front.is_empty() {
                seccheck = Some(feed);
            }
            fronts.extend(front);
            reports.push(report);
        }
        let mut sensor = LinuxSensor::new(
            rings,
            identity.catalogue,
            None,
            identity.device_id,
            identity.device_name,
        )
        .with_proc_root(PathBuf::from("/proc"));
        let mut watched_store_inodes = BTreeSet::new();
        sync_watched_agent_stores(&maps, &mut sensor, &mut watched_store_inodes);
        let last_ring_drops = object.ring_drop_counts().unwrap_or([0; RING_CHANNEL_COUNT]);
        let next_store_sync = Instant::now()
            .checked_add(STORE_SYNC_INTERVAL)
            .unwrap_or_else(Instant::now);
        let node = Self {
            sensor,
            maps,
            state: state.clone(),
            workloads: settings.cri_socket.clone().map(|path| {
                NodeWorkloads::new(
                    CriClient::new(
                        path,
                        settings.cluster.clone(),
                        CriLimits {
                            max_field_bytes: sensor_limit_usize(|l| l.cri_field_max_bytes),
                            max_annotations: sensor_limit_usize(|l| l.cri_annotations_max),
                        },
                    ),
                    Duration::from_secs(u64::from(sensor_limit(|l| l.cri_poll_interval_s))),
                    node_name,
                    containers,
                )
            }),
            seccheck,
            seccheck_lost: 0,
            seccheck_fault: None,
            next_store_sync,
            watched_store_inodes,
            drain_max: sensor_limit_usize(|l| {
                l.ring_drain_frames_max.try_into().unwrap_or(usize::MAX)
            }),
            last_ring_drops,
            ring_drop_fault: None,
            _fronts: fronts,
            object,
        };
        Ok((node, reports))
    }

    /// The daemon polls once a second, so one call drains the rings up to `ring_drain_frames_max`
    /// frames instead of one batch; a ring that fills between polls drops frames.
    fn poll_events(&mut self, max_events: usize) -> Result<Vec<ActionAttempt>, CodedError> {
        if max_events == 0 {
            return Ok(Vec::new());
        }
        if let Some(workloads) = &mut self.workloads {
            workloads.refresh(Path::new(CGROUP_ROOT), &self.maps);
        }
        self.refresh_watched_stores();
        let mut attempts = Vec::new();
        let mut poll_err = None;
        while attempts.len() < self.drain_max {
            let batch_size = max_events.min(self.drain_max.saturating_sub(attempts.len()));
            match self.sensor.poll_events(batch_size) {
                Ok(round) => {
                    let drained = round.len() < batch_size;
                    attempts.extend(round);
                    if drained {
                        break;
                    }
                }
                Err(err) if attempts.is_empty() => {
                    poll_err = Some(err);
                    break;
                }
                Err(_) => break,
            }
        }
        if let Some(workloads) = &self.workloads {
            workloads.attach(&mut attempts);
        }
        if let Some(feed) = &self.seccheck {
            if poll_err.is_none() {
                attempts.extend(feed.drain(self.drain_max.saturating_sub(attempts.len())));
            }
            self.seccheck_fault = seccheck_loss(&mut self.seccheck_lost, feed.lost());
        }
        let findings = self.sensor.drain_findings();
        self.state.record_sensor_findings(&findings);
        self.sample_ring_drops();
        if let Some(err) = poll_err {
            return Err(err);
        }
        Ok(attempts)
    }

    fn refresh_watched_stores(&mut self) {
        if Instant::now() < self.next_store_sync {
            return;
        }
        self.next_store_sync = Instant::now()
            .checked_add(STORE_SYNC_INTERVAL)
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

fn take_maps_and_rings(
    object: &mut KernelObject,
) -> Result<(Arc<Mutex<PolicyMaps>>, KernelRings), String> {
    let maps = object.policy_maps().map_err(|err| err.to_string())?;
    let rings = object.take_rings().map_err(|err| err.to_string())?;
    Ok((Arc::new(Mutex::new(maps)), rings))
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn only_a_key_pinned_for_the_kernel_object_loads_one() {
        use grdr_crypto::{SigningKeypair, verify_bytes};
        use grdr_sensor_linux::kernel_trust::{MANIFEST_SIGNATURE_DOMAIN, ObjectManifest};

        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-release-key-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = crate::state::DaemonState::initialize_unprivileged_for_test(
            root.join("data"),
            root.join("state"),
            grdr_model::InstallProfile::Protected,
        )
        .expect("daemon state");
        let release = SigningKeypair::generate().expect("release keypair");
        let pub_b64 = release.public_key_b64();
        let manifest = serde_json::to_vec(&ObjectManifest::for_object(b"\x7fELF kernel object", 1))
            .expect("manifest json");
        let signature = release.sign_bytes(MANIFEST_SIGNATURE_DOMAIN, &manifest);

        let key = |purposes: &[KeyPurpose]| {
            grdr_model::TrustedKeyInfo::new(KERNEL_OBJECT_KEY_ID, pub_b64.clone(), purposes)
        };
        let set_keys = |keys: Vec<grdr_model::TrustedKeyInfo>| {
            state.inner.lock().expect("lock").trusted_keys = keys;
        };

        set_keys(Vec::new());
        assert!(trusted_release_key(&state).is_err());
        for purpose in KeyPurpose::ALL
            .into_iter()
            .filter(|purpose| *purpose != KeyPurpose::KernelObject)
        {
            set_keys(vec![key(&[purpose])]);
            assert!(
                trusted_release_key(&state).is_err(),
                "a key trusted for `{}` released a kernel object",
                purpose.name()
            );
        }
        set_keys(vec![key(&[KeyPurpose::KernelObject])]);
        let (trust, _) = trusted_release_key(&state).expect("the pinned release key");
        assert_eq!(trust.manifest_public_key_b64, pub_b64);
        assert!(
            verify_bytes(
                &trust.manifest_public_key_b64,
                MANIFEST_SIGNATURE_DOMAIN,
                &manifest,
                &signature,
            )
            .is_ok()
        );
        let mut tampered = manifest;
        if let Some(last) = tampered.last_mut() {
            *last ^= 1;
        }
        assert!(
            verify_bytes(
                &trust.manifest_public_key_b64,
                MANIFEST_SIGNATURE_DOMAIN,
                &tampered,
                &signature,
            )
            .is_err()
        );
        let data = state.inner.lock().expect("lock");
        for purpose in KeyPurpose::ALL
            .into_iter()
            .filter(|purpose| *purpose != KeyPurpose::KernelObject)
        {
            assert!(
                keys_for(&data.trusted_keys, purpose).is_empty(),
                "a kernel-object key must not verify `{}`",
                purpose.name()
            );
        }
        assert!(grdr_model::keys_without_kernel_object(&data.trusted_keys).is_empty());
        drop(data);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_key_pinned_for_the_kernel_object_and_other_jobs_keeps_all_of_them() {
        use grdr_crypto::SigningKeypair;
        use grdr_model::{Device, DeviceCheckinResponse, InstallProfile, KillSwitchState};
        use grdr_wire::checkin_reply::{checkin_reply_to_proto, sign_checkin_reply};
        use grdr_wire::fleet_response::ResponseKeyCertificate;
        use jiff::Timestamp;

        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-release-key-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = crate::state::DaemonState::initialize_unprivileged_for_test(
            root.join("data"),
            root.join("state"),
            InstallProfile::Protected,
        )
        .expect("daemon state");
        let fleet = SigningKeypair::generate().expect("fleet keypair");
        let response_key = SigningKeypair::generate().expect("response keypair");
        let release_pub = SigningKeypair::generate()
            .expect("release keypair")
            .public_key_b64();
        let now = Timestamp::from_second(1_760_000_000).expect("timestamp");
        let cert = ResponseKeyCertificate::issue(
            &fleet,
            "dep-node",
            "dep-node",
            &response_key,
            now.as_second().saturating_sub(3_600),
            now.as_second().saturating_add(3_600),
        )
        .expect("cert");
        let cert_b64 = cert.to_header_b64().expect("cert header");

        let pins = crate::pinned_keys::parse_cli_pinned_keys(&[
            format!("kernel-object,receipt,org-intel:{KERNEL_OBJECT_KEY_ID}={release_pub}"),
            format!(
                "checkin-reply,grant:{id}={key}",
                id = fleet.key_id(),
                key = fleet.public_key_b64()
            ),
        ])
        .expect("pinned keys");
        {
            let mut data = state.inner.lock().expect("lock");
            crate::pinned_keys::apply_pins(&mut data, pins.clone());
            let reply = DeviceCheckinResponse {
                device: Device {
                    id: data.device_id.clone(),
                    hostname: data.hostname.clone(),
                    os: "linux".to_string(),
                    arch: "x86_64".to_string(),
                    install_profile: InstallProfile::Protected,
                    daemon_version: "0.1.0".to_string(),
                    online: true,
                    hook_effective: true,
                    agents: Vec::new(),
                    mcp_servers: Vec::new(),
                    artifacts: Vec::new(),
                    user_id: None,
                    user_display: None,
                    last_seen: now,
                    public_key: None,
                    last_refusal: None,
                },
                packs: Vec::new(),
                grants: Vec::new(),
                kill_switch: KillSwitchState::Inactive,
                server_time: now,
                trusted_keys: vec![grdr_model::TrustedKeyInfo::new(
                    "server-grant-key",
                    "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                    &[KeyPurpose::Grant],
                )],
                tls_pins: Vec::new(),
            };
            let bytes =
                serde_json::to_vec(&checkin_reply_to_proto(&reply)).expect("encode check-in reply");
            let sig = sign_checkin_reply(&response_key, &bytes);
            crate::uplink::apply_verified_checkin(&mut data, &bytes, &pins, &sig, &cert_b64, now)
                .expect("verified check-in reply");
        }

        let (trust, _) = trusted_release_key(&state).expect("the pinned release key");
        assert_eq!(trust.manifest_public_key_b64, release_pub);
        let data = state.inner.lock().expect("lock");
        let held = data
            .trusted_keys
            .iter()
            .find(|key| key.key_id == KERNEL_OBJECT_KEY_ID)
            .expect("the key stays in the store after check-in");
        assert_eq!(
            held.purposes,
            [
                KeyPurpose::KernelObject,
                KeyPurpose::Receipt,
                KeyPurpose::OrgIntel,
            ]
        );
        let handed = grdr_model::keys_without_kernel_object(&data.trusted_keys);
        let other = handed
            .iter()
            .find(|key| key.key_id == KERNEL_OBJECT_KEY_ID)
            .expect("the key still serves its other jobs");
        assert_eq!(other.purposes, [KeyPurpose::Receipt, KeyPurpose::OrgIntel]);
        drop(data);
        let _ = std::fs::remove_dir_all(&root);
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
}
