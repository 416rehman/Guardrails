// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The Linux sensor of the daemon. [`linux_setup`] picks the signed kernel object when one is
//! configured and falls back to the procfs sensor, reporting the cause as a coverage gap.
//! [`KernelNode`] loads and attaches the object, drains its rings and ties CRI containers to
//! session cgroups; the fanotify hold and the DNS interposer run beside it on their own threads
//! (`node_fronts`). Kernel enforcement stays off: every family runs in observe mode until the D-63
//! review passes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use grdr_model::{ActionAttempt, CodedError, KeyPurpose, keys_for};
use grdr_ports::SensorPort;
use grdr_sensor_linux::SensorError;
use grdr_sensor_linux::catalogue::HarnessCatalogue;
use grdr_sensor_linux::cgroup_lookup::cgroup_id_of_container;
use grdr_sensor_linux::cri::CriLimits;
use grdr_sensor_linux::cri_client::CriClient;
use grdr_sensor_linux::kernel_abi::NetScopePolicyValue;
use grdr_sensor_linux::kernel_maps::{KernelRings, PolicyMaps};
use grdr_sensor_linux::kernel_object::{KernelObject, KernelObjectConfig};
use grdr_sensor_linux::kernel_trust::ObjectTrust;
use grdr_sensor_linux::limits::{linux_sensor, sensor_limit, sensor_limit_usize};
use grdr_sensor_linux::{LinuxProcSensor, LinuxSensor};
use grdr_wire::limits::embedded_limits;

use crate::catalogue_guard::build_linux_harness_catalogue;
use crate::node_fronts::{
    FanotifyFrontSettings, FrontThread, SessionLookup, start_dns_front, start_fanotify_front,
};
use crate::node_settings::{KERNEL_OBJECT_KEY_ID, NodeSensorSettings};
use crate::sensor_health::{SensorCoverage, SensorReason, SensorReasonCode, SensorReport};
use crate::sensor_loop::OsSensorSetup;
use crate::state::DaemonState;

const PIN_ROOT: &str = "/sys/fs/bpf/grdr";
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const EBPF_SOURCE: &str = "linux-ebpf";
const PROCFS_SOURCE: &str = "linux-procfs";
const SELF_PROTECTION_SOURCE: &str = "linux-self-protection";
const FANOTIFY_SOURCE: &str = "linux-fanotify";
const DNS_SOURCE: &str = "linux-dns";
const CRI_SOURCE: &str = "linux-cri";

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
    cri: Option<CriClient>,
    cri_every: Duration,
    next_cri: Instant,
    cri_fault: Option<SensorReason>,
    marked_cgroups: BTreeSet<u64>,
    drain_max: usize,
    _fronts: Vec<FrontThread>,
    _object: KernelObject,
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

fn kernel_coverage(skipped: &[String]) -> SensorCoverage {
    if skipped.is_empty() {
        SensorCoverage::Full
    } else {
        SensorCoverage::Reduced(SensorReason::with_detail(
            SensorReasonCode::KernelProgramsSkipped,
            &skipped.join(", "),
        ))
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
            Self::Kernel(node) => node
                .cri_fault
                .iter()
                .map(|fault| SensorReport::new(CRI_SOURCE, SensorCoverage::Reduced(fault.clone())))
                .collect(),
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
        let skipped: Vec<String> = attached
            .skipped()
            .map(|(program, reason)| format!("{program}: {reason:?}"))
            .collect();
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
        let mut reports = vec![SensorReport::new(EBPF_SOURCE, kernel_coverage(&skipped))];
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
            let started = start_dns_front(dns, &maps, limits.dns_workers as usize, backoff);
            let (front, report) =
                front_outcome(DNS_SOURCE, started, SensorReasonCode::DnsFrontFailed, None);
            fronts.extend(front);
            reports.push(report);
        }
        let node = Self {
            sensor: LinuxSensor::new(
                rings,
                identity.catalogue,
                None,
                identity.device_id,
                identity.device_name,
            ),
            maps,
            cri: settings.cri_socket.clone().map(|path| {
                CriClient::new(
                    path,
                    settings.cluster.clone(),
                    CriLimits {
                        max_field_bytes: sensor_limit_usize(|l| l.cri_field_max_bytes),
                        max_annotations: sensor_limit_usize(|l| l.cri_annotations_max),
                    },
                )
            }),
            cri_every: Duration::from_secs(u64::from(sensor_limit(|l| l.cri_poll_interval_s))),
            next_cri: Instant::now(),
            cri_fault: None,
            marked_cgroups: BTreeSet::new(),
            drain_max: sensor_limit_usize(|l| l.ring_drain_frames_max as usize),
            _fronts: fronts,
            _object: object,
        };
        Ok((node, reports))
    }

    /// The daemon polls once a second, so one call drains the rings up to `ring_drain_frames_max`
    /// frames instead of one batch; a ring that fills between polls drops frames.
    fn poll_events(&mut self, max_events: usize) -> Result<Vec<ActionAttempt>, CodedError> {
        if max_events == 0 {
            return Ok(Vec::new());
        }
        self.mark_agent_workloads();
        let mut attempts = Vec::new();
        while attempts.len() < self.drain_max {
            match self.sensor.poll_events(max_events) {
                Ok(round) => {
                    let drained = round.len() < max_events;
                    attempts.extend(round);
                    if drained {
                        break;
                    }
                }
                Err(err) if attempts.is_empty() => return Err(err),
                Err(_) => break,
            }
        }
        Ok(attempts)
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
        let scan_max = sensor_limit_usize(|l| l.cgroup_scan_entries_max as usize);
        let Ok(mut maps) = self.maps.lock() else {
            return;
        };
        for identity in identities
            .iter()
            .filter(|identity| !identity.agent_session_id.is_empty())
        {
            let Ok(Some(cgroup_id)) =
                cgroup_id_of_container(Path::new(CGROUP_ROOT), &identity.container_id, scan_max)
            else {
                continue;
            };
            if !self.marked_cgroups.insert(cgroup_id) {
                continue;
            }
            let marker = NetScopePolicyValue {
                verdict_flags: 0,
                audit_only: 1,
                _pad: [0; 2],
                reserved: 0,
                expires_ns: 0,
            };
            if let Err(err) = maps.mark_session_cgroup(cgroup_id, marker) {
                tracing::warn!(error = %err, "marking the session cgroup failed");
                self.marked_cgroups.remove(&cgroup_id);
            }
        }
    }
}

/// A CRI runtime that cannot be listed, or names itself as one this sensor does not know, leaves
/// containers unmarked, so the sensor reports the gap until a listing succeeds again.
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

/// The tgid the kernel programs protect: this daemon, when it can see the initial PID namespace.
/// Zero means it cannot, so neither self-protection nor pid lookups work.
fn protected_tgid() -> u32 {
    let in_initial_namespace = std::fs::read_to_string("/proc/self/status").is_ok_and(|status| {
        status
            .lines()
            .find_map(|line| line.strip_prefix("NSpid:"))
            .is_some_and(|ids| ids.split_whitespace().count() == 1)
    });
    if in_initial_namespace {
        std::process::id()
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skipped_programs_reduce_the_coverage_and_name_themselves() {
        assert_eq!(kernel_coverage(&[]), SensorCoverage::Full);
        let SensorCoverage::Reduced(reason) =
            kernel_coverage(&["lsm_file_open: HookAbsentFromKernel".to_string()])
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
        let state = crate::state::DaemonState::initialize(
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
        let state = crate::state::DaemonState::initialize(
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
            crate::sensor_health::degraded_reason(std::slice::from_ref(&report)).as_deref(),
            Some("sensor-reduced:linux-cri:cri_listing_failed")
        );
        let finding = report
            .coverage_finding("dev-node", "node-1", jiff::Timestamp::UNIX_EPOCH)
            .expect("CRI fault produces a coverage gap finding");
        assert_eq!(finding.class, grdr_model::FindingClass::CoverageGap);
        assert!(finding.summary.starts_with("cri_listing_failed:"));
        assert!(finding.summary.contains("not one this sensor knows"));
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
