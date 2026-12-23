// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Configuration, mode and sink contracts for composing host OS sensors outside the daemon.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use grdr_model::{Finding, KeyPurpose, TrustedKeyInfo, keys_for};
use grdr_sensor_linux::catalogue::HarnessCatalogue;
use grdr_sensor_linux::limits::embedded;

pub const KERNEL_OBJECT_KEY_ID: &str = "grdr-kernel-object-manifest";
pub const DEFAULT_PIN_ROOT: &str = "/sys/fs/bpf/grdr";
pub const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup";
pub const DEFAULT_PROC_ROOT: &str = "/proc";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsFrontConfig {
    pub listen: SocketAddr,
    pub upstream: SocketAddr,
    pub cgroup: PathBuf,
}

#[derive(Debug, Clone)]
pub struct LinuxNodeConfig {
    pub object: PathBuf,
    pub sequence_dir: PathBuf,
    pub pin_root: PathBuf,
    pub cgroup_root: PathBuf,
    pub cri_socket: Option<PathBuf>,
    pub fanotify_paths: Vec<PathBuf>,
    pub cluster: String,
    pub dns: Option<DnsFrontConfig>,
    pub trusted_keys: Vec<TrustedKeyInfo>,
}

#[derive(Debug, Clone)]
pub enum LinuxKernelConfig {
    Disabled,
    Invalid(String),
    Configured(Box<LinuxNodeConfig>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeccheckFrontConfig {
    pub socket: PathBuf,
    pub peer_exes: Vec<String>,
    pub runtime_handlers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinuxPodConfig {
    pub cri_socket: Option<PathBuf>,
    pub cluster: String,
    pub cluster_uid: String,
    pub node: String,
    pub agent_pod_label: Option<String>,
    pub seccheck: Option<SeccheckFrontConfig>,
}

#[derive(Debug, Clone)]
pub struct LinuxSensorConfig {
    pub kernel: LinuxKernelConfig,
    pub catalogue: HarnessCatalogue,
    pub proc_root: PathBuf,
    pub pods: LinuxPodConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsEtwOverride {
    pub manifest_json: String,
    pub signature: String,
    pub trusted_keys: Vec<TrustedKeyInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum WindowsEtwConfig {
    #[default]
    EmbeddedDefault,
    Invalid(String),
    SignedOverride(WindowsEtwOverride),
}

/// Whether this host serves the WSL2 guests of its machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WindowsWslConfig {
    /// Binds the enrolment pipe and the Hyper-V socket and reports every guest's coverage.
    Serve,
    #[default]
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WindowsSensorConfig {
    pub etw: WindowsEtwConfig,
    pub wsl: WindowsWslConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenDecisionRequest<'a> {
    pub request_id: &'a str,
    pub pid: u32,
    pub session_id: &'a str,
    pub target: &'a str,
    pub summary: &'a str,
}

pub trait OpenDecider: Send + Sync {
    fn decide_open(&self, request: OpenDecisionRequest<'_>) -> Result<bool, String>;
}

pub enum SensorMode {
    Observe,
    Mediate(Arc<dyn OpenDecider>),
}

/// Witness proving `SensorMode::Mediate` is active. Its private field makes starting mediation
/// fronts without `SensorMode::Mediate` unrepresentable outside this module.
#[cfg(target_os = "linux")]
pub(crate) struct MediatePermit<'a> {
    decider: &'a Arc<dyn OpenDecider>,
}

pub trait FindingsSink: Send {
    fn record_findings(&mut self, findings: &[Finding]);
}

#[derive(Debug, Default)]
pub struct NoopFindingsSink;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensorHostLimits {
    pub catalogue_file_max_bytes: u64,
    pub kernel_object_max_bytes: u64,
    pub kernel_btf_max_bytes: u64,
    pub ring_drain_frames_max: usize,
    pub fanotify_hold_max_ms: u64,
    pub fanotify_poll_ms: i32,
    pub cri_field_max_bytes: usize,
    pub cri_annotations_max: usize,
    pub cri_poll_interval: Duration,
    pub store_sync_interval: Duration,
    pub cgroup_scan_entries_max: usize,
    pub dns_workers: usize,
    pub dns_failure_backoff: Duration,
    pub seccheck_connections_max: usize,
    pub seccheck_frame_max_bytes: usize,
    pub seccheck_queue_max: usize,
    pub seccheck_pending_max: usize,
    pub seccheck_read_timeout: Duration,
    pub seccheck_accept_poll: Duration,
    pub seccheck_max_skew: Duration,
}

pub struct SensorHostConfig {
    pub device_id: String,
    pub device_name: String,
    pub mode: SensorMode,
    pub linux: LinuxSensorConfig,
    pub windows: WindowsSensorConfig,
    pub limits: Option<SensorHostLimits>,
    pub findings_sink: Box<dyn FindingsSink>,
}

impl LinuxNodeConfig {
    #[must_use]
    pub fn new(
        object: impl Into<PathBuf>,
        sequence_dir: impl Into<PathBuf>,
        trusted_keys: Vec<TrustedKeyInfo>,
    ) -> Self {
        Self {
            object: object.into(),
            sequence_dir: sequence_dir.into(),
            pin_root: PathBuf::from(DEFAULT_PIN_ROOT),
            cgroup_root: PathBuf::from(DEFAULT_CGROUP_ROOT),
            cri_socket: None,
            fanotify_paths: Vec::new(),
            cluster: String::new(),
            dns: None,
            trusted_keys,
        }
    }
}

impl Default for LinuxSensorConfig {
    fn default() -> Self {
        Self {
            kernel: LinuxKernelConfig::Disabled,
            catalogue: HarnessCatalogue::empty(),
            proc_root: PathBuf::from(DEFAULT_PROC_ROOT),
            pods: LinuxPodConfig::default(),
        }
    }
}

impl WindowsEtwConfig {
    pub fn resolve_descriptor(
        &self,
    ) -> Result<grdr_sensor_windows::EtwSessionDescriptor, grdr_sensor_windows::WindowsSensorError>
    {
        match self {
            Self::EmbeddedDefault => grdr_sensor_windows::default_etw_session_descriptor(),
            Self::Invalid(detail) => {
                Err(grdr_sensor_windows::WindowsSensorError::Etw(detail.clone()))
            }
            Self::SignedOverride(override_cfg) => {
                grdr_sensor_windows::EtwSessionDescriptor::from_signed_manifest(
                    &override_cfg.manifest_json,
                    &override_cfg.signature,
                    &override_cfg.trusted_keys,
                )
            }
        }
    }
}

impl SensorMode {
    #[cfg(target_os = "linux")]
    pub(crate) fn mediate_permit(&self) -> Option<MediatePermit<'_>> {
        match self {
            Self::Observe => None,
            Self::Mediate(decider) => Some(MediatePermit { decider }),
        }
    }
}

#[cfg(target_os = "linux")]
impl<'a> MediatePermit<'a> {
    pub(crate) fn decider(&self) -> &Arc<dyn OpenDecider> {
        self.decider
    }
}

impl FindingsSink for NoopFindingsSink {
    fn record_findings(&mut self, _findings: &[Finding]) {}
}

impl SensorHostLimits {
    pub fn from_embedded() -> Result<Self, String> {
        let embedded = embedded().map_err(|err| err.to_string())?;
        let limits = &embedded.endpoint.linux_sensor;
        let poll_interval = Duration::from_secs(u64::from(limits.cri_poll_interval_s));
        Ok(Self {
            catalogue_file_max_bytes: limits.catalogue_file_max_bytes,
            kernel_object_max_bytes: u64::from(limits.kernel_object_max_bytes),
            kernel_btf_max_bytes: u64::from(limits.kernel_btf_max_bytes),
            ring_drain_frames_max: limits
                .ring_drain_frames_max
                .try_into()
                .unwrap_or(usize::MAX),
            fanotify_hold_max_ms: u64::from(limits.fanotify_hold_max_ms),
            fanotify_poll_ms: i32::try_from(limits.fanotify_poll_ms).unwrap_or(i32::MAX),
            cri_field_max_bytes: limits.cri_field_max_bytes,
            cri_annotations_max: limits.cri_annotations_max,
            cri_poll_interval: poll_interval,
            store_sync_interval: poll_interval,
            cgroup_scan_entries_max: usize::try_from(limits.cgroup_scan_entries_max)
                .unwrap_or(usize::MAX),
            dns_workers: limits.dns_workers.try_into().unwrap_or(1),
            dns_failure_backoff: Duration::from_millis(u64::from(limits.dns_failure_backoff_ms)),
            seccheck_connections_max: usize::try_from(limits.seccheck_connections_max)
                .unwrap_or(usize::MAX),
            seccheck_frame_max_bytes: usize::try_from(limits.seccheck_frame_max_bytes)
                .unwrap_or(usize::MAX),
            seccheck_queue_max: usize::try_from(limits.seccheck_queue_max).unwrap_or(usize::MAX),
            seccheck_pending_max: usize::try_from(limits.seccheck_pending_max)
                .unwrap_or(usize::MAX),
            seccheck_read_timeout: Duration::from_millis(u64::from(
                limits.seccheck_read_timeout_ms,
            )),
            seccheck_accept_poll: Duration::from_millis(u64::from(limits.seccheck_accept_poll_ms)),
            seccheck_max_skew: Duration::from_secs(embedded.server.ingest.max_skew_seconds),
        })
    }
}

impl SensorHostConfig {
    #[must_use]
    pub fn observe(device_id: impl Into<String>, device_name: impl Into<String>) -> Self {
        Self {
            device_id: device_id.into(),
            device_name: device_name.into(),
            mode: SensorMode::Observe,
            linux: LinuxSensorConfig::default(),
            windows: WindowsSensorConfig::default(),
            limits: None,
            findings_sink: Box::new(NoopFindingsSink),
        }
    }
}

/// Selects the release key trusted specifically for `KeyPurpose::KernelObject` under
/// [`KERNEL_OBJECT_KEY_ID`].
pub fn select_kernel_object_key(keys: &[TrustedKeyInfo]) -> Result<TrustedKeyInfo, String> {
    keys_for(keys, KeyPurpose::KernelObject)
        .into_iter()
        .find(|key| key.key_id == KERNEL_OBJECT_KEY_ID)
        .ok_or_else(|| {
            format!("no `{KERNEL_OBJECT_KEY_ID}` key trusted for the kernel object in the store")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_limits_load_with_positive_drain_and_proc_bounds() {
        let limits = SensorHostLimits::from_embedded().expect("embedded limits");
        assert!(limits.catalogue_file_max_bytes > 0);
        assert!(limits.ring_drain_frames_max > 0);
        assert!(limits.kernel_object_max_bytes > 0);
        assert!(limits.dns_workers >= 1);
    }

    #[test]
    fn only_a_key_pinned_for_the_kernel_object_loads_one() {
        use grdr_crypto::SigningKeypair;

        let release = SigningKeypair::generate().expect("release keypair");
        let pub_b64 = release.public_key_b64();
        let key = |purposes: &[KeyPurpose]| {
            TrustedKeyInfo::new(KERNEL_OBJECT_KEY_ID, pub_b64.clone(), purposes)
        };

        assert!(select_kernel_object_key(&[]).is_err());
        for purpose in KeyPurpose::ALL
            .into_iter()
            .filter(|purpose| *purpose != KeyPurpose::KernelObject)
        {
            assert!(
                select_kernel_object_key(&[key(&[purpose])]).is_err(),
                "a key trusted for `{}` released a kernel object",
                purpose.name()
            );
        }

        let keys = vec![key(&[KeyPurpose::KernelObject])];
        let found = select_kernel_object_key(&keys).expect("the pinned release key");
        assert_eq!(found.public_key_b64, pub_b64);

        #[cfg(target_os = "linux")]
        {
            use grdr_crypto::verify_bytes;
            use grdr_sensor_linux::kernel_trust::{MANIFEST_SIGNATURE_DOMAIN, ObjectManifest};

            let manifest =
                serde_json::to_vec(&ObjectManifest::for_object(b"\x7fELF kernel object", 1))
                    .expect("manifest json");
            let signature = release.sign_bytes(MANIFEST_SIGNATURE_DOMAIN, &manifest);
            assert!(
                verify_bytes(
                    &found.public_key_b64,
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
                    &found.public_key_b64,
                    MANIFEST_SIGNATURE_DOMAIN,
                    &tampered,
                    &signature,
                )
                .is_err()
            );
        }

        for purpose in KeyPurpose::ALL
            .into_iter()
            .filter(|purpose| *purpose != KeyPurpose::KernelObject)
        {
            assert!(
                keys_for(&keys, purpose).is_empty(),
                "a kernel-object key must not verify `{}`",
                purpose.name()
            );
        }
        assert!(grdr_model::keys_without_kernel_object(&keys).is_empty());
    }

    #[test]
    fn a_key_pinned_for_the_kernel_object_and_other_jobs_keeps_all_of_them() {
        use grdr_crypto::SigningKeypair;

        let fleet = SigningKeypair::generate().expect("fleet keypair");
        let release_pub = SigningKeypair::generate()
            .expect("release keypair")
            .public_key_b64();
        let keys = vec![
            TrustedKeyInfo::new(
                KERNEL_OBJECT_KEY_ID,
                release_pub.clone(),
                &[
                    KeyPurpose::KernelObject,
                    KeyPurpose::Receipt,
                    KeyPurpose::OrgIntel,
                ],
            ),
            TrustedKeyInfo::new(
                fleet.key_id(),
                fleet.public_key_b64(),
                &[KeyPurpose::CheckinReply, KeyPurpose::Grant],
            ),
        ];

        let selected = select_kernel_object_key(&keys).expect("the pinned release key");
        assert_eq!(selected.public_key_b64, release_pub);
        assert_eq!(
            selected.purposes,
            [
                KeyPurpose::KernelObject,
                KeyPurpose::Receipt,
                KeyPurpose::OrgIntel,
            ]
        );

        let handed = grdr_model::keys_without_kernel_object(&keys);
        let other = handed
            .iter()
            .find(|key| key.key_id == KERNEL_OBJECT_KEY_ID)
            .expect("the key still serves its other jobs");
        assert_eq!(other.purposes, [KeyPurpose::Receipt, KeyPurpose::OrgIntel]);
        assert!(keys_for(&keys, KeyPurpose::CheckinReply).len() == 1);
        assert!(keys_for(&keys, KeyPurpose::Receipt).len() == 1);
        assert!(keys_for(&keys, KeyPurpose::OrgIntel).len() == 1);
    }

    #[test]
    fn windows_etw_config_resolves_default_invalid_and_signed_override() {
        use grdr_crypto::SigningKeypair;

        let default = WindowsEtwConfig::EmbeddedDefault
            .resolve_descriptor()
            .expect("embedded default descriptor");
        assert!(
            WindowsEtwConfig::Invalid("missing signature".to_owned())
                .resolve_descriptor()
                .is_err()
        );

        let raw_manifest = include_str!("../../../contracts/interface/brand/etw-sources.json");
        let mut parsed: serde_json::Value =
            serde_json::from_str(raw_manifest).expect("embedded etw manifest json");
        parsed["providers"]
            .as_array_mut()
            .expect("providers array")
            .push(serde_json::json!({
                "provider_name": "Host Test Source",
                "provider_guid": "0707fd2e-664e-4779-a3a3-82e443c1d90b",
                "decoder_id": "kernel_file",
                "grade": "observed_user",
                "agent_lineage_only": false,
                "carries_claimed_pid": true,
                "keywords": {
                    "TEST_KW": "0x400"
                }
            }));
        let custom_json = parsed.to_string();
        let signer = SigningKeypair::from_seed([77; 32]);
        let sig = signer.sign_bytes("grdr.collector.etw.v1", custom_json.as_bytes());
        let valid_key = TrustedKeyInfo::new(
            "ops-etw",
            signer.public_key_b64(),
            &[KeyPurpose::EtwSources],
        );
        let wrong_purpose_key = TrustedKeyInfo::new(
            "ops-policy",
            signer.public_key_b64(),
            &[KeyPurpose::PolicyBundle],
        );

        let wrong_purpose = WindowsEtwConfig::SignedOverride(WindowsEtwOverride {
            manifest_json: custom_json.clone(),
            signature: sig.clone(),
            trusted_keys: vec![wrong_purpose_key],
        });
        assert!(wrong_purpose.resolve_descriptor().is_err());

        let valid = WindowsEtwConfig::SignedOverride(WindowsEtwOverride {
            manifest_json: custom_json,
            signature: sig,
            trusted_keys: vec![valid_key],
        });
        let loaded = valid.resolve_descriptor().expect("valid signed override");
        assert_eq!(
            loaded.providers().len(),
            default.providers().len().saturating_add(1)
        );
    }
}
