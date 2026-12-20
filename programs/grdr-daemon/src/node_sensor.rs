// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Adapts [`NodeSensorSettings`] and [`DaemonState`] into the Linux sensor configuration and
//! mode passed to [`grdr_sensor_host::SensorHost`].

use std::path::PathBuf;
use std::sync::Arc;

use grdr_sensor_host::{
    DEFAULT_CGROUP_ROOT, DEFAULT_PIN_ROOT, DEFAULT_PROC_ROOT, LinuxKernelConfig, LinuxNodeConfig,
    LinuxPodConfig, LinuxSensorConfig, SensorMode,
};

use crate::catalogue_guard::build_linux_harness_catalogue;
use crate::node_fronts::DaemonOpenDecider;
use crate::node_settings::NodeSensorSettings;
use crate::state::DaemonState;

pub(crate) fn linux_host_parts(state: &DaemonState) -> (LinuxSensorConfig, SensorMode) {
    let catalogue = build_linux_harness_catalogue();
    let proc_root = PathBuf::from(DEFAULT_PROC_ROOT);
    let settings = match NodeSensorSettings::from_env() {
        Ok(settings) => settings,
        Err(detail) => {
            return (
                LinuxSensorConfig {
                    kernel: LinuxKernelConfig::Invalid(detail),
                    catalogue,
                    proc_root,
                    pods: LinuxPodConfig::default(),
                },
                SensorMode::Observe,
            );
        }
    };
    let Some(object) = settings.object else {
        return (
            LinuxSensorConfig {
                kernel: LinuxKernelConfig::Disabled,
                catalogue,
                proc_root,
                pods: settings.pods,
            },
            SensorMode::Observe,
        );
    };
    let (trusted_keys, sequence_dir) = match state.inner.lock() {
        Ok(data) => (data.trusted_keys.clone(), data.state_dir.clone()),
        Err(_) => {
            return (
                LinuxSensorConfig {
                    kernel: LinuxKernelConfig::Invalid("daemon state lock poisoned".to_string()),
                    catalogue,
                    proc_root,
                    pods: settings.pods,
                },
                SensorMode::Observe,
            );
        }
    };
    let needs_mediate = !settings.fanotify_paths.is_empty() || settings.dns.is_some();
    let mut node = LinuxNodeConfig::new(object, sequence_dir, trusted_keys);
    node.pin_root = PathBuf::from(DEFAULT_PIN_ROOT);
    node.cgroup_root = PathBuf::from(DEFAULT_CGROUP_ROOT);
    node.cri_socket = settings.pods.cri_socket.clone();
    node.fanotify_paths = settings.fanotify_paths;
    node.cluster = settings.pods.cluster.clone();
    node.dns = settings.dns;
    let mode = if needs_mediate {
        SensorMode::Mediate(Arc::new(DaemonOpenDecider::new(state.clone())))
    } else {
        SensorMode::Observe
    };
    (
        LinuxSensorConfig {
            kernel: LinuxKernelConfig::Configured(Box::new(node)),
            catalogue,
            proc_root,
            pods: settings.pods,
        },
        mode,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_settings::KERNEL_OBJECT_KEY_ID;
    use grdr_crypto::SigningKeypair;
    use grdr_model::{Device, DeviceCheckinResponse, InstallProfile, KeyPurpose, KillSwitchState};
    use grdr_sensor_host::select_kernel_object_key;
    use grdr_wire::checkin_reply::{checkin_reply_to_proto, sign_checkin_reply};
    use grdr_wire::fleet_response::ResponseKeyCertificate;
    use jiff::Timestamp;

    #[test]
    fn a_verified_checkin_keeps_the_kernel_object_key_and_other_jobs() {
        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-release-key-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = DaemonState::initialize_unprivileged_for_test(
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
                    telemetry: Default::default(),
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
                enrolment: None,
                org_intel_packs: Vec::new(),
            };
            let bytes =
                serde_json::to_vec(&checkin_reply_to_proto(&reply)).expect("encode check-in reply");
            let sig = sign_checkin_reply(&response_key, &bytes);
            crate::uplink::apply_verified_checkin(&mut data, &bytes, &pins, &sig, &cert_b64, now)
                .expect("verified check-in reply");
        }

        let data = state.inner.lock().expect("lock");
        let selected =
            select_kernel_object_key(&data.trusted_keys).expect("the pinned release key");
        assert_eq!(selected.public_key_b64, release_pub);
        assert_eq!(
            selected.purposes,
            [
                KeyPurpose::KernelObject,
                KeyPurpose::Receipt,
                KeyPurpose::OrgIntel,
            ]
        );
        drop(data);
        let _ = std::fs::remove_dir_all(&root);
    }
}
