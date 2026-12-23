// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! An endpoint made of the real uplink worker, pinned to one server by its certificate authority,
//! its fleet key and its deployment id.

use std::collections::BTreeMap;
use std::path::PathBuf;

use grdr_crypto::SigningKeypair;
use grdr_model::{
    DeviceCheckinRequest, DeviceCheckinResponse, InstallProfile, KeyPurpose, SigningKeypairExt as _,
};
use grdr_os_clock::{Clock as _, SystemClock};
use grdr_uplink::auth::{
    EphemeralTransportSigner, FleetTrustAnchor, OutboundAuth, TransportKeyCertificate,
};
use grdr_uplink::tls_pin::TlsPinPolicy;
use grdr_uplink::worker::{UplinkWorkerConfig, UplinkWorkerState};
use grdr_wire::WireError;
use grdr_wire::checkin_reply::open_checkin_reply;
use grdr_wire::device_request::device_id_for_key;
use grdr_wire::fleet_response::ResponseKeyCertificate;
use grdr_wire::messages::{
    CheckinIntent, UplinkCheckinCommand, UplinkCommandFrame, UplinkEventFrame,
};

use crate::front::{ROOT_CERT_DER, TlsFront};
use crate::server::{RunningServer, TrustAnchor};

const HOSTNAME: &str = "host-over-tls";
const TRANSPORT_CERT_TTL_S: i64 = 3_600;

pub struct Device {
    pub id: String,
    public_key: grdr_model::TrustedKeyInfo,
    anchor: TrustAnchor,
    worker: UplinkWorkerState,
    stage_dir: PathBuf,
    clock: SystemClock,
    next_command: u32,
}

impl Device {
    /// A device that has not joined, trusting `server` through `front` and nothing else.
    pub fn new(server: &RunningServer, front: &TlsFront) -> Self {
        let clock = SystemClock::new();
        let now = clock.now_wall().expect("wall clock").as_second();
        let device_key = SigningKeypair::generate().expect("device key");
        let id = device_id_for_key(&device_key.public_key_b64());
        let transport_key = SigningKeypair::generate().expect("transport key");
        let cert = TransportKeyCertificate::issue(
            &device_key,
            &id,
            &server.anchor.deployment_id,
            &transport_key,
            now,
            TRANSPORT_CERT_TTL_S,
        )
        .expect("transport certificate");
        let signer = EphemeralTransportSigner::new_verified_against_device(
            transport_key,
            cert,
            &device_key.public_key_b64(),
            now,
        )
        .expect("transport signer");
        let fleet_key = &server.anchor.fleet_key;
        let stage_dir = stage_base_dir().join(format!(
            "grdr-server-tls-checkin-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let worker = UplinkWorkerState::with_config(
            stage_dir.clone(),
            UplinkWorkerConfig {
                device_id: id.clone(),
                server_url: Some(front.url()),
                pinned_anchor: Some(FleetTrustAnchor {
                    deployment_id: server.anchor.deployment_id.clone(),
                    fleet_public_keys: BTreeMap::from([(
                        fleet_key.key_id.clone(),
                        fleet_key.public_key_b64.clone(),
                    )]),
                    deployment_root: grdr_uplink::deployment_root::DeploymentRootPin::Unpinned,
                }),
                tls_pins: TlsPinPolicy {
                    pinned_spki_sha256: Vec::new(),
                    pinned_certs_der: vec![ROOT_CERT_DER.to_vec()],
                },
                transport_signer: Some(signer),
                outbound_auth: OutboundAuth {
                    enroll_token: Some(server.enrol_token.clone()),
                    bearer_token: None,
                },
                ..UplinkWorkerConfig::default()
            },
            &clock,
        )
        .expect("uplink worker");
        Self {
            id,
            public_key: device_key.public_info_for(&KeyPurpose::DEVICE_REPORTED),
            anchor: TrustAnchor {
                deployment_id: server.anchor.deployment_id.clone(),
                fleet_key: fleet_key.clone(),
            },
            worker,
            stage_dir,
            clock,
            next_command: 0,
        }
    }

    /// Joins with the server's enrolment key and checks in once.
    pub fn join(&mut self) -> UplinkEventFrame {
        self.check_in(CheckinIntent::Join)
    }

    pub fn check_in(&mut self, intent: CheckinIntent) -> UplinkEventFrame {
        self.next_command = self.next_command.saturating_add(1);
        let request = DeviceCheckinRequest {
            device_id: Some(self.id.clone()),
            hostname: HOSTNAME.to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            install_profile: InstallProfile::User,
            daemon_version: "0.1.0".to_owned(),
            hook_effective: true,
            agents: Vec::new(),
            mcp_servers: Vec::new(),
            artifacts: Vec::new(),
            user_id: None,
            user_display: None,
            device_public_key: (intent == CheckinIntent::Join).then(|| self.public_key.clone()),
            last_refusal: None,
            server_tls: None,
            leaving: false,
            inventory_delta: None,
            containment_acks: Vec::new(),
        };
        let payload = serde_json::to_vec(&UplinkCheckinCommand { intent, request })
            .expect("check-in command json");
        self.worker.handle_command(
            &UplinkCommandFrame {
                command_id: format!("tls-checkin-{}", self.next_command),
                action: "check_in".to_owned(),
                lane: "decision".to_owned(),
                seq_hint: 0,
                payload,
            },
            &self.clock,
        )
    }

    /// What the daemon does with a forwarded reply: open it against the pinned fleet key alone.
    pub fn open(&self, event: &UplinkEventFrame) -> Result<DeviceCheckinResponse, WireError> {
        let cert = ResponseKeyCertificate::from_header_b64(&event.checkin_response_cert_b64)?;
        open_checkin_reply(
            std::slice::from_ref(&self.anchor.fleet_key),
            &event.checkin_blob,
            &event.checkin_signature_b64,
            &cert,
        )
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.stage_dir);
    }
}

fn stage_base_dir() -> PathBuf {
    #[cfg(windows)]
    {
        ["LOCALAPPDATA", "USERPROFILE"]
            .into_iter()
            .find_map(|key| std::env::var_os(key).map(PathBuf::from))
            .filter(|path| path.is_absolute() && path.is_dir())
            .unwrap_or_else(std::env::temp_dir)
    }
    #[cfg(not(windows))]
    {
        std::env::temp_dir()
    }
}
