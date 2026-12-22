// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Verifies that a pinned fleet key is delegated by the pinned deployment TUF root before the
//! daemon trusts any response-key certificate (`D-22`, `D-35`).

use std::path::Path;

use grdr_model::enrolment::DeviceLifecycleState;
use grdr_model::{KeyPurpose, TrustedKeyInfo};
use grdr_update::{
    RootMetadata, SignedMetadata, verify_deployment_fleet_key, verify_deployment_root,
};
use grdr_wire::fleet_response::ResponseKeyCertificate;
use grdr_wire::install_settings::deployment_root_path;
use grdr_wire::limits::embedded_limits;
use jiff::Timestamp;

use crate::dir_guard::DirTrust;
use crate::enrol_files::VerifiedRecord;
use crate::enrolment_record::{read_signed_record, read_trusted_file_with_trust};
use crate::types::DaemonData;

pub(crate) const CODE_DAEMON_FLEET_ROOT: &str = "GRDR-DAEM-0028";

/// Returns the pinned deployment root fingerprint stored in an enrolling or enrolled record.
#[must_use]
pub(crate) fn record_deployment_root_fp(record: &DeviceLifecycleState) -> Option<&str> {
    match record {
        DeviceLifecycleState::Standalone { .. } => None,
        DeviceLifecycleState::Enrolling {
            deployment_root_fingerprint,
            ..
        }
        | DeviceLifecycleState::Enrolled {
            deployment_root_fingerprint,
            ..
        } => deployment_root_fingerprint.as_deref(),
    }
}

/// Returns the record's own timestamp floor (`joined_at` or `started_at`) for clock anchoring.
#[must_use]
pub(crate) fn record_floor_timestamp(record: &DeviceLifecycleState) -> Option<Timestamp> {
    match record {
        DeviceLifecycleState::Standalone { .. } => None,
        DeviceLifecycleState::Enrolling { started_at, .. } => Some(*started_at),
        DeviceLifecycleState::Enrolled { joined_at, .. } => Some(*joined_at),
    }
}

/// Fixed-text reason for dropping a rotation successor under a pinned deployment root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SuccessorDropReason {
    RootInvalid,
    NotDelegated,
}

impl SuccessorDropReason {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::RootInvalid => "pinned deployment root could not be verified",
            Self::NotDelegated => "successor is not delegated by the pinned deployment root",
        }
    }
}

/// Verified deployment root metadata cached for one check-in reply.
pub(crate) struct PinnedDeploymentRoot {
    root: SignedMetadata<RootMetadata>,
    expected_fp: String,
    floor: Option<Timestamp>,
}

impl PinnedDeploymentRoot {
    /// Loads the pinned deployment root once for a check-in reply when `deployment_root_fingerprint`
    /// is pinned in the enrolment record. Missing, unreadable, or malformed roots fail closed with
    /// `GRDR-DAEM-0028`.
    pub(crate) fn load(data: &DaemonData) -> Result<Option<Self>, String> {
        let protected = data.dir_trust == DirTrust::PrivilegedOwned;
        let owned = match &data.verified_record {
            VerifiedRecord::Held(Some(record)) => record_deployment_root_fp(record)
                .map(|fp| (fp.to_owned(), record_floor_timestamp(record))),
            VerifiedRecord::Held(None) => None,
            VerifiedRecord::Unread => {
                read_signed_record(&data.state_dir, &data.signing_key, protected)
                    .map_err(|reason| format!("enrolment record could not be verified: {reason}"))?
                    .as_ref()
                    .and_then(|record| {
                        record_deployment_root_fp(record)
                            .map(|fp| (fp.to_owned(), record_floor_timestamp(record)))
                    })
            }
        };
        let Some((expected_fp, record_floor)) = owned else {
            return Ok(None);
        };
        let root = load_deployment_root(&data.data_dir, protected)?;
        let floor = max_timestamp(
            data.last_checkin_server_s
                .and_then(|s| Timestamp::from_second(s).ok()),
            record_floor,
        );
        Ok(Some(Self {
            root,
            expected_fp,
            floor,
        }))
    }

    pub(crate) fn verify_fleet_key(
        &self,
        pinned_keys: &[TrustedKeyInfo],
        cert: &ResponseKeyCertificate,
        now: Timestamp,
    ) -> Result<(), String> {
        let effective_now = self.floor.map_or(now, |ts| ts.max(now));
        let Some(fleet_key) = pinned_keys
            .iter()
            .find(|key| key.key_id == cert.fleet_key_id && key.allows(KeyPurpose::CheckinReply))
        else {
            return verify_deployment_root(&self.root, &self.expected_fp, effective_now)
                .map_err(|e| e.to_string());
        };
        verify_deployment_fleet_key(
            &self.root,
            &self.expected_fp,
            &fleet_key.key_id,
            &fleet_key.public_key_b64,
            effective_now,
        )
        .map_err(|e| e.to_string())
    }

    pub(crate) fn verify_successor(
        &self,
        successor: &TrustedKeyInfo,
        expiry_now: Timestamp,
    ) -> Result<(), SuccessorDropReason> {
        let effective_now = self.floor.map_or(expiry_now, |ts| ts.max(expiry_now));
        verify_deployment_root(&self.root, &self.expected_fp, effective_now)
            .map_err(|_| SuccessorDropReason::RootInvalid)?;
        verify_deployment_fleet_key(
            &self.root,
            &self.expected_fp,
            &successor.key_id,
            &successor.public_key_b64,
            effective_now,
        )
        .map_err(|_| SuccessorDropReason::NotDelegated)
    }
}

/// Computes the monotonic timestamp floor for expiry checks: `max(floor, now, server_time)`.
pub(crate) fn effective_checkin_now(
    data: &DaemonData,
    pinned_root: Option<&PinnedDeploymentRoot>,
    now: Timestamp,
    server_time: Timestamp,
) -> Timestamp {
    let floor = max_timestamp(
        data.last_checkin_server_s
            .and_then(|s| Timestamp::from_second(s).ok()),
        pinned_root.and_then(|root| root.floor),
    );
    floor.map_or(now, |ts| ts.max(now)).max(server_time)
}

/// Accepts a rotation successor unless a pinned deployment root fails validation or does not
/// delegate it; logs only fixed-text reasons (P8).
pub(crate) fn accept_successor(
    pinned_root: Option<&PinnedDeploymentRoot>,
    candidate: TrustedKeyInfo,
    expiry_now: Timestamp,
) -> Option<TrustedKeyInfo> {
    let Some(root) = pinned_root else {
        return Some(candidate);
    };
    match root.verify_successor(&candidate, expiry_now) {
        Ok(()) => Some(candidate),
        Err(reason) => {
            tracing::warn!(
                code = CODE_DAEMON_FLEET_ROOT,
                reason = reason.as_str(),
                "ignoring fleet key rotation successor"
            );
            None
        }
    }
}

fn max_timestamp(a: Option<Timestamp>, b: Option<Timestamp>) -> Option<Timestamp> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

/// Digest of `deployment-root.json` bytes for change detection while the daemon runs.
#[must_use]
pub(crate) fn deployment_root_digest(data_dir: &Path, protected: bool) -> Option<String> {
    let max_bytes = embedded_limits().ok()?.max_root_metadata_bytes;
    let path = deployment_root_path(data_dir);
    let raw = read_trusted_file_with_trust(&path, max_bytes, protected).ok()??;
    Some(grdr_crypto::sha256_hex(raw.as_bytes()))
}

fn load_deployment_root(
    data_dir: &Path,
    protected: bool,
) -> Result<SignedMetadata<RootMetadata>, String> {
    let max_bytes = embedded_limits()
        .map_err(|e| format!("limits unavailable: {e}"))?
        .max_root_metadata_bytes;
    let path = deployment_root_path(data_dir);
    let Some(raw) = read_trusted_file_with_trust(&path, max_bytes, protected)? else {
        return Err(
            "deployment root fingerprint is pinned, but signed deployment root metadata is missing"
                .to_owned(),
        );
    };
    serde_json::from_str(&raw).map_err(|e| {
        format!(
            "malformed deployment root metadata JSON at line {}, column {}",
            e.line(),
            e.column()
        )
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use grdr_crypto::SigningKeypair;
    use grdr_model::enrolment::{CaptureLevel, DeviceAdmission, FleetTrust, LOCAL_ORG_ID};
    use grdr_model::{
        Device, DeviceCheckinResponse, InstallProfile, KillSwitchState, SigningKeypairExt as _,
    };
    use grdr_store_local::fs_hardening::atomic_write_private_in_verified_dir;
    use grdr_update::{RootKeyRole, TufRole, TufRootKind, root_fingerprint, sign_metadata};
    use grdr_wire::checkin_reply::{checkin_reply_to_proto, sign_checkin_reply};
    use jiff::SignedDuration;

    use super::*;
    use crate::enrol_files::write_record;
    use crate::state::{DaemonState, UplinkState};
    use crate::uplink::{apply_checkin_reply_coded, build_checkin_request, record_worker_refusal};

    const DEPLOYMENT: &str = "dep-daemon-root";

    struct Harness {
        base: PathBuf,
        state: DaemonState,
        root_key: SigningKeypair,
        fleet_key: SigningKeypair,
        other_fleet_key: SigningKeypair,
        response_key: SigningKeypair,
        cert_b64: String,
        now: Timestamp,
    }

    impl Harness {
        fn new(label: &str) -> Self {
            let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
                ".grdr-fleet-root-{label}-{}",
                uuid::Uuid::now_v7().simple()
            ));
            let state = DaemonState::initialize_unprivileged_for_test(
                base.join("data"),
                base.join("state"),
                InstallProfile::User,
            )
            .expect("daemon state");
            let root_key = SigningKeypair::generate().expect("root key");
            let fleet_key = SigningKeypair::generate().expect("fleet key");
            let other_fleet_key = SigningKeypair::generate().expect("other fleet key");
            let response_key = SigningKeypair::generate().expect("response key");
            let now = Timestamp::now();
            {
                let mut guard = state.inner.lock().expect("lock");
                guard.trusted_keys =
                    vec![fleet_key.public_info_for(&KeyPurpose::fleet_delegable())];
            }
            let cert = ResponseKeyCertificate::issue(
                &fleet_key,
                DEPLOYMENT,
                "cell-1",
                &response_key,
                now.as_second().saturating_sub(60),
                now.as_second().saturating_add(3_600),
            )
            .expect("cert");
            Self {
                base,
                state,
                root_key,
                fleet_key,
                other_fleet_key,
                response_key,
                cert_b64: cert.to_header_b64().expect("cert b64"),
                now,
            }
        }

        fn pin_fp(&self, fp: &str) {
            let record = DeviceLifecycleState::Enrolled {
                server_url: "https://fleet.example.test".to_owned(),
                profile: InstallProfile::User,
                capture_level: CaptureLevel::Metadata,
                local_org_alias: LOCAL_ORG_ID.to_owned(),
                server_org_id: "org_test".to_owned(),
                readers: Vec::new(),
                locked_rules: Vec::new(),
                admission: DeviceAdmission::Admitted,
                backfill_audit: false,
                history_preserved_entries: 0,
                joined_at: self.now,
                project_root_fingerprint: None,
                deployment_root_fingerprint: Some(fp.to_owned()),
                fleet_trust: Box::new(FleetTrust {
                    deployment_id: Some(DEPLOYMENT.to_owned()),
                    pinned_keys: vec![
                        self.fleet_key
                            .public_info_for(&KeyPurpose::fleet_delegable()),
                    ],
                    ..FleetTrust::default()
                }),
            };
            write_record(&self.state, &record).expect("write record");
        }

        fn signed_root(
            &self,
            fleet_role_key: Option<&SigningKeypair>,
            expires_offset_s: i64,
        ) -> SignedMetadata<RootMetadata> {
            let mut keys = BTreeMap::from([(
                self.root_key.key_id().to_owned(),
                TrustedKeyInfo::new(self.root_key.key_id(), self.root_key.public_key_b64(), &[]),
            )]);
            let mut roles = BTreeMap::from([(
                TufRole::Root,
                RootKeyRole {
                    key_ids: vec![self.root_key.key_id().to_owned()],
                    threshold: 1,
                },
            )]);
            if let Some(fk) = fleet_role_key {
                keys.insert(
                    fk.key_id().to_owned(),
                    TrustedKeyInfo::new(fk.key_id(), fk.public_key_b64(), &[]),
                );
                roles.insert(
                    TufRole::Fleet,
                    RootKeyRole {
                        key_ids: vec![fk.key_id().to_owned()],
                        threshold: 1,
                    },
                );
            }
            sign_metadata(
                RootMetadata {
                    root_kind: TufRootKind::Deployment,
                    version: 1,
                    expires: self
                        .now
                        .checked_add(SignedDuration::from_secs(expires_offset_s))
                        .expect("expires"),
                    keys,
                    roles,
                    consistent_snapshot: None,
                },
                &[&self.root_key],
            )
            .expect("sign root")
        }

        fn write_root(&self, root: &SignedMetadata<RootMetadata>) {
            let bytes = serde_json::to_vec(root).expect("encode root");
            atomic_write_private_in_verified_dir(
                &deployment_root_path(&self.base.join("data")),
                &bytes,
            )
            .expect("write root");
        }

        fn remove_root(&self) {
            let _ = std::fs::remove_file(deployment_root_path(&self.base.join("data")));
        }

        fn reply_bytes_and_sig(&self) -> (Vec<u8>, String) {
            let device_id = self.state.inner.lock().expect("lock").device_id.clone();
            let resp = DeviceCheckinResponse {
                device: Device {
                    id: device_id,
                    hostname: "host-test".to_owned(),
                    os: std::env::consts::OS.to_owned(),
                    arch: std::env::consts::ARCH.to_owned(),
                    install_profile: InstallProfile::User,
                    daemon_version: "0.1.0".to_owned(),
                    online: true,
                    hook_effective: true,
                    agents: Vec::new(),
                    mcp_servers: Vec::new(),
                    artifacts: Vec::new(),
                    user_id: None,
                    user_display: None,
                    last_seen: self.now,
                    public_key: None,
                    last_refusal: None,
                },
                packs: Vec::new(),
                grants: Vec::new(),
                kill_switch: KillSwitchState::Inactive,
                server_time: self.now,
                trusted_keys: Vec::new(),
                tls_pins: Vec::new(),
                enrolment: None,
                org_intel_packs: Vec::new(),
                fleet_key_rotation: None,
            };
            let bytes = serde_json::to_vec(&checkin_reply_to_proto(&resp)).expect("encode reply");
            let sig = sign_checkin_reply(&self.response_key, &bytes);
            (bytes, sig)
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn daemon_verifies_fleet_key_against_pinned_deployment_root_and_reports_refusal() {
        let h = Harness::new("cases");
        let (bytes, sig) = h.reply_bytes_and_sig();
        let valid_root = h.signed_root(Some(&h.fleet_key), 3_600);
        let valid_fp = root_fingerprint(&valid_root.signed).expect("fp");
        let other_root = h.signed_root(Some(&h.other_fleet_key), 3_600);
        let other_fp = root_fingerprint(&other_root.signed).expect("other fp");
        let expired_root = h.signed_root(Some(&h.fleet_key), -60);
        let expired_fp = root_fingerprint(&expired_root.signed).expect("expired fp");
        let mut tampered_root = valid_root.clone();
        tampered_root.signed.version = 2;
        let tampered_fp = root_fingerprint(&tampered_root.signed).expect("tampered fp");

        for (label, fp, maybe_root) in [
            ("missing root metadata", valid_fp.clone(), None),
            (
                "wrong root fingerprint",
                other_fp.clone(),
                Some(&valid_root),
            ),
            ("tampered root metadata", tampered_fp, Some(&tampered_root)),
            (
                "valid root delegating different fleet key",
                other_fp,
                Some(&other_root),
            ),
            ("expired root metadata", expired_fp, Some(&expired_root)),
        ] {
            h.pin_fp(&fp);
            match maybe_root {
                Some(root) => h.write_root(root),
                None => h.remove_root(),
            }
            let err = apply_checkin_reply_coded(
                &h.state,
                "https://fleet.example.test",
                &bytes,
                &sig,
                &h.cert_b64,
            )
            .expect_err(label);
            assert_eq!(err.code, CODE_DAEMON_FLEET_ROOT, "{label}: {}", err.reason);
            assert!(err.refusal_final, "{label}");
            let guard = h.state.inner.lock().expect("lock");
            assert_eq!(
                build_checkin_request(&guard).last_refusal.map(|r| r.code),
                Some(CODE_DAEMON_FLEET_ROOT.to_owned()),
                "{label}: last_refusal must record code"
            );
            assert!(
                matches!(&guard.uplink, UplinkState::Degraded { reason } if reason.contains(CODE_DAEMON_FLEET_ROOT)),
                "{label}"
            );
        }

        h.pin_fp(&valid_fp);
        h.write_root(&valid_root);
        apply_checkin_reply_coded(
            &h.state,
            "https://fleet.example.test",
            &bytes,
            &sig,
            &h.cert_b64,
        )
        .expect("valid delegation passes");
        assert_eq!(
            build_checkin_request(&h.state.inner.lock().expect("lock")).last_refusal,
            None
        );

        record_worker_refusal(&h.state, "GRDR-UPLINK-0018");
        assert_eq!(
            build_checkin_request(&h.state.inner.lock().expect("lock"))
                .last_refusal
                .map(|r| r.code),
            Some("GRDR-UPLINK-0018".to_owned())
        );
    }

    #[test]
    fn uplink_args_forward_deployment_root_pin_and_metadata_path() {
        let h = Harness::new("args");
        let valid_root = h.signed_root(Some(&h.fleet_key), 3_600);
        let fp = root_fingerprint(&valid_root.signed).expect("fp");
        let root_path = deployment_root_path(&h.base.join("data"));
        let without_file = crate::child_args::build_uplink_args(crate::child_args::UplinkArgSpec {
            state_dir: &h.base.join("state"),
            device_id: "dev-1",
            server: Some("https://fleet.example.test"),
            isolated: false,
            protected: false,
            deployment_id: Some(DEPLOYMENT),
            pinned_keys: &[],
            deployment_root_fingerprint: Some(&fp),
            deployment_root_json: None,
            server_time_floor_s: Some(h.now.as_second()),
            spki_pins: &[],
            tls_ca_file: None,
        });
        assert!(without_file.contains(&"--deployment-root-fingerprint".to_owned()));
        assert!(!without_file.contains(&"--deployment-root-json".to_owned()));
        assert!(without_file.contains(&"--server-time-floor-s".to_owned()));
        let with_file = crate::child_args::build_uplink_args(crate::child_args::UplinkArgSpec {
            state_dir: &h.base.join("state"),
            device_id: "dev-1",
            server: Some("https://fleet.example.test"),
            isolated: false,
            protected: false,
            deployment_id: Some(DEPLOYMENT),
            pinned_keys: &[],
            deployment_root_fingerprint: Some(&fp),
            deployment_root_json: Some(&root_path),
            server_time_floor_s: None,
            spki_pins: &[],
            tls_ca_file: None,
        });
        assert!(with_file.contains(&"--deployment-root-fingerprint".to_owned()));
        assert!(with_file.contains(&"--deployment-root-json".to_owned()));
        assert!(!with_file.contains(&"--server-time-floor-s".to_owned()));
    }

    #[test]
    fn wound_back_clock_and_post_reply_server_time_enforce_root_expiry() {
        let h = Harness::new("clock");
        let short_root = h.signed_root(Some(&h.fleet_key), 120);
        let fp = root_fingerprint(&short_root.signed).expect("fp");
        h.write_root(&short_root);
        let cert = ResponseKeyCertificate::from_header_b64(&h.cert_b64).expect("cert");

        let joined_past_expiry = h
            .now
            .checked_add(SignedDuration::from_secs(200))
            .expect("future");
        let record = DeviceLifecycleState::Enrolled {
            server_url: "https://fleet.example.test".to_owned(),
            profile: InstallProfile::User,
            capture_level: CaptureLevel::Metadata,
            local_org_alias: LOCAL_ORG_ID.to_owned(),
            server_org_id: "org_test".to_owned(),
            readers: Vec::new(),
            locked_rules: Vec::new(),
            admission: DeviceAdmission::Admitted,
            backfill_audit: false,
            history_preserved_entries: 0,
            joined_at: joined_past_expiry,
            project_root_fingerprint: None,
            deployment_root_fingerprint: Some(fp.clone()),
            fleet_trust: Box::new(FleetTrust {
                deployment_id: Some(DEPLOYMENT.to_owned()),
                pinned_keys: vec![h.fleet_key.public_info_for(&KeyPurpose::fleet_delegable())],
                ..FleetTrust::default()
            }),
        };
        write_record(&h.state, &record).expect("write record");
        let (pinned, err_joined) = {
            let guard = h.state.inner.lock().expect("lock");
            assert!(guard.last_checkin_server_s.is_none());
            let pinned = guard.trusted_keys.clone();
            let err = PinnedDeploymentRoot::load(&guard)
                .expect("load root")
                .expect("pinned root")
                .verify_fleet_key(&pinned, &cert, h.now)
                .expect_err("joined_at > expiry must reject wound-back clock");
            (pinned, err)
        };
        assert!(err_joined.contains("GRDR-UPD-0004"), "{err_joined}");

        {
            let mut guard = h.state.inner.lock().expect("lock");
            guard.last_checkin_server_s = Some(h.now.as_second());
            let err = PinnedDeploymentRoot::load(&guard)
                .expect("load root")
                .expect("pinned root")
                .verify_fleet_key(&pinned, &cert, h.now)
                .expect_err("max(last_checkin_server_s, joined_at) must still catch expiry");
            assert!(err.contains("GRDR-UPD-0004"), "{err}");
            guard.last_checkin_server_s = None;
        }

        h.pin_fp(&fp);
        assert!(deployment_root_digest(&h.base.join("data"), false).is_some());
        h.remove_root();
        assert!(deployment_root_digest(&h.base.join("data"), false).is_none());
        h.write_root(&short_root);
        let d1 = deployment_root_digest(&h.base.join("data"), false).expect("digest");
        let longer_root = h.signed_root(Some(&h.fleet_key), 240);
        h.write_root(&longer_root);
        let d2 = deployment_root_digest(&h.base.join("data"), false).expect("digest 2");
        assert_ne!(d1, d2, "replacing deployment-root.json must change digest");
        h.write_root(&short_root);
        {
            let mut guard = h.state.inner.lock().expect("lock");
            guard.last_checkin_server_s = Some(joined_past_expiry.as_second());
            let err = PinnedDeploymentRoot::load(&guard)
                .expect("load root")
                .expect("pinned root")
                .verify_fleet_key(&pinned, &cert, h.now)
                .expect_err("last_checkin_server_s > expiry must reject wound-back clock");
            assert!(err.contains("GRDR-UPD-0004"), "{err}");
            guard.last_checkin_server_s = None;
        }

        let future_server_time = h
            .now
            .checked_add(SignedDuration::from_secs(180))
            .expect("future");
        let device_id = h.state.inner.lock().expect("lock").device_id.clone();
        let resp = DeviceCheckinResponse {
            device: Device {
                id: device_id,
                hostname: "host-test".to_owned(),
                os: std::env::consts::OS.to_owned(),
                arch: std::env::consts::ARCH.to_owned(),
                install_profile: InstallProfile::User,
                daemon_version: "0.1.0".to_owned(),
                online: true,
                hook_effective: true,
                agents: Vec::new(),
                mcp_servers: Vec::new(),
                artifacts: Vec::new(),
                user_id: None,
                user_display: None,
                last_seen: future_server_time,
                public_key: None,
                last_refusal: None,
            },
            packs: Vec::new(),
            grants: Vec::new(),
            kill_switch: KillSwitchState::Inactive,
            server_time: future_server_time,
            trusted_keys: Vec::new(),
            tls_pins: Vec::new(),
            enrolment: None,
            org_intel_packs: Vec::new(),
            fleet_key_rotation: None,
        };
        let bytes = serde_json::to_vec(&checkin_reply_to_proto(&resp)).expect("encode");
        let sig = sign_checkin_reply(&h.response_key, &bytes);
        let err = apply_checkin_reply_coded(
            &h.state,
            "https://fleet.example.test",
            &bytes,
            &sig,
            &h.cert_b64,
        )
        .expect_err("reply with server_time past root expiry must be refused");
        assert_eq!(err.code, CODE_DAEMON_FLEET_ROOT, "{}", err.reason);
    }

    #[test]
    fn corrupt_enrolment_record_preserves_grdr_daem_0001() {
        let h = Harness::new("corrupt-record");
        let (bytes, sig) = h.reply_bytes_and_sig();
        let record_path = h
            .base
            .join("state")
            .join(grdr_model::enrolment::ENROLMENT_RECORD_FILE);
        std::fs::write(&record_path, b"{corrupt").expect("write corrupt");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&record_path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
        }
        let err = apply_checkin_reply_coded(
            &h.state,
            "https://fleet.example.test",
            &bytes,
            &sig,
            &h.cert_b64,
        )
        .expect_err("corrupt record must fail");
        assert_eq!(err.code, crate::enrolment_record::CODE_ENROLMENT);
    }

    #[test]
    fn rotation_successor_requires_pinned_deployment_root_delegation() {
        let h = Harness::new("rotation-root");
        let successor = SigningKeypair::generate().expect("successor key");
        let now_s = Timestamp::from_second(h.now.as_second()).expect("whole second");
        let statement = grdr_model::FleetKeyRotation::issue(
            &h.fleet_key,
            DEPLOYMENT,
            successor.key_id(),
            successor.public_key_b64(),
            now_s
                .checked_sub(SignedDuration::from_secs(60))
                .expect("nb"),
            now_s
                .checked_add(SignedDuration::from_secs(600))
                .expect("exp"),
        )
        .expect("issue rotation");
        let device_id = h.state.inner.lock().expect("lock").device_id.clone();
        let make_reply = || {
            let resp = DeviceCheckinResponse {
                device: Device {
                    id: device_id.clone(),
                    hostname: "host-test".to_owned(),
                    os: std::env::consts::OS.to_owned(),
                    arch: std::env::consts::ARCH.to_owned(),
                    install_profile: InstallProfile::User,
                    daemon_version: "0.1.0".to_owned(),
                    online: true,
                    hook_effective: true,
                    agents: Vec::new(),
                    mcp_servers: Vec::new(),
                    artifacts: Vec::new(),
                    user_id: None,
                    user_display: None,
                    last_seen: h.now,
                    public_key: None,
                    last_refusal: None,
                },
                packs: Vec::new(),
                grants: Vec::new(),
                kill_switch: KillSwitchState::Inactive,
                server_time: h.now,
                trusted_keys: Vec::new(),
                tls_pins: Vec::new(),
                enrolment: None,
                org_intel_packs: Vec::new(),
                fleet_key_rotation: Some(statement.clone()),
            };
            let bytes = serde_json::to_vec(&checkin_reply_to_proto(&resp)).expect("encode");
            let sig = sign_checkin_reply(&h.response_key, &bytes);
            (bytes, sig)
        };

        let single_root = h.signed_root(Some(&h.fleet_key), 3_600);
        h.pin_fp(&root_fingerprint(&single_root.signed).expect("fp"));
        h.write_root(&single_root);
        let successor_info = successor.public_info_for(&KeyPurpose::fleet_delegable());
        {
            let guard = h.state.inner.lock().expect("lock");
            let loaded = PinnedDeploymentRoot::load(&guard)
                .expect("load root")
                .expect("pinned root");
            assert_eq!(
                loaded.verify_successor(&successor_info, now_s),
                Err(SuccessorDropReason::NotDelegated)
            );
            assert_eq!(
                loaded.verify_successor(
                    &successor_info,
                    now_s
                        .checked_add(SignedDuration::from_secs(7_200))
                        .expect("past root expiry")
                ),
                Err(SuccessorDropReason::RootInvalid)
            );
            assert!(
                !SuccessorDropReason::NotDelegated
                    .as_str()
                    .contains(successor.key_id())
            );
            assert!(
                !SuccessorDropReason::RootInvalid
                    .as_str()
                    .contains(successor.key_id())
            );
        }
        let (bytes, sig) = make_reply();
        apply_checkin_reply_coded(
            &h.state,
            "https://fleet.example.test",
            &bytes,
            &sig,
            &h.cert_b64,
        )
        .expect("reply from pinned fleet key still applies when successor is dropped");
        assert!(
            !h.state
                .inner
                .lock()
                .expect("lock")
                .trusted_keys
                .iter()
                .any(|key| key.key_id == successor.key_id()),
            "undelegated successor must not be pinned"
        );

        let dual_keys = BTreeMap::from([
            (
                h.root_key.key_id().to_owned(),
                TrustedKeyInfo::new(h.root_key.key_id(), h.root_key.public_key_b64(), &[]),
            ),
            (
                h.fleet_key.key_id().to_owned(),
                TrustedKeyInfo::new(h.fleet_key.key_id(), h.fleet_key.public_key_b64(), &[]),
            ),
            (
                successor.key_id().to_owned(),
                TrustedKeyInfo::new(successor.key_id(), successor.public_key_b64(), &[]),
            ),
        ]);
        let dual_roles = BTreeMap::from([
            (
                TufRole::Root,
                RootKeyRole {
                    key_ids: vec![h.root_key.key_id().to_owned()],
                    threshold: 1,
                },
            ),
            (
                TufRole::Fleet,
                RootKeyRole {
                    key_ids: vec![
                        h.fleet_key.key_id().to_owned(),
                        successor.key_id().to_owned(),
                    ],
                    threshold: 1,
                },
            ),
        ]);
        let dual_root = sign_metadata(
            RootMetadata {
                root_kind: TufRootKind::Deployment,
                version: 2,
                expires: h
                    .now
                    .checked_add(SignedDuration::from_secs(3_600))
                    .expect("exp"),
                keys: dual_keys,
                roles: dual_roles,
                consistent_snapshot: None,
            },
            &[&h.root_key],
        )
        .expect("sign dual root");
        h.pin_fp(&root_fingerprint(&dual_root.signed).expect("dual fp"));
        h.write_root(&dual_root);
        let (bytes, sig) = make_reply();
        apply_checkin_reply_coded(
            &h.state,
            "https://fleet.example.test",
            &bytes,
            &sig,
            &h.cert_b64,
        )
        .expect("reply with root-delegated successor succeeds");
        assert!(
            h.state
                .inner
                .lock()
                .expect("lock")
                .trusted_keys
                .iter()
                .any(|key| key.key_id == successor.key_id() && key.allows(KeyPurpose::CheckinReply)),
            "delegated successor must be pinned"
        );
    }

    #[test]
    fn corrupt_root_omits_payload_text_and_rotation_honors_server_time_expiry() {
        let h = Harness::new("h1-h3");
        let valid_root = h.signed_root(Some(&h.fleet_key), 3_600);
        h.pin_fp(&root_fingerprint(&valid_root.signed).expect("fp"));
        let secret = "secret-marker-never-logged";
        atomic_write_private_in_verified_dir(
            &deployment_root_path(&h.base.join("data")),
            format!("{{\"{secret}\": ").as_bytes(),
        )
        .expect("write corrupt root");
        let err = {
            let guard = h.state.inner.lock().expect("lock");
            PinnedDeploymentRoot::load(&guard)
                .err()
                .expect("corrupt root must fail")
        };
        assert!(
            err.contains("at line ") && err.contains(", column "),
            "{err}"
        );
        assert!(!err.contains(secret), "{err}");

        let successor = SigningKeypair::generate().expect("successor");
        let dual_root = sign_metadata(
            RootMetadata {
                root_kind: TufRootKind::Deployment,
                version: 2,
                expires: h
                    .now
                    .checked_add(SignedDuration::from_secs(3_600))
                    .expect("exp"),
                keys: BTreeMap::from([
                    (
                        h.root_key.key_id().to_owned(),
                        TrustedKeyInfo::new(h.root_key.key_id(), h.root_key.public_key_b64(), &[]),
                    ),
                    (
                        h.fleet_key.key_id().to_owned(),
                        TrustedKeyInfo::new(
                            h.fleet_key.key_id(),
                            h.fleet_key.public_key_b64(),
                            &[],
                        ),
                    ),
                    (
                        successor.key_id().to_owned(),
                        TrustedKeyInfo::new(successor.key_id(), successor.public_key_b64(), &[]),
                    ),
                ]),
                roles: BTreeMap::from([
                    (
                        TufRole::Root,
                        RootKeyRole {
                            key_ids: vec![h.root_key.key_id().to_owned()],
                            threshold: 1,
                        },
                    ),
                    (
                        TufRole::Fleet,
                        RootKeyRole {
                            key_ids: vec![
                                h.fleet_key.key_id().to_owned(),
                                successor.key_id().to_owned(),
                            ],
                            threshold: 1,
                        },
                    ),
                ]),
                consistent_snapshot: None,
            },
            &[&h.root_key],
        )
        .expect("sign dual root");
        h.pin_fp(&root_fingerprint(&dual_root.signed).expect("dual fp"));
        h.write_root(&dual_root);
        let wall_now = Timestamp::from_second(h.now.as_second()).expect("whole second");
        let server_time = wall_now
            .checked_add(SignedDuration::from_secs(200))
            .expect("server_time within 300s skew");
        let statement = grdr_model::FleetKeyRotation::issue(
            &h.fleet_key,
            DEPLOYMENT,
            successor.key_id(),
            successor.public_key_b64(),
            wall_now
                .checked_sub(SignedDuration::from_secs(60))
                .expect("nb"),
            wall_now
                .checked_add(SignedDuration::from_secs(100))
                .expect("expires before server_time"),
        )
        .expect("issue rotation");
        let device_id = h.state.inner.lock().expect("lock").device_id.clone();
        let resp = DeviceCheckinResponse {
            device: Device {
                id: device_id,
                hostname: "host-test".to_owned(),
                os: std::env::consts::OS.to_owned(),
                arch: std::env::consts::ARCH.to_owned(),
                install_profile: InstallProfile::User,
                daemon_version: "0.1.0".to_owned(),
                online: true,
                hook_effective: true,
                agents: Vec::new(),
                mcp_servers: Vec::new(),
                artifacts: Vec::new(),
                user_id: None,
                user_display: None,
                last_seen: server_time,
                public_key: None,
                last_refusal: None,
            },
            packs: Vec::new(),
            grants: Vec::new(),
            kill_switch: KillSwitchState::Inactive,
            server_time,
            trusted_keys: Vec::new(),
            tls_pins: Vec::new(),
            enrolment: None,
            org_intel_packs: Vec::new(),
            fleet_key_rotation: Some(statement),
        };
        let bytes = serde_json::to_vec(&checkin_reply_to_proto(&resp)).expect("encode");
        let sig = sign_checkin_reply(&h.response_key, &bytes);
        let mut guard = h.state.inner.lock().expect("lock");
        let pinned = guard.trusted_keys.clone();
        crate::uplink::apply_verified_checkin(
            &mut guard,
            &bytes,
            &pinned,
            &sig,
            &h.cert_b64,
            wall_now,
        )
        .expect("reply applies while rotation expired at server_time is dropped");
        assert!(
            !guard
                .trusted_keys
                .iter()
                .any(|key| key.key_id == successor.key_id()),
            "rotation expired against server_time inside skew window must not be pinned"
        );
    }
}
