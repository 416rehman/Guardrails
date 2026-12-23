// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Cryptographically verified device check-in state sync: the certificate chain and signature are
//! checked against the pinned fleet keys before the reply is parsed, then the device id, the
//! freshness window and a server time that never moves back, then floor recompilation. No
//! USERNAME leaves the device (P8). A device with no pinned key refuses every reply.

use grdr_model::{
    CheckinRefusal, DeviceCheckinRequest, DeviceCheckinResponse, KeyPurpose, SignatureStatus,
    SigningKeypairExt as _, TrustedKeyInfo, verify_grant, verify_pack,
};
use grdr_wire::checkin_reply::open_checkin_reply;
use grdr_wire::fleet_response::ResponseKeyCertificate;
use grdr_wire::limits::embedded_limits;
pub(crate) use grdr_wire::messages::CheckinIntent;
use grdr_wire::messages::UplinkCheckinCommand;
use jiff::Timestamp;

use crate::receipt_audit::now_wall_checked;
use crate::state::{DaemonData, DaemonState, UplinkState, now_wall};

#[path = "uplink_rejected.rs"]
mod rejected;
pub use rejected::CheckinRejected;

const MAX_CHECKIN_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Uplink codes for a reply that failed verification or carried an invalid certificate.
const WORKER_REFUSAL_CODES: [&str; 3] =
    ["GRDR-UPLINK-0006", "GRDR-UPLINK-0007", "GRDR-UPLINK-0018"];

pub fn build_checkin_payload(state: &DaemonState) -> Result<Vec<u8>, String> {
    build_checkin_payload_for(state, CheckinIntent::Routine)
}

pub(crate) fn build_checkin_payload_for(
    state: &DaemonState,
    intent: CheckinIntent,
) -> Result<Vec<u8>, String> {
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| "daemon state lock poisoned".to_string())?;
    let mut request = build_checkin_request(&guard);
    request.leaving = intent == CheckinIntent::Leave;
    let now = now_wall_checked().map_err(|err| err.to_string())?;
    crate::inventory::shape_checkin_inventory(
        &mut request,
        &mut guard.inventory,
        intent,
        now.as_second(),
    );
    serde_json::to_vec(&UplinkCheckinCommand { intent, request }).map_err(|e| e.to_string())
}

pub fn apply_checkin_reply(
    state: &DaemonState,
    server_url: &str,
    response_json: &[u8],
    signature_b64: &str,
    response_cert_b64: &str,
) -> Result<(), String> {
    apply_checkin_reply_coded(
        state,
        server_url,
        response_json,
        signature_b64,
        response_cert_b64,
    )
    .map_err(|rejected| rejected.reason)
}

/// [`apply_checkin_reply`] with the registered code of a refusal and whether a retry can fix it.
pub(crate) fn apply_checkin_reply_coded(
    state: &DaemonState,
    server_url: &str,
    response_json: &[u8],
    signature_b64: &str,
    response_cert_b64: &str,
) -> Result<(), CheckinRejected> {
    let order = state.bundle_order();
    let now = now_wall_checked().map_err(CheckinRejected::local)?;
    let record_err = crate::enrol_files::current_record(state).err();
    let outcome = {
        let mut guard = state
            .inner
            .lock()
            .map_err(|_| CheckinRejected::local("daemon state lock poisoned"))?;
        let pinned = guard.trusted_keys.clone();
        let backup = crate::state::RuleStateBackup::capture(&guard);
        let res = match record_err {
            Some(reason) => Err(CheckinRejected::enrolment_record(reason)),
            None => apply_verified_checkin(
                &mut guard,
                response_json,
                &pinned,
                signature_b64,
                response_cert_b64,
                now,
            ),
        };
        match res {
            Ok(()) => {
                if let Err(err) = state.prepare_engine_bundle_from_data(&mut guard) {
                    backup.restore(&mut guard);
                    guard.uplink = UplinkState::Degraded {
                        reason: err.clone(),
                    };
                    Err(CheckinRejected::local(err))
                } else {
                    guard.last_refusal = None;
                    guard.uplink = UplinkState::Connected {
                        server_url: server_url.to_string(),
                    };
                    Ok(())
                }
            }
            Err(rejected) => {
                guard.last_refusal = Some(CheckinRefusal {
                    code: rejected.code.to_owned(),
                    refused_at: now,
                });
                guard.uplink = UplinkState::Degraded {
                    reason: rejected.reason.clone(),
                };
                Err(rejected)
            }
        }
    };
    outcome?;
    store_published_server_pins(state);
    state
        .push_checkin_bundle_in_order(&order)
        .map_err(CheckinRejected::push_error)
}

/// Keeps the server certificate pins of the reply for the next uplink start, which follows the
/// change on the next supervision tick.
fn store_published_server_pins(state: &DaemonState) {
    let (state_dir, dir_trust, basis, published) = {
        let Ok(mut guard) = state.inner.lock() else {
            return;
        };
        let published = guard.server_pins.published.take();
        (
            guard.state_dir.clone(),
            guard.dir_trust,
            guard.server_pins.basis.clone(),
            published,
        )
    };
    let (Some(basis), Some(pins)) = (basis, published) else {
        return;
    };
    if let Err(err) = crate::server_pins::store_published_pins(&state_dir, dir_trust, &basis, &pins)
    {
        tracing::warn!(error = %err, "could not keep the server certificate pins of the reply");
    }
}

/// Record a refusal that the uplink worker made before it ever handed over a reply, by the
/// registered code the worker reported. Failures that are not refusals, such as an unreachable
/// server, are left alone. Only the code is stored: the worker's text carries server-supplied
/// values.
pub fn record_worker_refusal(state: &DaemonState, error_code: &str) {
    let Some(code) = WORKER_REFUSAL_CODES
        .iter()
        .copied()
        .find(|code| *code == error_code)
    else {
        return;
    };
    let (Ok(now), Ok(mut guard)) = (now_wall_checked(), state.inner.lock()) else {
        return;
    };
    guard.last_refusal = Some(CheckinRefusal {
        code: code.to_owned(),
        refused_at: now,
    });
    guard.uplink = UplinkState::Degraded {
        reason: format!("{code}: uplink refused the check-in reply"),
    };
}

#[must_use]
pub fn build_checkin_request(data: &DaemonData) -> DeviceCheckinRequest {
    DeviceCheckinRequest {
        device_id: Some(data.device_id.clone()),
        hostname: data.hostname.clone(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        install_profile: data.install_profile,
        daemon_version: crate::state_health::DAEMON_VERSION.to_owned(),
        hook_effective: true,
        agents: data.discovery.agents.clone(),
        mcp_servers: data.discovery.mcp_servers.clone(),
        artifacts: data.discovery.artifacts.clone(),
        // P8 privacy invariant: never read or transmit USERNAME/USER OS account names.
        user_id: None,
        user_display: None,
        device_public_key: Some(
            data.signing_key
                .public_info_for(&KeyPurpose::DEVICE_REPORTED),
        ),
        last_refusal: data.last_refusal.clone(),
        server_tls: data.server_pins.report.clone(),
        leaving: false,
        inventory_delta: None,
        containment_acks: crate::containment::unconfirmed_acks(data, now_wall()),
    }
}

pub fn apply_verified_checkin(
    data: &mut DaemonData,
    raw_response_json: &[u8],
    pinned_keys: &[TrustedKeyInfo],
    signature_b64: &str,
    response_cert_b64: &str,
    now: Timestamp,
) -> Result<(), CheckinRejected> {
    let max_bytes = embedded_limits().map_or(MAX_CHECKIN_RESPONSE_BYTES, |l| {
        l.max_frame_bytes.min(MAX_CHECKIN_RESPONSE_BYTES)
    });
    if raw_response_json.is_empty() || raw_response_json.len() > max_bytes {
        return Err(CheckinRejected::local(
            "check-in response payload empty or exceeds size limit",
        ));
    }
    if response_cert_b64.trim().is_empty() {
        return Err(CheckinRejected::local(
            "refusing check-in reply without a response key certificate",
        ));
    }
    let response_cert = ResponseKeyCertificate::from_header_b64(response_cert_b64)
        .map_err(|e| CheckinRejected::wire(&e))?;
    crate::fleet_root::verify_fleet_key_for_data(data, pinned_keys, &response_cert, now)
        .map_err(CheckinRejected::fleet_root)?;
    let resp = open_checkin_reply(
        pinned_keys,
        raw_response_json,
        signature_b64,
        &response_cert,
    )
    .map_err(|e| CheckinRejected::wire(&e))?;
    if resp.server_time > now {
        crate::fleet_root::verify_fleet_key_for_data(
            data,
            pinned_keys,
            &response_cert,
            resp.server_time,
        )
        .map_err(CheckinRejected::fleet_root)?;
    }
    let fleet_key_purposes = pinned_keys
        .iter()
        .find(|key| {
            key.key_id == response_cert.fleet_key_id && key.allows(KeyPurpose::CheckinReply)
        })
        .map(|key| key.purposes.clone())
        .unwrap_or_default();
    apply_validated_checkin_response(data, resp, pinned_keys, &fleet_key_purposes, now)
}

/// The keys after a verified reply. The keys the operator pinned stay as they are: a reply neither
/// changes nor removes them, and it grants no new key `CheckinReply` (rotating that key needs the
/// fleet key's own signature). A reply key gets the purposes it names, no more than a fleet key can
/// delegate and no more than the pinned fleet key that vouched for the reply holds itself.
fn adopted_keys(
    operator_pinned: &[TrustedKeyInfo],
    reply: Vec<TrustedKeyInfo>,
    fleet_key_purposes: &[KeyPurpose],
) -> Vec<TrustedKeyInfo> {
    let mut keys: Vec<TrustedKeyInfo> = reply
        .into_iter()
        .filter(|key| !operator_pinned.iter().any(|held| held.key_id == key.key_id))
        .map(|mut key| {
            key.purposes.retain(|purpose| {
                *purpose != KeyPurpose::CheckinReply
                    && purpose.is_fleet_delegable()
                    && fleet_key_purposes.contains(purpose)
            });
            key
        })
        .filter(|key| !key.purposes.is_empty())
        .collect();
    keys.extend_from_slice(operator_pinned);
    keys
}

/// The refusal of a signed artefact of a reply. When its signer is known but not trusted for
/// `purpose`, the code and the text name the purpose.
fn signature_refusal(
    keys: &[TrustedKeyInfo],
    reply_keys: &[TrustedKeyInfo],
    signer: Option<&str>,
    purpose: KeyPurpose,
    what: &str,
    key_id_max_chars: usize,
) -> CheckinRejected {
    let untrusted_signer = signer.filter(|id| {
        keys.iter().chain(reply_keys).any(|key| key.key_id == *id)
            && !keys
                .iter()
                .any(|key| key.key_id == *id && key.allows(purpose))
    });
    match untrusted_signer {
        Some(id) => CheckinRejected::key_purpose(id, purpose, what, key_id_max_chars),
        None => CheckinRejected::local(format!(
            "check-in {what} failed Ed25519 signature verification"
        )),
    }
}

fn apply_validated_checkin_response(
    data: &mut DaemonData,
    resp: DeviceCheckinResponse,
    pinned_keys: &[TrustedKeyInfo],
    fleet_key_purposes: &[KeyPurpose],
    now: Timestamp,
) -> Result<(), CheckinRejected> {
    if resp.device.id != data.device_id {
        return Err(CheckinRejected::local(
            "check-in response device_id mismatch",
        ));
    }
    let server_s = resp.server_time.as_second();
    if let Some(prev_s) = data.last_checkin_server_s
        && server_s < prev_s
    {
        return Err(CheckinRejected::local(
            "check-in server_time regressed below prior verified response",
        ));
    }
    let limits = embedded_limits()
        .map_err(|e| CheckinRejected::local(format!("check-in limits unavailable: {e}")))?;
    let max_skew_s = limits.checkin_reply_max_skew_s;
    let key_id_max_chars = usize::try_from(limits.checkin_key_id_max_chars).unwrap_or(0);
    if server_s.abs_diff(now.as_second()) > max_skew_s {
        return Err(CheckinRejected::local(format!(
            "check-in server_time outside {max_skew_s}s freshness window"
        )));
    }

    let adopted = (!resp.trusted_keys.is_empty()).then(|| {
        let mut pins = data.operator_pinned_keys.clone();
        pins.extend_from_slice(&data.fleet_pinned_keys);
        adopted_keys(&pins, resp.trusted_keys.clone(), fleet_key_purposes)
    });
    let verification_keys: &[TrustedKeyInfo] = adopted.as_deref().unwrap_or(pinned_keys);
    for pack in &resp.packs {
        if verify_pack(pack, verification_keys) != SignatureStatus::Verified {
            return Err(signature_refusal(
                verification_keys,
                &resp.trusted_keys,
                pack.key_id.as_deref(),
                KeyPurpose::PolicyBundle,
                &format!("policy pack `{}`", pack.id),
                key_id_max_chars,
            ));
        }
    }
    let retained_local_grants = data
        .grants
        .iter()
        .filter(|grant| {
            data.local_grant_owners.contains_key(&grant.grant_id)
                || grant
                    .grant_id
                    .starts_with(grdr_model::Grant::LOCAL_APPROVAL_PREFIX)
        })
        .count();
    if resp.grants.len() > crate::grant_ops::MAX_ACTIVE_GRANTS.saturating_sub(retained_local_grants)
    {
        return Err(CheckinRejected::local(
            "check-in exceeds the active grant limit",
        ));
    }
    let mut grant_ids = std::collections::BTreeSet::new();
    for grant in &resp.grants {
        if verify_grant(grant, verification_keys) != SignatureStatus::Verified {
            return Err(signature_refusal(
                verification_keys,
                &resp.trusted_keys,
                grant.key_id.as_deref(),
                KeyPurpose::Grant,
                &format!("grant `{}`", grant.grant_id),
                key_id_max_chars,
            ));
        }
        if !crate::grant_ops::server_grant_admissible(data, grant) {
            return Err(CheckinRejected::local(
                "check-in grant is invalid for this device",
            ));
        }
        if !grant_ids.insert(&grant.grant_id) {
            return Err(CheckinRejected::local("duplicate grant in check-in"));
        }
        if data.revoked_grant_ids.iter().any(|r| r == &grant.grant_id) {
            return Err(CheckinRejected::local(format!(
                "check-in grant `{}` replays locally revoked grant",
                grant.grant_id
            )));
        }
        if data.local_grant_owners.contains_key(&grant.grant_id) {
            return Err(CheckinRejected::local(
                "check-in grant conflicts with a local approval",
            ));
        }
    }

    data.last_checkin_server_s = Some(server_s);
    data.inventory.note_server_copy(&resp.device);
    data.server_pins.published = Some(resp.tls_pins);
    let admitted = resp
        .enrolment
        .as_ref()
        .is_some_and(|terms| terms.admission == grdr_model::enrolment::DeviceAdmission::Admitted);
    if let Some(terms) = resp.enrolment.clone() {
        let held_org = data
            .server_enrolment
            .org_id()
            .or(data.enrolled_org_id.as_deref());
        if held_org.is_some_and(|held| held != terms.org_id) {
            data.org_intel_watermarks.clear();
        }
        data.server_enrolment.observe(terms);
    }
    data.org_intel_packs = if admitted {
        resp.org_intel_packs
    } else {
        Vec::new()
    };
    if let Some(adopted) = adopted {
        data.trusted_keys = adopted;
    }
    if !resp.packs.is_empty() {
        let previous_packs = std::mem::replace(&mut data.packs, resp.packs);
        crate::approval_mutations::invalidate_approvals_for_rule_changes(
            data,
            &previous_packs,
            now,
        );
    }
    data.grants.retain(|grant| {
        data.local_grant_owners.contains_key(&grant.grant_id)
            || grant
                .grant_id
                .starts_with(grdr_model::Grant::LOCAL_APPROVAL_PREFIX)
    });
    data.grants.extend(resp.grants);
    if crate::containment::apply_server_records(data, resp.containments, now) {
        crate::approval_ops::invalidate_kill_switch_approvals(data);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::DaemonState;
    use grdr_crypto::SigningKeypair;
    use grdr_model::enrolment::DeviceAdmission;
    use grdr_model::{
        ContainmentDeviceAck, ContainmentOrigin, ContainmentRecord, ContainmentState, Device,
        Grant, InstallProfile, KillScope, PolicyPack, holds_equal,
    };
    use grdr_wire::checkin_reply::{checkin_reply_to_proto, sign_checkin_reply};

    const NOW_S: i64 = 1_760_000_000;

    fn key(id: &str, purposes: &[KeyPurpose]) -> TrustedKeyInfo {
        TrustedKeyInfo::new(id, format!("{id}-material"), purposes)
    }

    fn purposes_of(keys: &[TrustedKeyInfo], id: &str) -> Vec<KeyPurpose> {
        keys.iter()
            .filter(|key| key.key_id == id)
            .flat_map(|key| key.purposes.clone())
            .collect()
    }

    #[test]
    fn a_reply_delegates_only_what_a_fleet_key_can_and_the_pinned_fleet_key_holds() {
        let everything = [
            KeyPurpose::PolicyBundle,
            KeyPurpose::Grant,
            KeyPurpose::Receipt,
            KeyPurpose::OrgIntel,
            KeyPurpose::Envelope,
            KeyPurpose::Evidence,
            KeyPurpose::ModelPack,
            KeyPurpose::KernelObject,
        ];
        let fleet = [
            KeyPurpose::CheckinReply,
            KeyPurpose::Grant,
            KeyPurpose::PolicyBundle,
            KeyPurpose::Envelope,
        ];
        let adopted = adopted_keys(&[], vec![key("signer", &everything)], &fleet);
        assert_eq!(
            purposes_of(&adopted, "signer"),
            [KeyPurpose::PolicyBundle, KeyPurpose::Grant],
            "the ceiling is the delegable purposes the pinned fleet key holds"
        );

        let kernel_only = adopted_keys(
            &[],
            vec![key("release", &[KeyPurpose::KernelObject])],
            &KeyPurpose::ALL,
        );
        assert!(kernel_only.is_empty(), "no purpose left, no key");

        let local_only = adopted_keys(
            &[],
            vec![key(
                "local",
                &[
                    KeyPurpose::Envelope,
                    KeyPurpose::Evidence,
                    KeyPurpose::ModelPack,
                ],
            )],
            &KeyPurpose::ALL,
        );
        assert!(local_only.is_empty(), "a reply never grants local purposes");
    }

    #[test]
    fn the_keys_the_operator_pins_now_survive_a_reply_and_no_other_key_does() {
        let pinned = key("org-intel-key", &[KeyPurpose::OrgIntel]);
        let release = key("release", &[KeyPurpose::KernelObject]);
        let adopted = adopted_keys(
            &[pinned.clone(), release.clone()],
            vec![
                key("org-intel-key", &[KeyPurpose::Evidence]),
                key("release", &[KeyPurpose::Grant]),
                key("new-signer", &[KeyPurpose::Grant, KeyPurpose::CheckinReply]),
            ],
            &KeyPurpose::fleet_delegable(),
        );
        for held in [&pinned, &release] {
            assert!(
                adopted.contains(held),
                "{} was changed or dropped",
                held.key_id
            );
        }
        assert_eq!(
            purposes_of(&adopted, "new-signer"),
            [KeyPurpose::Grant],
            "a reply grants no new key the check-in purpose"
        );
        assert_eq!(adopted.len(), 3);

        let revoked = key("fleet-old", &[KeyPurpose::CheckinReply]);
        let after_unpinning = adopted_keys(&[release], Vec::new(), &KeyPurpose::fleet_delegable());
        assert!(!after_unpinning.contains(&revoked));
        assert_eq!(after_unpinning.len(), 1, "only the current pins remain");
    }

    #[test]
    fn a_long_signer_id_is_cut_in_the_refusal_text() {
        let cap = usize::try_from(embedded_limits().expect("limits").checkin_key_id_max_chars)
            .expect("cap fits");
        let refused = CheckinRejected::key_purpose(
            &"k".repeat(cap.saturating_mul(8)),
            KeyPurpose::Grant,
            "grant `g`",
            cap,
        );
        assert!(refused.reason.contains(&format!("`{}`", "k".repeat(cap))));
        assert!(!refused.reason.contains(&"k".repeat(cap.saturating_add(1))));
    }

    struct Chain {
        fleet: SigningKeypair,
        response: SigningKeypair,
        cert_b64: String,
    }

    impl Chain {
        fn new(at: Timestamp) -> Self {
            let fleet = SigningKeypair::generate().expect("fleet key");
            let response = SigningKeypair::generate().expect("response key");
            let cert = ResponseKeyCertificate::issue(
                &fleet,
                "dep-test",
                "dep-test",
                &response,
                at.as_second().saturating_sub(3_600),
                at.as_second().saturating_add(3_600),
            )
            .expect("certificate");
            Self {
                fleet,
                response,
                cert_b64: cert.to_header_b64().expect("certificate header"),
            }
        }

        fn pinned(&self) -> Vec<TrustedKeyInfo> {
            vec![self.fleet.public_info()]
        }

        fn sign(&self, bytes: &[u8]) -> String {
            sign_checkin_reply(&self.response, bytes)
        }
    }

    fn private_state(label: &str) -> (DaemonState, std::path::PathBuf) {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            ".grdr-uplink-{label}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let state =
            DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User)
                .expect("init daemon state");
        (state, base)
    }

    fn reply_for(data: &DaemonData, at: Timestamp) -> DeviceCheckinResponse {
        DeviceCheckinResponse {
            device: Device {
                id: data.device_id.clone(),
                hostname: data.hostname.clone(),
                os: "linux".to_string(),
                arch: "x86_64".to_string(),
                install_profile: InstallProfile::User,
                daemon_version: "0.1.0".to_string(),
                online: true,
                hook_effective: true,
                agents: Vec::new(),
                mcp_servers: Vec::new(),
                artifacts: Vec::new(),
                user_id: None,
                user_display: None,
                last_seen: at,
                public_key: None,
                last_refusal: None,
            },
            packs: Vec::new(),
            grants: Vec::new(),
            containments: Vec::new(),
            server_time: at,
            trusted_keys: Vec::new(),
            tls_pins: Vec::new(),
            enrolment: None,
            org_intel_packs: Vec::new(),
        }
    }

    fn reply_json(resp: &DeviceCheckinResponse) -> Vec<u8> {
        serde_json::to_vec(&checkin_reply_to_proto(resp)).expect("encode check-in reply")
    }

    fn signed_pack(fleet: &SigningKeypair) -> PolicyPack {
        let mut pack = PolicyPack {
            id: "pack.fleet".to_owned(),
            name: "Fleet".to_owned(),
            description: "signed by the fleet key".to_owned(),
            version: "1.0.0".to_owned(),
            channel: "test".to_owned(),
            rules: Vec::new(),
            declared_reads: Default::default(),
            key_id: None,
            signature: None,
        };
        fleet.sign_pack(&mut pack).expect("sign pack");
        pack
    }

    fn signed_grant(fleet: &SigningKeypair, device_id: &str, at: Timestamp) -> Grant {
        let mut grant = Grant {
            grant_id: "grant-1".to_owned(),
            rule_id: "rule-1".to_owned(),
            session_id: "sess-1".to_owned(),
            device_id: device_id.to_owned(),
            action_class: grdr_model::ActionClass::Exec,
            target_pattern: "echo *".to_owned(),
            scope: grdr_model::GrantScope::OneHour,
            grade: grdr_model::ApprovalGrade::G2,
            granted_at: at,
            expires_at: at.checked_add(jiff::SignedDuration::from_secs(3_600)).ok(),
            remaining_uses: None,
            note: String::new(),
            key_id: None,
            signature: None,
        };
        fleet.sign_grant(&mut grant).expect("sign grant");
        grant
    }

    fn killed(at: Timestamp) -> Vec<ContainmentRecord> {
        vec![ContainmentRecord::kill(
            "cnt-org".to_owned(),
            ContainmentOrigin::Server,
            (KillScope::Organisation, "org-default".to_owned()),
            "containment drill".to_owned(),
            at,
        )]
    }

    #[test]
    fn checkin_rejects_unsigned_pack_or_grant_inside_signed_response() {
        let (state, base) = private_state("sig");
        let mut guard = state.inner.lock().expect("lock");
        let now = Timestamp::from_second(NOW_S).expect("ts");
        let chain = Chain::new(now);
        let trusted = chain.pinned();
        let mut resp = reply_for(&guard, now);
        resp.packs = vec![PolicyPack {
            id: "pack.tampered".to_owned(),
            name: "Tampered".to_owned(),
            description: "missing sig".to_owned(),
            version: "1.0.0".to_owned(),
            channel: "test".to_owned(),
            rules: Vec::new(),
            declared_reads: Default::default(),
            key_id: None,
            signature: None,
        }];
        let bytes = reply_json(&resp);
        let sig = chain.sign(&bytes);
        assert!(
            apply_verified_checkin(&mut guard, &bytes, &trusted, &sig, &chain.cert_b64, now)
                .is_err()
        );

        resp.packs = vec![signed_pack(&chain.fleet)];
        let ok_bytes = reply_json(&resp);
        let ok_sig = chain.sign(&ok_bytes);
        assert!(
            apply_verified_checkin(
                &mut guard,
                &ok_bytes,
                &trusted,
                &ok_sig,
                &chain.cert_b64,
                now
            )
            .is_ok()
        );
        drop(guard);
        let _ = std::fs::remove_dir_all(&base);
    }

    fn signed_reply_with_fleet_artefacts(
        guard: &DaemonData,
        chain: &Chain,
        now: Timestamp,
        with_grant: bool,
        carries_keys: bool,
    ) -> (Vec<u8>, String) {
        let mut resp = reply_for(guard, now);
        if carries_keys {
            resp.trusted_keys = vec![chain.fleet.public_info_for(&KeyPurpose::fleet_delegable())];
        }
        if with_grant {
            resp.grants = vec![signed_grant(&chain.fleet, &guard.device_id, now)];
        } else {
            resp.packs = vec![signed_pack(&chain.fleet)];
        }
        let bytes = reply_json(&resp);
        let sig = chain.sign(&bytes);
        (bytes, sig)
    }

    #[test]
    fn a_signed_checkin_admits_only_unambiguous_grants_for_its_device() {
        let (state, base) = private_state("grant-device");
        let mut data = state.inner.lock().expect("lock");
        let now = Timestamp::from_second(NOW_S).expect("ts");
        let chain = Chain::new(now);
        let trusted = chain.pinned();
        let local = signed_grant(&chain.fleet, &data.device_id, now);
        let foreign = signed_grant(&chain.fleet, "other-device", now);
        let wildcard = signed_grant(&chain.fleet, "*", now);
        let mut role_claim = local.clone();
        role_claim.note = "approver:admin".to_owned();
        chain.fleet.sign_grant(&mut role_claim).expect("sign grant");
        let mut invalid_scope = local.clone();
        invalid_scope.remaining_uses = Some(2);
        chain
            .fleet
            .sign_grant(&mut invalid_scope)
            .expect("sign grant");

        for grants in [
            vec![foreign],
            vec![wildcard],
            vec![role_claim],
            vec![invalid_scope],
            vec![local.clone(), local.clone()],
        ] {
            let mut reply = reply_for(&data, now);
            reply.grants = grants;
            let bytes = reply_json(&reply);
            let signature = chain.sign(&bytes);
            assert!(
                apply_verified_checkin(
                    &mut data,
                    &bytes,
                    &trusted,
                    &signature,
                    &chain.cert_b64,
                    now
                )
                .is_err()
            );
            assert!(data.grants.is_empty());
        }
        let (bytes, signature) = signed_reply_with_fleet_artefacts(&data, &chain, now, true, false);
        apply_verified_checkin(
            &mut data,
            &bytes,
            &trusted,
            &signature,
            &chain.cert_b64,
            now,
        )
        .expect("signed device grant");
        assert_eq!(data.grants, [local]);
        drop(data);
        drop(state);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_fleet_key_pinned_for_check_in_replies_alone_is_refused_with_the_purpose_it_lacks() {
        let (state, base) = private_state("narrow");
        let mut guard = state.inner.lock().expect("lock");
        let now = Timestamp::from_second(NOW_S).expect("ts");
        let chain = Chain::new(now);
        let narrow = [chain.fleet.public_info_for(&[KeyPurpose::CheckinReply])];
        guard.operator_pinned_keys = narrow.to_vec();
        let cases = [
            (false, false, "policy-bundle"),
            (true, false, "grant"),
            (false, true, "policy-bundle"),
            (true, true, "grant"),
        ];
        for (with_grant, carries_keys, missing) in cases {
            let (bytes, sig) =
                signed_reply_with_fleet_artefacts(&guard, &chain, now, with_grant, carries_keys);
            let refused =
                apply_verified_checkin(&mut guard, &bytes, &narrow, &sig, &chain.cert_b64, now)
                    .expect_err("a narrow pin refuses signed artefacts");
            assert_eq!(refused.code, "GRDR-DAEM-0009");
            assert!(
                refused.reason.starts_with("GRDR-DAEM-0009:"),
                "{}",
                refused.reason
            );
            assert!(
                refused
                    .reason
                    .contains(&format!("not trusted for {missing}")),
                "{}",
                refused.reason
            );
            assert!(
                refused
                    .reason
                    .contains(&format!("add {missing} to the purposes")),
                "the hint names the missing purpose: {}",
                refused.reason
            );
            assert!(
                !refused.reason.contains("receipt"),
                "and only that purpose: {}",
                refused.reason
            );
        }
        drop(guard);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_fleet_key_pinned_for_everything_it_signs_is_accepted() {
        let (state, base) = private_state("full");
        let mut guard = state.inner.lock().expect("lock");
        let now = Timestamp::from_second(NOW_S).expect("ts");
        let chain = Chain::new(now);
        let full = [chain.fleet.public_info_for(&KeyPurpose::fleet_delegable())];
        guard.trusted_keys = full.to_vec();
        guard.operator_pinned_keys = full.to_vec();
        for (with_grant, carries_keys) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let (bytes, sig) =
                signed_reply_with_fleet_artefacts(&guard, &chain, now, with_grant, carries_keys);
            apply_verified_checkin(&mut guard, &bytes, &full, &sig, &chain.cert_b64, now)
                .expect("a full pin accepts signed artefacts");
            assert_eq!(
                guard.trusted_keys, full,
                "the reply left the pinned key as it was"
            );
        }
        drop(guard);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn checkin_verifies_raw_bytes_device_id_and_freshness_and_omits_username() {
        let (state, base) = private_state("unit");
        let mut guard = state.inner.lock().expect("lock");
        let req = build_checkin_request(&guard);
        assert!(req.user_id.is_none());
        assert!(req.user_display.is_none());

        let now = Timestamp::from_second(NOW_S).expect("ts");
        let chain = Chain::new(now);
        let trusted = chain.pinned();
        let resp = reply_for(&guard, now);
        let bytes = reply_json(&resp);
        let sig = chain.sign(&bytes);
        let cert = &chain.cert_b64;
        assert!(apply_verified_checkin(&mut guard, &bytes, &[], &sig, cert, now).is_err());
        assert!(
            apply_verified_checkin(&mut guard, &bytes, &trusted, "bad-sig", cert, now).is_err()
        );
        assert!(apply_verified_checkin(&mut guard, &bytes, &trusted, &sig, "", now).is_err());

        let max_skew_s = i64::try_from(embedded_limits().expect("limits").checkin_reply_max_skew_s)
            .expect("skew fits");
        let stale_now = Timestamp::from_second(NOW_S.saturating_add(max_skew_s).saturating_add(1))
            .expect("stale ts");
        assert!(
            apply_verified_checkin(&mut guard, &bytes, &trusted, &sig, cert, stale_now).is_err()
        );
        let edge_now = Timestamp::from_second(NOW_S.saturating_add(max_skew_s)).expect("edge ts");
        assert!(apply_verified_checkin(&mut guard, &bytes, &trusted, &sig, cert, edge_now).is_ok());

        let older = Timestamp::from_second(NOW_S.saturating_sub(10)).expect("older ts");
        let old_bytes = reply_json(&reply_for(&guard, older));
        let old_sig = chain.sign(&old_bytes);
        assert!(
            apply_verified_checkin(&mut guard, &old_bytes, &trusted, &old_sig, cert, now).is_err()
        );
        drop(guard);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn unpinned_device_refuses_every_reply_and_applies_nothing() {
        let (state, base) = private_state("unpinned");
        let now = Timestamp::now();
        let chain = Chain::new(now);
        let (bytes, sig) = {
            let guard = state.inner.lock().expect("lock");
            assert!(guard.trusted_keys.is_empty());
            let mut resp = reply_for(&guard, now);
            resp.containments = killed(now);
            let bytes = reply_json(&resp);
            let sig = chain.sign(&bytes);
            (bytes, sig)
        };

        let err = apply_checkin_reply(
            &state,
            "https://fleet.example.test",
            &bytes,
            &sig,
            &chain.cert_b64,
        )
        .expect_err("a device with no pinned key refuses the reply");
        assert!(err.contains("GRDR-WIRE-0006"), "{err}");
        let guard = state.inner.lock().expect("lock");
        assert!(guard.containments.is_empty());
        assert!(
            matches!(&guard.uplink, UplinkState::Degraded { reason } if reason.contains("GRDR-WIRE-0006"))
        );
        drop(guard);
        let _ = std::fs::remove_dir_all(&base);
    }

    fn pinned_state(label: &str, chain: &Chain) -> (DaemonState, std::path::PathBuf) {
        let (state, base) = private_state(label);
        {
            let mut guard = state.inner.lock().expect("lock");
            guard.trusted_keys = chain.pinned();
            crate::pinned_keys::apply_pins(&mut guard, Vec::new());
        }
        (state, base)
    }

    fn full_reply(state: &DaemonState, chain: &Chain, at: Timestamp) -> DeviceCheckinResponse {
        let guard = state.inner.lock().expect("lock");
        let mut reply = reply_for(&guard, at);
        reply.packs = vec![signed_pack(&chain.fleet)];
        reply.grants = vec![signed_grant(&chain.fleet, &guard.device_id, at)];
        reply.containments = killed(at);
        reply.trusted_keys = chain.pinned();
        reply
    }

    #[test]
    fn the_server_pins_of_a_signed_reply_are_kept_for_the_uplink_and_a_rejected_reply_keeps_none() {
        let now = Timestamp::now();
        let chain = Chain::new(now);
        let (state, base) = pinned_state("server-pins", &chain);
        let server = "https://fleet.example.test";
        let link =
            crate::enrolment_record::FleetLink::Enrolled(crate::enrolment_record::EnrolledLink {
                server_url: server.to_owned(),
                server_org_id: None,
                trust: grdr_model::enrolment::FleetTrust {
                    spki_pins: vec!["a".repeat(64)],
                    ..Default::default()
                },
                deployment_root_fingerprint: None,
                joined_at: None,
            });
        let state_dir = state.inner.lock().expect("lock").state_dir.clone();
        let (_, pin_state) = crate::server_pins::with_published_pins(&state_dir, link.clone(), &[]);
        state.inner.lock().expect("lock").server_pins = pin_state;
        let pins = vec!["a".repeat(64), "b".repeat(64)];
        let mut reply = full_reply(&state, &chain, now);
        reply.tls_pins = pins.clone();
        let bytes = reply_json(&reply);

        assert!(
            apply_checkin_reply(&state, server, &bytes, "AAAA", &chain.cert_b64).is_err(),
            "a reply with a bad signature is refused"
        );
        assert!(
            !state_dir
                .join(crate::server_pins::SERVER_PINS_FILE)
                .exists()
        );

        apply_checkin_reply(&state, server, &bytes, &chain.sign(&bytes), &chain.cert_b64)
            .expect("signed reply accepted");
        match crate::server_pins::with_published_pins(&state_dir, link, &[]).0 {
            crate::enrolment_record::FleetLink::Enrolled(fleet) => {
                assert_eq!(fleet.trust.spki_pins, pins);
            }
            other => panic!("expected an enrolled link, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(base);
    }

    fn accept(state: &DaemonState, chain: &Chain, reply: &DeviceCheckinResponse) {
        let bytes = reply_json(reply);
        let sig = chain.sign(&bytes);
        apply_checkin_reply(
            state,
            "https://fleet.example.test",
            &bytes,
            &sig,
            &chain.cert_b64,
        )
        .expect("reply certified back to the pinned key is accepted");
    }

    #[test]
    fn the_device_confirms_each_record_until_the_server_lists_its_confirmation() {
        let now = Timestamp::now();
        let chain = Chain::new(now);
        let (state, base) = pinned_state("ack", &chain);
        let mut reply = full_reply(&state, &chain, now);
        accept(&state, &chain, &reply);

        let device_id = {
            let guard = state.inner.lock().expect("lock");
            let acks = build_checkin_request(&guard).containment_acks;
            assert_eq!(acks.len(), 1);
            assert_eq!(acks[0].record_id, "cnt-org");
            guard.device_id.clone()
        };

        if let Some(record) = reply.containments.first_mut() {
            record.device_acks.push(ContainmentDeviceAck {
                device_id,
                enforced_at: now,
            });
        }
        accept(&state, &chain, &reply);
        let guard = state.inner.lock().expect("lock");
        assert!(build_checkin_request(&guard).containment_acks.is_empty());
        drop(guard);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn a_reply_replaces_the_fleet_records_and_keeps_the_local_freeze() {
        let now = Timestamp::now();
        let chain = Chain::new(now);
        let (state, base) = pinned_state("local", &chain);
        let mut reply = full_reply(&state, &chain, now);
        {
            let mut guard = state.inner.lock().expect("lock");
            let device_id = guard.device_id.clone();
            crate::grant_ops::apply_local_containment(&mut guard, true, "owner freeze", now)
                .expect("local freeze");
            assert!(
                guard
                    .containments
                    .iter()
                    .any(|record| record.target_id == device_id)
            );
        }
        accept(&state, &chain, &reply);
        reply.containments = Vec::new();
        accept(&state, &chain, &reply);

        let guard = state.inner.lock().expect("lock");
        assert_eq!(guard.containments.len(), 1);
        assert_eq!(guard.containments[0].origin, ContainmentOrigin::Local);
        drop(guard);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn signed_reply_is_applied_and_state_matches_the_reply() {
        let now = Timestamp::now();
        let chain = Chain::new(now);
        let (state, base) = pinned_state("accept", &chain);
        let mut reply = full_reply(&state, &chain, now);
        let terms = grdr_model::DeviceEnrolment {
            org_id: "org_b".into(),
            admission: grdr_model::enrolment::DeviceAdmission::Pending,
            readers: vec!["Security team".into()],
            locked_rules: Vec::new(),
        };
        reply.enrolment = Some(terms.clone());
        let bytes = reply_json(&reply);
        let sig = chain.sign(&bytes);

        apply_checkin_reply(
            &state,
            "https://fleet.example.test",
            &bytes,
            &sig,
            &chain.cert_b64,
        )
        .expect("reply certified back to the pinned key is accepted");

        let guard = state.inner.lock().expect("lock");
        assert_eq!(guard.packs, reply.packs);
        assert_eq!(guard.grants, reply.grants);
        assert!(holds_equal(&guard.containments, &reply.containments));
        assert!(
            guard
                .containments
                .iter()
                .all(|record| matches!(record.state, ContainmentState::InForce { .. }))
        );
        assert_eq!(guard.trusted_keys, reply.trusted_keys);
        assert!(matches!(guard.uplink, UplinkState::Connected { .. }));
        assert_eq!(
            guard.server_enrolment,
            crate::types::ServerEnrolment::Unapplied(terms),
            "the signed terms wait for the service to write them into the record"
        );
        let persisted = guard
            .local_store
            .load_snapshot()
            .expect("snapshot")
            .expect("snapshot exists");
        assert_eq!(persisted.last_checkin_server_s, Some(now.as_second()));
        drop(guard);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn server_time_persisted_in_the_snapshot_blocks_a_replay_after_restart() {
        let now = Timestamp::now();
        let chain = Chain::new(now);
        let (state, base) = pinned_state("restart", &chain);
        let bytes = reply_json(&full_reply(&state, &chain, now));
        apply_checkin_reply(
            &state,
            "https://fleet.example.test",
            &bytes,
            &chain.sign(&bytes),
            &chain.cert_b64,
        )
        .expect("first reply accepted");
        drop(state);

        let reopened =
            DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User)
                .expect("reopen daemon state");
        crate::pinned_keys::apply_pins(&mut reopened.inner.lock().expect("lock"), Vec::new());
        assert_eq!(
            reopened.inner.lock().expect("lock").last_checkin_server_s,
            Some(now.as_second())
        );
        let earlier = Timestamp::from_second(now.as_second().saturating_sub(5)).expect("earlier");
        let replayed = reply_json(&full_reply(&reopened, &chain, earlier));
        let err = apply_checkin_reply(
            &reopened,
            "https://fleet.example.test",
            &replayed,
            &chain.sign(&replayed),
            &chain.cert_b64,
        )
        .expect_err("an older reply is refused after a restart");
        assert!(err.contains("regressed"), "{err}");
        drop(reopened);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn tampered_or_unpinned_reply_is_refused_with_a_coded_status_and_reported_next() {
        let now = Timestamp::now();
        let chain = Chain::new(now);
        let stranger = Chain::new(now);
        let (state, base) = pinned_state("refuse", &chain);
        let bytes = reply_json(&full_reply(&state, &chain, now));
        let sig = chain.sign(&bytes);
        let mut tampered = bytes.clone();
        let last = tampered.last_mut().expect("non-empty reply");
        *last ^= 1;
        let stranger_sig = stranger.sign(&bytes);

        for (label, body, signature, cert) in [
            ("one changed byte", &tampered, &sig, &chain.cert_b64),
            (
                "unpinned fleet key",
                &bytes,
                &stranger_sig,
                &stranger.cert_b64,
            ),
        ] {
            let err =
                apply_checkin_reply(&state, "https://fleet.example.test", body, signature, cert)
                    .expect_err(label);
            assert!(err.contains("GRDR-WIRE-0006"), "{label}: {err}");
            let guard = state.inner.lock().expect("lock");
            assert!(
                matches!(&guard.uplink, UplinkState::Degraded { reason } if reason.contains("GRDR-WIRE-0006")),
                "{label}: refusal must be recorded in daemon status"
            );
            assert!(guard.packs.is_empty() && guard.grants.is_empty(), "{label}");
            assert!(guard.containments.is_empty(), "{label}");
            let reported = build_checkin_request(&guard).last_refusal;
            assert_eq!(
                reported.as_ref().map(|r| r.code.as_str()),
                Some("GRDR-WIRE-0006"),
                "{label}: the next check-in carries the refusal"
            );
        }

        apply_checkin_reply(
            &state,
            "https://fleet.example.test",
            &bytes,
            &sig,
            &chain.cert_b64,
        )
        .expect("a good reply is accepted afterwards");
        assert_eq!(
            build_checkin_request(&state.inner.lock().expect("lock")).last_refusal,
            None
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn worker_refusals_are_recorded_by_code_and_other_failures_are_not() {
        let (state, base) = private_state("worker");
        // A tokenless 404 (the server does not know the device yet) reaches the daemon as a
        // transport failure, and a 401 as a clock or credential problem: neither is a refusal.
        for code in [
            "GRDR-UPLINK-0013",
            "GRDR-UPLINK-0017",
            "",
            "GRDR-UPLINK-0006 ",
        ] {
            record_worker_refusal(&state, code);
            assert_eq!(
                build_checkin_request(&state.inner.lock().expect("lock")).last_refusal,
                None,
                "{code:?}"
            );
        }
        record_worker_refusal(&state, "GRDR-UPLINK-0006");
        let guard = state.inner.lock().expect("lock");
        assert_eq!(
            build_checkin_request(&guard).last_refusal.map(|r| r.code),
            Some("GRDR-UPLINK-0006".to_owned())
        );
        assert!(
            matches!(&guard.uplink, UplinkState::Degraded { reason } if reason.starts_with("GRDR-UPLINK-0006"))
        );
        drop(guard);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn apply_checkin_reply_reads_the_clock_after_waiting_for_bundle_order() {
        let (state, base) = private_state("clock-order");
        let now = Timestamp::now();
        let chain = Chain::new(now);
        let (bytes, sig) = {
            let guard = state.inner.lock().expect("lock");
            let resp = reply_for(&guard, now);
            let bytes = reply_json(&resp);
            let sig = chain.sign(&bytes);
            (bytes, sig)
        };

        let order = state.bundle_order();
        let worker = {
            let state = state.clone();
            let cert = chain.cert_b64.clone();
            std::thread::spawn(move || {
                apply_checkin_reply(&state, "https://fleet.example.test", &bytes, &sig, &cert)
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(80));
        let released_at = now_wall_checked().expect("clock");
        drop(order);

        assert!(worker.join().expect("worker").is_err());
        let refused_at = state
            .inner
            .lock()
            .expect("lock")
            .last_refusal
            .as_ref()
            .expect("refusal recorded")
            .refused_at;
        assert!(
            refused_at >= released_at,
            "refused_at {refused_at} must be read after bundle_order released at {released_at}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_verified_reply_records_the_inventory_the_server_holds() {
        use grdr_model::{
            AssuranceLevel, AssuranceRecord, ControlStrength, DiscoveredAgent, OnFailure,
            TamperGrade, Visibility,
        };

        let (state, base) = private_state("inventory-echo");
        let mut data = state.inner.lock().expect("lock");
        let now = Timestamp::from_second(NOW_S).expect("ts");
        let chain = Chain::new(now);
        let mut reply = reply_for(&data, now);
        reply.device.agents = vec![DiscoveredAgent {
            id: "agent-held".to_owned(),
            name: "Held".to_owned(),
            kind: "held".to_owned(),
            config_path: "~/.held".to_owned(),
            hook_installed: false,
            mcp_count: 0,
            assurance: AssuranceRecord {
                visibility: Visibility::Observed,
                control: ControlStrength::None,
                on_failure: OnFailure::Open,
                tamper: TamperGrade::User,
            },
            assurance_level: AssuranceLevel::Al1Observed,
            sponsor: None,
            detected_at: now,
        }];
        let bytes = reply_json(&reply);
        let sig = chain.sign(&bytes);
        assert!(matches!(
            data.inventory.server_held,
            crate::inventory::ServerHeld::Unknown
        ));
        apply_verified_checkin(
            &mut data,
            &bytes,
            &chain.pinned(),
            &sig,
            &chain.cert_b64,
            now,
        )
        .expect("verified reply");
        assert!(matches!(
            &data.inventory.server_held,
            crate::inventory::ServerHeld::Echoed(held) if held.len() == 1
        ));
        drop(data);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn checkin_delivers_org_intel_packs_and_backup_restores_on_bundle_failure() {
        let now = Timestamp::now();
        let chain = Chain::new(now);
        let (state, base) = pinned_state("org-intel-backup", &chain);
        let exp = now
            .checked_add(jiff::SignedDuration::from_secs(3600))
            .expect("exp");
        let sample =
            include_str!("../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json");

        let pack_v1 = grdr_intel::sign_org_intel_pack(
            &chain.fleet,
            grdr_intel::OrgIntelPackDraft {
                id: "org.checkin.v1",
                version: 1,
                expires_at: exp,
                mode: grdr_model::Mode::Ask,
                signer_role: grdr_intel::OrgIntelSignerRole::Deployment,
                pack: sample,
            },
        )
        .expect("sign org intel v1");

        let mut reply_ok = full_reply(&state, &chain, now);
        reply_ok.enrolment = Some(terms("org_a", DeviceAdmission::Admitted));
        reply_ok.org_intel_packs = vec![pack_v1.clone()];
        reply_ok.tls_pins = vec!["a".repeat(64)];
        let bytes_ok = reply_json(&reply_ok);
        apply_checkin_reply(
            &state,
            "https://fleet.example.test",
            &bytes_ok,
            &chain.sign(&bytes_ok),
            &chain.cert_b64,
        )
        .expect("check-in with org_intel_packs succeeds");
        {
            let guard = state.inner.lock().expect("lock");
            assert_eq!(guard.org_intel_packs, vec![pack_v1.clone()]);
            assert!(guard.server_pins.published.is_none());
        }

        // Seed pending server_pins.published and force prepare_engine_bundle_from_data to fail via SafeRecovery.
        let pack_v2 = grdr_intel::sign_org_intel_pack(
            &chain.fleet,
            grdr_intel::OrgIntelPackDraft {
                id: "org.checkin.v2",
                version: 2,
                expires_at: exp,
                mode: grdr_model::Mode::Watch,
                signer_role: grdr_intel::OrgIntelSignerRole::Deployment,
                pack: sample,
            },
        )
        .expect("sign org intel v2");
        let later = now
            .checked_add(jiff::SignedDuration::from_secs(10))
            .expect("later");
        let mut reply_fail = full_reply(&state, &chain, later);
        reply_fail.enrolment = Some(terms("org_a", DeviceAdmission::Admitted));
        reply_fail.org_intel_packs = vec![pack_v2];
        reply_fail.tls_pins = vec!["b".repeat(64)];
        let bytes_fail = reply_json(&reply_fail);

        {
            let mut guard = state.inner.lock().expect("lock");
            guard.server_pins.published = Some(vec!["a".repeat(64)]);
            guard.lifecycle = crate::types::DaemonLifecycle::SafeRecovery {
                code: "GRDR-DAEM-0001",
                snapshot_code: "GRDR-DAEM-0001",
                detail: "simulated bundle preparation failure".to_owned(),
            };
        }
        let err = apply_checkin_reply(
            &state,
            "https://fleet.example.test",
            &bytes_fail,
            &chain.sign(&bytes_fail),
            &chain.cert_b64,
        )
        .expect_err("bundle failure triggers rollback");
        assert!(
            err.contains("simulated bundle preparation failure"),
            "{err}"
        );
        {
            let guard = state.inner.lock().expect("lock");
            assert_eq!(
                guard.org_intel_packs,
                vec![pack_v1],
                "RuleStateBackup::restore must restore prior org_intel_packs"
            );
            assert_eq!(
                guard.server_pins.published,
                Some(vec!["a".repeat(64)]),
                "RuleStateBackup::restore must restore prior server_pins.published"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    fn terms(org: &str, admission: DeviceAdmission) -> grdr_model::DeviceEnrolment {
        grdr_model::DeviceEnrolment {
            org_id: org.into(),
            admission,
            readers: Vec::new(),
            locked_rules: Vec::new(),
        }
    }

    fn intel_pack(
        chain: &Chain,
        id: &str,
        version: u64,
        now: Timestamp,
    ) -> grdr_intel::SignedOrgIntelPack {
        grdr_intel::sign_org_intel_pack(
            &chain.fleet,
            grdr_intel::OrgIntelPackDraft {
                id,
                version,
                expires_at: now
                    .checked_add(jiff::SignedDuration::from_secs(3600))
                    .expect("exp"),
                mode: grdr_model::Mode::Ask,
                signer_role: grdr_intel::OrgIntelSignerRole::Deployment,
                pack: include_str!(
                    "../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json"
                ),
            },
        )
        .expect("sign org intel")
    }

    #[test]
    fn a_reply_that_does_not_admit_the_machine_delivers_no_org_intel() {
        let now = Timestamp::now();
        let chain = Chain::new(now);
        let (state, base) = pinned_state("org-intel-not-admitted", &chain);
        for admission in [DeviceAdmission::Pending, DeviceAdmission::Released] {
            let mut reply = full_reply(&state, &chain, now);
            reply.enrolment = Some(terms("org_a", admission));
            reply.org_intel_packs = vec![intel_pack(&chain, "org.pending", 1, now)];
            let bytes = reply_json(&reply);
            apply_checkin_reply(
                &state,
                "https://fleet.example.test",
                &bytes,
                &chain.sign(&bytes),
                &chain.cert_b64,
            )
            .expect("check-in");
            assert!(
                state.inner.lock().expect("lock").org_intel_packs.is_empty(),
                "{admission:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_new_organisation_does_not_inherit_the_org_intel_watermarks_of_the_old_one() {
        let now = Timestamp::now();
        let chain = Chain::new(now);
        let (state, base) = pinned_state("org-intel-org-change", &chain);
        let pack = intel_pack(&chain, "org.shared-id", 9, now);
        state
            .inner
            .lock()
            .expect("lock")
            .org_intel_watermarks
            .insert(
                pack.id.clone(),
                grdr_intel::OrgIntelWatermark::active(&pack),
            );
        for (org, expect_cleared) in [("org_a", false), ("org_b", true)] {
            let mut reply = full_reply(&state, &chain, now);
            reply.enrolment = Some(terms(org, DeviceAdmission::Admitted));
            let bytes = reply_json(&reply);
            apply_checkin_reply(
                &state,
                "https://fleet.example.test",
                &bytes,
                &chain.sign(&bytes),
                &chain.cert_b64,
            )
            .expect("check-in");
            let cleared = state
                .inner
                .lock()
                .expect("lock")
                .org_intel_watermarks
                .is_empty();
            assert_eq!(cleared, expect_cleared, "{org}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn after_a_restart_a_new_organisation_does_not_inherit_the_old_watermarks() {
        let now = Timestamp::now();
        let chain = Chain::new(now);
        let (state, base) = pinned_state("org-intel-org-change-restart", &chain);
        let pack = intel_pack(&chain, "org.shared-id", 9, now);
        {
            let mut guard = state.inner.lock().expect("lock");
            guard.enrolled_org_id = Some("org_a".to_owned());
            assert_eq!(
                guard.server_enrolment,
                crate::types::ServerEnrolment::Unknown
            );
            guard.org_intel_watermarks.insert(
                pack.id.clone(),
                grdr_intel::OrgIntelWatermark::active(&pack),
            );
        }
        let mut reply = full_reply(&state, &chain, now);
        reply.enrolment = Some(terms("org_b", DeviceAdmission::Admitted));
        let bytes = reply_json(&reply);
        apply_checkin_reply(
            &state,
            "https://fleet.example.test",
            &bytes,
            &chain.sign(&bytes),
            &chain.cert_b64,
        )
        .expect("check-in");
        assert!(
            state
                .inner
                .lock()
                .expect("lock")
                .org_intel_watermarks
                .is_empty()
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
