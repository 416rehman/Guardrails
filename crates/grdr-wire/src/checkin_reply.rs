// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Device check-in reply: its Connect JSON form and the signature over its exact bytes.
//!
//! The signature is made by a response key that the fleet key certifies (design 22 section 4.4),
//! so the fleet key never signs a per-request reply. `grdr-server` signs; `grdr-uplink` and
//! `grdr-daemon` verify the certificate chain back to a pinned fleet key with the same code.

use std::collections::BTreeSet;

use grdr_crypto::{SigningKeypair, verify_bytes};
use grdr_model::enrolment::{DeviceAdmission, validate_server_fields};
use grdr_model::proto_conv::{
    device_to_proto, grant_to_proto, key_to_proto, kill_switch_to_proto, pack_to_proto,
    proto_to_device, proto_to_grant, proto_to_key, proto_to_kill_switch, proto_to_pack,
    proto_to_signed_org_intel_pack, proto_to_spki_pins, signed_org_intel_pack_to_proto,
};
use grdr_model::{
    DeviceCheckinResponse, DeviceEnrolment, FleetKeyRotation, KeyPurpose, RotationError,
    TrustedKeyInfo,
};
use grdr_proto::api::inventory as pb;

use crate::WireError;
use crate::fleet_response::{
    RESPONSE_CERT_DOMAIN, ResponseKeyCertificate, max_response_cert_lifetime_s,
};

/// Domain of the response-key signature over the raw bytes of a check-in reply.
pub const CHECKIN_SIGNATURE_DOMAIN: &str = "grdr.checkin.v1\0";

/// A decoded check-in reply whose malformed rotation statement is isolated so the rest of the
/// reply still applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCheckinReply {
    pub response: DeviceCheckinResponse,
    rotation_error: Option<RotationError>,
}

impl DecodedCheckinReply {
    /// The reply's rotation statement, its decode refusal, or `None` if absent.
    #[must_use]
    pub fn fleet_key_rotation(&self) -> Option<Result<&FleetKeyRotation, RotationError>> {
        match (&self.response.fleet_key_rotation, self.rotation_error) {
            (Some(statement), _) => Some(Ok(statement)),
            (None, Some(err)) => Some(Err(err)),
            (None, None) => None,
        }
    }
}

/// Sign the exact reply bytes that go on the wire with a certified response key.
#[must_use]
pub fn sign_checkin_reply(response_key: &SigningKeypair, reply_bytes: &[u8]) -> String {
    response_key.sign_bytes(CHECKIN_SIGNATURE_DOMAIN, reply_bytes)
}

/// Verify `reply_bytes` and the certificate chain back to a pinned fleet key, before anything
/// parses the bytes.
pub fn verify_checkin_reply(
    pinned_keys: &[TrustedKeyInfo],
    reply_bytes: &[u8],
    signature_b64: &str,
    response_cert: &ResponseKeyCertificate,
) -> Result<(), WireError> {
    if pinned_keys.is_empty() {
        return Err(refuse(
            "refusing check-in reply without pinned trusted keys",
        ));
    }
    if signature_b64.trim().is_empty() {
        return Err(refuse("refusing unsigned check-in reply"));
    }
    let mut key_ids = BTreeSet::new();
    for key in pinned_keys {
        if !key_ids.insert(key.key_id.as_str()) {
            return Err(WireError::Crypto(format!(
                "duplicate key_id '{}' in pinned keys",
                key.key_id
            )));
        }
    }
    verify_certificate(pinned_keys, response_cert)?;
    verify_bytes(
        &response_cert.response_public_key_b64,
        CHECKIN_SIGNATURE_DOMAIN,
        reply_bytes,
        signature_b64,
    )
    .map_err(|_| refuse("check-in signature did not verify against the response key"))
}

/// Verify, decode and time-check a check-in reply: the certificate must cover the reply's own
/// server time.
pub fn open_checkin_reply(
    pinned_keys: &[TrustedKeyInfo],
    reply_bytes: &[u8],
    signature_b64: &str,
    response_cert: &ResponseKeyCertificate,
) -> Result<DecodedCheckinReply, WireError> {
    verify_checkin_reply(pinned_keys, reply_bytes, signature_b64, response_cert)?;
    let decoded = decode_checkin_reply(reply_bytes)?;
    if !response_cert.covers(decoded.response.server_time.as_second()) {
        return Err(refuse(
            "response key certificate does not cover the reply server time",
        ));
    }
    Ok(decoded)
}

fn verify_certificate(
    pinned_keys: &[TrustedKeyInfo],
    cert: &ResponseKeyCertificate,
) -> Result<(), WireError> {
    if cert.cert_version != 1 {
        return Err(refuse("unsupported response key certificate version"));
    }
    let fleet_key = pinned_keys
        .iter()
        .find(|key| key.key_id == cert.fleet_key_id && key.allows(KeyPurpose::CheckinReply))
        .ok_or_else(|| {
            refuse("response key certificate names a fleet key not pinned for check-in replies")
        })?;
    let canonical = cert.canonical_payload()?;
    verify_bytes(
        &fleet_key.public_key_b64,
        RESPONSE_CERT_DOMAIN,
        &canonical,
        &cert.fleet_signature_b64,
    )
    .map_err(|_| refuse("response key certificate fleet signature invalid"))?;
    let lifetime_s = cert.not_after_unix_s.saturating_sub(cert.not_before_unix_s);
    if lifetime_s <= 0 || lifetime_s > max_response_cert_lifetime_s()? {
        return Err(refuse("response key certificate lifetime out of bounds"));
    }
    Ok(())
}

fn refuse(detail: &str) -> WireError {
    WireError::Crypto(detail.to_owned())
}

/// The Connect message form of a check-in reply.
#[must_use]
pub fn checkin_reply_to_proto(reply: &DeviceCheckinResponse) -> pb::DeviceCheckinResponse {
    pb::DeviceCheckinResponse {
        device: Some(device_to_proto(&reply.device)),
        packs: reply.packs.iter().map(pack_to_proto).collect(),
        grants: reply.grants.iter().map(grant_to_proto).collect(),
        kill_switch: Some(kill_switch_to_proto(&reply.kill_switch)),
        server_time: reply.server_time.to_string(),
        trusted_keys: reply.trusted_keys.iter().map(key_to_proto).collect(),
        tls_pins: reply.tls_pins.clone(),
        enrolment: reply.enrolment.as_ref().map(|e| pb::DeviceEnrolment {
            org_id: e.org_id.clone(),
            admission: admission_name(e.admission).to_owned(),
            readers: e.readers.clone(),
            locked_rules: e.locked_rules.clone(),
        }),
        org_intel_packs: reply
            .org_intel_packs
            .iter()
            .map(signed_org_intel_pack_to_proto)
            .collect(),
        fleet_key_rotation: reply.fleet_key_rotation.as_ref().map(rotation_to_proto),
    }
}

fn rotation_to_proto(rotation: &FleetKeyRotation) -> pb::FleetKeyRotation {
    pb::FleetKeyRotation {
        deployment_id: rotation.deployment_id.clone(),
        old_key_id: rotation.old_key_id.clone(),
        new_key_id: rotation.new_key_id.clone(),
        new_public_key: rotation.new_public_key_b64.clone(),
        not_before: rotation.not_before.to_string(),
        expires: rotation.expires.to_string(),
        signature: rotation.signature_b64.clone(),
    }
}

fn decode_rotation(raw: pb::FleetKeyRotation) -> Result<FleetKeyRotation, RotationError> {
    let whole_second = |value: &str| -> Result<jiff::Timestamp, RotationError> {
        let ts: jiff::Timestamp = value.parse().map_err(|_| RotationError::BadTimestamp)?;
        if ts.subsec_nanosecond() != 0 {
            return Err(RotationError::BadTimestamp);
        }
        Ok(ts)
    };
    Ok(FleetKeyRotation {
        not_before: whole_second(&raw.not_before)?,
        expires: whole_second(&raw.expires)?,
        deployment_id: raw.deployment_id,
        old_key_id: raw.old_key_id,
        new_key_id: raw.new_key_id,
        new_public_key_b64: raw.new_public_key,
        signature_b64: raw.signature,
    })
}

const fn admission_name(admission: DeviceAdmission) -> &'static str {
    match admission {
        DeviceAdmission::Pending => "pending",
        DeviceAdmission::Admitted => "admitted",
        DeviceAdmission::Released => "released",
    }
}

fn admission_from_name(name: &str) -> Result<DeviceAdmission, WireError> {
    [
        DeviceAdmission::Pending,
        DeviceAdmission::Admitted,
        DeviceAdmission::Released,
    ]
    .into_iter()
    .find(|admission| admission_name(*admission) == name)
    .ok_or_else(|| WireError::Codec("check-in reply admission is not known".into()))
}

fn decode_enrolment(raw: pb::DeviceEnrolment) -> Result<DeviceEnrolment, WireError> {
    validate_server_fields(&raw.org_id, &raw.readers, &raw.locked_rules)
        .map_err(|e| WireError::Codec(format!("check-in reply enrolment invalid: {e}")))?;
    Ok(DeviceEnrolment {
        admission: admission_from_name(&raw.admission)?,
        org_id: raw.org_id,
        readers: raw.readers,
        locked_rules: raw.locked_rules,
    })
}

/// Decode the Connect JSON bytes of a check-in reply into the device-side model.
pub fn decode_checkin_reply(reply_bytes: &[u8]) -> Result<DecodedCheckinReply, WireError> {
    let message: pb::DeviceCheckinResponse = serde_json::from_slice(reply_bytes)
        .map_err(|e| WireError::Codec(format!("check-in reply is not Connect JSON: {e}")))?;
    let codec = |e: String| WireError::Codec(format!("check-in reply field invalid: {e}"));
    let device = message
        .device
        .ok_or_else(|| WireError::Codec("check-in reply has no device".into()))?;
    let kill_switch = message
        .kill_switch
        .ok_or_else(|| WireError::Codec("check-in reply has no kill switch state".into()))?;
    let server_time = message
        .server_time
        .parse()
        .map_err(|e| WireError::Codec(format!("check-in reply server_time invalid: {e}")))?;
    let (fleet_key_rotation, rotation_error) = match message.fleet_key_rotation.map(decode_rotation)
    {
        None => (None, None),
        Some(Ok(statement)) => (Some(statement), None),
        Some(Err(err)) => (None, Some(err)),
    };
    Ok(DecodedCheckinReply {
        response: DeviceCheckinResponse {
            device: proto_to_device(device).map_err(codec)?,
            packs: message
                .packs
                .into_iter()
                .map(|p| proto_to_pack(p).map_err(codec))
                .collect::<Result<_, _>>()?,
            grants: message
                .grants
                .into_iter()
                .map(|g| proto_to_grant(g).map_err(codec))
                .collect::<Result<_, _>>()?,
            kill_switch: proto_to_kill_switch(kill_switch).map_err(codec)?,
            server_time,
            trusted_keys: message
                .trusted_keys
                .into_iter()
                .map(|k| proto_to_key(k).map_err(codec))
                .collect::<Result<_, _>>()?,
            tls_pins: proto_to_spki_pins(message.tls_pins).map_err(codec)?,
            enrolment: message.enrolment.map(decode_enrolment).transpose()?,
            org_intel_packs: message
                .org_intel_packs
                .into_iter()
                .map(|p| proto_to_signed_org_intel_pack(p).map_err(codec))
                .collect::<Result<_, _>>()?,
            fleet_key_rotation,
        },
        rotation_error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::{Device, InstallProfile, KillScope, KillSwitchState, SigningKeypairExt as _};
    use jiff::Timestamp;

    fn sample_reply(fleet: &SigningKeypair) -> DeviceCheckinResponse {
        let now = Timestamp::from_second(1_760_000_000).expect("ts");
        let mut pack = grdr_model::PolicyPack {
            id: "pack.sample".into(),
            name: "Sample".into(),
            description: "round trip".into(),
            version: "1.0.0".into(),
            channel: "test".into(),
            rules: Vec::new(),
            declared_reads: Default::default(),
            key_id: None,
            signature: None,
        };
        fleet.sign_pack(&mut pack).expect("sign pack");
        let org_intel = grdr_model::org_intel::sign_org_intel_pack(
            fleet,
            grdr_model::org_intel::OrgIntelPackDraft {
                id: "org.sample",
                version: 1,
                expires_at: Timestamp::from_second(1_760_003_600).expect("ts"),
                mode: grdr_model::Mode::Ask,
                signer_role: grdr_model::org_intel::OrgIntelSignerRole::Deployment,
                pack: "{\"pack_id\":\"org.sample\"}",
            },
        )
        .expect("sign org intel pack");
        DeviceCheckinResponse {
            device: Device {
                id: "dev-1".into(),
                hostname: "host-1".into(),
                os: "linux".into(),
                arch: "x86_64".into(),
                install_profile: InstallProfile::User,
                daemon_version: "0.1.0".into(),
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
            packs: vec![pack],
            grants: Vec::new(),
            kill_switch: KillSwitchState::Killed {
                scope: KillScope::Organisation,
                target_id: "org-1".into(),
                reason: "drill".into(),
                issued_at: now,
            },
            server_time: now,
            trusted_keys: vec![fleet.public_info()],
            tls_pins: vec!["a".repeat(64), "b".repeat(64)],
            enrolment: Some(DeviceEnrolment {
                org_id: "org_b".into(),
                admission: DeviceAdmission::Pending,
                readers: vec!["Security team".into()],
                locked_rules: vec!["essentials.no-secret-exfil".into()],
            }),
            org_intel_packs: vec![org_intel],
            fleet_key_rotation: Some(
                FleetKeyRotation::issue(
                    fleet,
                    "dep-1",
                    "fleet-next",
                    SigningKeypair::generate().expect("next").public_key_b64(),
                    now,
                    Timestamp::from_second(1_760_086_400).expect("ts"),
                )
                .expect("statement"),
            ),
        }
    }

    #[test]
    fn connect_json_round_trips_and_keeps_pack_signatures_valid() {
        let fleet = SigningKeypair::generate().expect("fleet");
        let reply = sample_reply(&fleet);
        let bytes = serde_json::to_vec(&checkin_reply_to_proto(&reply)).expect("encode");
        let decoded = decode_checkin_reply(&bytes).expect("decode");
        assert_eq!(decoded.response, reply);
        assert!(matches!(decoded.fleet_key_rotation(), Some(Ok(_))));
        let pack = decoded.response.packs.first().expect("pack");
        assert_eq!(
            grdr_model::verify_pack(pack, &decoded.response.trusted_keys),
            grdr_model::SignatureStatus::Verified
        );
        let org_pack = decoded
            .response
            .org_intel_packs
            .first()
            .expect("org intel pack");
        grdr_model::org_intel::verify_org_intel_pack(
            org_pack,
            &decoded.response.trusted_keys,
            Timestamp::from_second(1_760_000_000).expect("ts"),
        )
        .expect("verified org intel pack after roundtrip");
    }

    #[test]
    fn decode_refuses_missing_parts_and_malformed_input() {
        assert!(decode_checkin_reply(b"{}").is_err());
        assert!(decode_checkin_reply(b"not json").is_err());
        let fleet = SigningKeypair::generate().expect("fleet");
        for (admission, org) in [
            ("maybe", "org_b"),
            ("admitted", ""),
            (
                "pending", "org
b",
            ),
        ] {
            let mut proto = checkin_reply_to_proto(&sample_reply(&fleet));
            if let Some(enrolment) = proto.enrolment.as_mut() {
                enrolment.admission = admission.into();
                enrolment.org_id = org.into();
            }
            let bytes = serde_json::to_vec(&proto).expect("encode");
            assert!(decode_checkin_reply(&bytes).is_err(), "{admission} {org:?}");
        }
    }

    #[test]
    fn a_reply_without_a_statement_decodes_to_none_and_a_bad_time_is_isolated() {
        let fleet = SigningKeypair::generate().expect("fleet");
        let sample = sample_reply(&fleet);
        let mut proto = checkin_reply_to_proto(&sample);
        let statement = proto.fleet_key_rotation.clone().expect("statement");
        proto.fleet_key_rotation = None;
        let bytes = serde_json::to_vec(&proto).expect("encode");
        let decoded = decode_checkin_reply(&bytes).expect("decode");
        assert_eq!(decoded.fleet_key_rotation(), None);
        assert_eq!(decoded.response.fleet_key_rotation, None);
        for bad in [
            pb::FleetKeyRotation {
                expires: "tomorrow".into(),
                ..statement.clone()
            },
            pb::FleetKeyRotation {
                not_before: String::new(),
                ..statement.clone()
            },
            pb::FleetKeyRotation {
                not_before: "2025-10-09T08:53:20.5Z".into(),
                ..statement.clone()
            },
            pb::FleetKeyRotation {
                expires: "2025-10-10T08:53:20.123Z".into(),
                ..statement
            },
        ] {
            proto.fleet_key_rotation = Some(bad);
            let bytes = serde_json::to_vec(&proto).expect("encode");
            let decoded = decode_checkin_reply(&bytes).expect("reply still decodes");
            assert_eq!(
                decoded.fleet_key_rotation(),
                Some(Err(RotationError::BadTimestamp))
            );
            assert_eq!(decoded.response.fleet_key_rotation, None);
            assert_eq!(decoded.response.packs, sample.packs);
            assert_eq!(decoded.response.kill_switch, sample.kill_switch);
        }
    }

    #[test]
    fn decode_canonicalises_server_pins_and_refuses_bad_or_too_many() {
        let fleet = SigningKeypair::generate().expect("fleet");
        let encode = |pins: Vec<String>| {
            let mut reply = checkin_reply_to_proto(&sample_reply(&fleet));
            reply.tls_pins = pins;
            serde_json::to_vec(&reply).expect("encode")
        };
        assert_eq!(
            decode_checkin_reply(&encode(vec!["A".repeat(64), "a".repeat(64)]))
                .expect("upper case pins are the same pin")
                .response
                .tls_pins,
            vec!["a".repeat(64)]
        );
        assert!(decode_checkin_reply(&encode(vec!["zz".repeat(32)])).is_err());
        assert!(decode_checkin_reply(&encode(vec!["ab".into()])).is_err());
        let too_many = (0..64).map(|i| format!("{i:064x}")).collect();
        assert!(decode_checkin_reply(&encode(too_many)).is_err());
    }

    struct Chain {
        fleet: SigningKeypair,
        response: SigningKeypair,
        cert: ResponseKeyCertificate,
    }

    fn chain() -> Chain {
        let fleet = SigningKeypair::generate().expect("fleet");
        let response = SigningKeypair::generate().expect("response");
        let cert =
            ResponseKeyCertificate::issue(&fleet, "dep-1", "cell-1", &response, 1_000, 2_000)
                .expect("cert");
        Chain {
            fleet,
            response,
            cert,
        }
    }

    #[test]
    fn verification_walks_the_chain_to_the_pinned_fleet_key_over_the_exact_bytes() {
        let c = chain();
        let pinned = [c.fleet.public_info()];
        let body = b"reply bytes";
        let sig = sign_checkin_reply(&c.response, body);
        verify_checkin_reply(&pinned, body, &sig, &c.cert).expect("chain and signature hold");

        let tampered =
            verify_checkin_reply(&pinned, b"reply bytez", &sig, &c.cert).expect_err("tampered");
        assert_eq!(tampered.code(), crate::codes::CODE_WIRE_CRYPTO);
        assert!(verify_checkin_reply(&pinned, body, " ", &c.cert).is_err());
        assert!(verify_checkin_reply(&[], body, &sig, &c.cert).is_err());
        let duplicated = [c.fleet.public_info(), c.fleet.public_info()];
        assert!(verify_checkin_reply(&duplicated, body, &sig, &c.cert).is_err());
    }

    #[test]
    fn only_a_key_pinned_for_check_in_replies_vouches_for_the_response_key() {
        let c = chain();
        let body = b"reply bytes";
        let sig = sign_checkin_reply(&c.response, body);
        for purpose in [
            KeyPurpose::KernelObject,
            KeyPurpose::Grant,
            KeyPurpose::PolicyBundle,
            KeyPurpose::Envelope,
        ] {
            let pinned = [c.fleet.public_info_for(&[purpose])];
            assert!(
                verify_checkin_reply(&pinned, body, &sig, &c.cert).is_err(),
                "a key pinned for `{}` vouched for a response key",
                purpose.name()
            );
        }
        let pinned = [c.fleet.public_info_for(&[KeyPurpose::CheckinReply])];
        verify_checkin_reply(&pinned, body, &sig, &c.cert).expect("the check-in purpose holds");
    }

    #[test]
    fn the_fleet_key_itself_and_unpinned_or_forged_certificates_are_refused() {
        let c = chain();
        let pinned = [c.fleet.public_info()];
        let body = b"reply bytes";

        let signed_by_fleet_key = sign_checkin_reply(&c.fleet, body);
        assert!(verify_checkin_reply(&pinned, body, &signed_by_fleet_key, &c.cert).is_err());

        let stranger = SigningKeypair::generate().expect("stranger");
        let stranger_response = SigningKeypair::generate().expect("stranger response");
        let foreign = ResponseKeyCertificate::issue(
            &stranger,
            "dep-1",
            "cell-1",
            &stranger_response,
            1_000,
            2_000,
        )
        .expect("foreign cert");
        let foreign_sig = sign_checkin_reply(&stranger_response, body);
        assert!(verify_checkin_reply(&pinned, body, &foreign_sig, &foreign).is_err());

        let mut forged = c.cert.clone();
        forged.response_public_key_b64 = stranger_response.public_key_b64();
        assert!(verify_checkin_reply(&pinned, body, &foreign_sig, &forged).is_err());
    }

    #[test]
    fn opening_a_reply_requires_the_certificate_to_cover_its_server_time() {
        let fleet = SigningKeypair::generate().expect("fleet");
        let reply = sample_reply(&fleet);
        let bytes = serde_json::to_vec(&checkin_reply_to_proto(&reply)).expect("encode");
        let at = reply.server_time.as_second();
        let response = SigningKeypair::generate().expect("response");
        let sig = sign_checkin_reply(&response, &bytes);
        let pinned = [fleet.public_info()];

        let covering =
            ResponseKeyCertificate::issue(&fleet, "dep-1", "cell-1", &response, at - 10, at + 10)
                .expect("covering cert");
        assert_eq!(
            open_checkin_reply(&pinned, &bytes, &sig, &covering)
                .expect("open")
                .response,
            reply
        );

        let expired =
            ResponseKeyCertificate::issue(&fleet, "dep-1", "cell-1", &response, at - 20, at - 10)
                .expect("expired cert");
        assert!(open_checkin_reply(&pinned, &bytes, &sig, &expired).is_err());
    }

    #[test]
    fn certificate_header_round_trips() {
        let c = chain();
        let header = c.cert.to_header_b64().expect("encode");
        assert_eq!(
            ResponseKeyCertificate::from_header_b64(&header).expect("decode"),
            c.cert
        );
        assert!(ResponseKeyCertificate::from_header_b64("!!").is_err());
    }
}
