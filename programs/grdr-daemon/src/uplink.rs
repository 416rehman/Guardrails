// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Cryptographically verified device check-in state sync (pre-parse raw signature verification,
//! device ID, freshness + monotonic server_time checks, floor recompilation, zero P8 username leak).

use grdr_crypto::verify_bytes;
use grdr_model::{
    DeviceCheckinRequest, DeviceCheckinResponse, SignatureStatus, TrustedKeyInfo, verify_grant,
    verify_pack,
};
use grdr_store_local::daemon_codecs::{decode_checkin_response_json, encode_checkin_request_json};
use grdr_wire::limits::embedded_limits;
use jiff::Timestamp;

use crate::receipt_audit::now_wall_checked;
use crate::state::{DaemonData, DaemonState, UplinkState};

const MAX_CHECKIN_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_CHECKIN_TIME_SKEW_SECS: i64 = 3_600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckinRejected {
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckinTrustScope {
    VerifiedEnvelope,
    UnpinnedConnect,
}

pub fn build_checkin_payload(state: &DaemonState) -> Result<Vec<u8>, String> {
    let guard = state
        .inner
        .lock()
        .map_err(|_| "daemon state lock poisoned".to_string())?;
    let req = build_checkin_request(&guard);
    encode_checkin_request_json(&req).map_err(|e| e.to_string())
}

pub fn apply_checkin_reply(
    state: &DaemonState,
    server_url: &str,
    response_json: &[u8],
    signature_b64: &str,
) -> Result<(), String> {
    let now = now_wall_checked()?;
    let outcome = {
        let mut guard = state
            .inner
            .lock()
            .map_err(|_| "daemon state lock poisoned".to_string())?;
        let pinned = guard.trusted_keys.clone();
        let res = if !pinned.is_empty() || !signature_b64.trim().is_empty() {
            apply_verified_checkin(&mut guard, response_json, &pinned, signature_b64, now)
        } else {
            apply_connect_checkin(&mut guard, response_json, now)
        };
        match res {
            Ok(()) => {
                guard.uplink = UplinkState::Connected {
                    server_url: server_url.to_string(),
                };
                Ok(state.prepare_engine_bundle_from_data(&mut guard)?)
            }
            Err(rejected) => {
                guard.uplink = UplinkState::Degraded {
                    reason: rejected.reason.clone(),
                };
                Err(rejected.reason)
            }
        }
    };
    match outcome {
        Ok(bundle) => {
            crate::engine_snapshot::sync_engine_trust_keys(state)?;
            state.push_bundle_to_engine_slot(bundle)
        }
        Err(reason) => Err(reason),
    }
}

fn apply_connect_checkin(
    data: &mut DaemonData,
    raw_response_json: &[u8],
    now: Timestamp,
) -> Result<(), CheckinRejected> {
    let max_bytes = embedded_limits().map_or(MAX_CHECKIN_RESPONSE_BYTES, |l| {
        l.max_frame_bytes.min(MAX_CHECKIN_RESPONSE_BYTES)
    });
    if raw_response_json.is_empty() || raw_response_json.len() > max_bytes {
        return Err(CheckinRejected {
            reason: "check-in response payload empty or exceeds size limit".to_string(),
        });
    }
    let resp: DeviceCheckinResponse =
        decode_checkin_response_json(raw_response_json).map_err(|err| CheckinRejected {
            reason: format!("decode Connect check-in payload: {err}"),
        })?;
    apply_validated_checkin_response(data, resp, &[], CheckinTrustScope::UnpinnedConnect, now)
}

#[must_use]
pub fn build_checkin_request(data: &DaemonData) -> DeviceCheckinRequest {
    DeviceCheckinRequest {
        device_id: Some(data.device_id.clone()),
        hostname: data.hostname.clone(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        install_profile: data.install_profile,
        daemon_version: env!("CARGO_PKG_VERSION").to_string(),
        hook_effective: true,
        agents: data.discovery.agents.clone(),
        mcp_servers: data.discovery.mcp_servers.clone(),
        artifacts: data.discovery.artifacts.clone(),
        // P8 privacy invariant: never read or transmit USERNAME/USER OS account names.
        user_id: None,
        user_display: None,
        device_public_key: Some(TrustedKeyInfo {
            key_id: data.signing_key.key_id().to_string(),
            public_key_b64: data.signing_key.public_key_b64().to_string(),
        }),
    }
}

pub fn apply_verified_checkin(
    data: &mut DaemonData,
    raw_response_json: &[u8],
    pinned_keys: &[TrustedKeyInfo],
    signature_b64: &str,
    now: Timestamp,
) -> Result<(), CheckinRejected> {
    let max_bytes = embedded_limits().map_or(MAX_CHECKIN_RESPONSE_BYTES, |l| {
        l.max_frame_bytes.min(MAX_CHECKIN_RESPONSE_BYTES)
    });
    if raw_response_json.is_empty() || raw_response_json.len() > max_bytes {
        return Err(CheckinRejected {
            reason: "check-in response payload empty or exceeds size limit".to_string(),
        });
    }
    if pinned_keys.is_empty() {
        return Err(CheckinRejected {
            reason: "refusing check-in response without pinned trusted keys".to_string(),
        });
    }
    if signature_b64.trim().is_empty() {
        return Err(CheckinRejected {
            reason: "refusing unsigned check-in response".to_string(),
        });
    }

    // Verify raw response bytes BEFORE invoking JSON parser.
    let verified = pinned_keys.iter().any(|key| {
        verify_bytes(
            &key.public_key_b64,
            "grdr.checkin.v1\0",
            raw_response_json,
            signature_b64,
        )
        .is_ok()
    });
    if !verified {
        return Err(CheckinRejected {
            reason: "check-in signature rejected against all pinned keys".to_string(),
        });
    }

    let resp: DeviceCheckinResponse =
        decode_checkin_response_json(raw_response_json).map_err(|err| CheckinRejected {
            reason: format!("decode verified check-in payload: {err}"),
        })?;
    apply_validated_checkin_response(
        data,
        resp,
        pinned_keys,
        CheckinTrustScope::VerifiedEnvelope,
        now,
    )
}

fn apply_validated_checkin_response(
    data: &mut DaemonData,
    resp: DeviceCheckinResponse,
    pinned_keys: &[TrustedKeyInfo],
    trust_scope: CheckinTrustScope,
    now: Timestamp,
) -> Result<(), CheckinRejected> {
    if resp.device.id != data.device_id {
        return Err(CheckinRejected {
            reason: "check-in response device_id mismatch".to_string(),
        });
    }
    let server_s = resp.server_time.as_second();
    if let Some(prev_s) = data.last_checkin_server_s
        && server_s < prev_s
    {
        return Err(CheckinRejected {
            reason: "check-in server_time regressed below prior verified response".to_string(),
        });
    }
    let skew_s = server_s.abs_diff(now.as_second());
    if skew_s > u64::try_from(MAX_CHECKIN_TIME_SKEW_SECS).unwrap_or(3_600) {
        return Err(CheckinRejected {
            reason: format!(
                "check-in server_time outside {MAX_CHECKIN_TIME_SKEW_SECS}s freshness window"
            ),
        });
    }

    let verification_keys: &[TrustedKeyInfo] = match trust_scope {
        CheckinTrustScope::VerifiedEnvelope if !resp.trusted_keys.is_empty() => &resp.trusted_keys,
        CheckinTrustScope::VerifiedEnvelope | CheckinTrustScope::UnpinnedConnect => pinned_keys,
    };
    for pack in &resp.packs {
        if verify_pack(pack, verification_keys) != SignatureStatus::Verified {
            return Err(CheckinRejected {
                reason: format!(
                    "check-in policy pack `{}` failed Ed25519 signature verification",
                    pack.id
                ),
            });
        }
    }
    for grant in &resp.grants {
        if verify_grant(grant, verification_keys) != SignatureStatus::Verified {
            return Err(CheckinRejected {
                reason: format!(
                    "check-in grant `{}` failed Ed25519 signature verification",
                    grant.grant_id
                ),
            });
        }
        if grant.device_id != "*" && grant.device_id != data.device_id {
            return Err(CheckinRejected {
                reason: format!("check-in grant `{}` device_id mismatch", grant.grant_id),
            });
        }
        if data.revoked_grant_ids.iter().any(|r| r == &grant.grant_id) {
            return Err(CheckinRejected {
                reason: format!(
                    "check-in grant `{}` replays locally revoked grant",
                    grant.grant_id
                ),
            });
        }
    }

    data.last_checkin_server_s = Some(server_s);
    if trust_scope == CheckinTrustScope::VerifiedEnvelope && !resp.trusted_keys.is_empty() {
        data.trusted_keys = resp.trusted_keys;
    }
    if !resp.packs.is_empty() {
        data.packs = resp.packs;
    }
    data.grants = resp.grants;
    data.kill_switch = resp.kill_switch;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::DaemonState;
    use grdr_crypto::SigningKeypair;
    use grdr_model::{Device, DiscoveryReport, InstallProfile, KillSwitchState};

    #[test]
    fn checkin_rejects_unsigned_pack_or_grant_inside_signed_response() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            ".grdr-uplink-sig-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let state =
            DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User)
                .expect("init daemon state");
        let mut guard = state.inner.lock().expect("lock");
        let now = Timestamp::from_second(1_760_000_000).expect("ts");
        let kp = SigningKeypair::generate().expect("keygen");
        let trusted = [TrustedKeyInfo {
            key_id: kp.key_id().to_string(),
            public_key_b64: kp.public_key_b64(),
        }];
        let unsigned_pack = grdr_model::PolicyPack {
            id: "pack.tampered".to_owned(),
            name: "Tampered".to_owned(),
            description: "missing sig".to_owned(),
            version: "1.0.0".to_owned(),
            channel: "test".to_owned(),
            rules: Vec::new(),
            key_id: None,
            signature: None,
        };
        let resp = DeviceCheckinResponse {
            device: Device {
                id: guard.device_id.clone(),
                hostname: guard.hostname.clone(),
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
                last_seen: now,
                public_key: None,
            },
            packs: vec![unsigned_pack],
            grants: Vec::new(),
            kill_switch: KillSwitchState::Inactive,
            server_time: now,
            trusted_keys: Vec::new(),
        };
        let canonical =
            grdr_store_local::daemon_codecs::encode_checkin_response_json_for_test(&resp);
        let sig = kp.sign_bytes("grdr.checkin.v1\0", &canonical);
        assert!(apply_verified_checkin(&mut guard, &canonical, &trusted, &sig, now).is_err());

        let mut signed_pack = resp.packs.first().cloned().expect("pack");
        grdr_model::SigningKeypairExt::sign_pack(&kp, &mut signed_pack).expect("sign pack");
        let signed_resp = DeviceCheckinResponse {
            packs: vec![signed_pack],
            ..resp
        };
        let ok_canonical =
            grdr_store_local::daemon_codecs::encode_checkin_response_json_for_test(&signed_resp);
        let ok_sig = kp.sign_bytes("grdr.checkin.v1\0", &ok_canonical);
        assert!(apply_verified_checkin(&mut guard, &ok_canonical, &trusted, &ok_sig, now).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn checkin_verifies_raw_bytes_device_id_and_freshness_and_omits_username() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            ".grdr-uplink-unit-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let state =
            DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User)
                .expect("init daemon state");
        let mut guard = state.inner.lock().expect("lock");
        let req = build_checkin_request(&guard);
        assert!(req.user_id.is_none());
        assert!(req.user_display.is_none());

        let now = Timestamp::from_second(1_760_000_000).expect("ts");
        let resp = DeviceCheckinResponse {
            device: Device {
                id: guard.device_id.clone(),
                hostname: guard.hostname.clone(),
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
                last_seen: now,
                public_key: None,
            },
            packs: Vec::new(),
            grants: Vec::new(),
            kill_switch: KillSwitchState::Inactive,
            server_time: now,
            trusted_keys: Vec::new(),
        };
        let canonical =
            grdr_store_local::daemon_codecs::encode_checkin_response_json_for_test(&resp);
        assert!(apply_verified_checkin(&mut guard, &canonical, &[], "AAAA", now).is_err());

        let kp = SigningKeypair::generate().expect("keygen");
        let sig = kp.sign_bytes("grdr.checkin.v1\0", &canonical);
        let trusted = [TrustedKeyInfo {
            key_id: kp.key_id().to_string(),
            public_key_b64: kp.public_key_b64().to_string(),
        }];
        assert!(apply_verified_checkin(&mut guard, &canonical, &trusted, "bad-sig", now).is_err());
        let stale_now = Timestamp::from_second(1_760_050_000).expect("stale ts");
        assert!(apply_verified_checkin(&mut guard, &canonical, &trusted, &sig, stale_now).is_err());
        assert!(apply_verified_checkin(&mut guard, &canonical, &trusted, &sig, now).is_ok());

        // Monotonic server_time rejection against replay of older server_time.
        let older = Timestamp::from_second(1_759_999_990).expect("older ts");
        let old_resp = DeviceCheckinResponse {
            server_time: older,
            ..resp
        };
        let old_canonical =
            grdr_store_local::daemon_codecs::encode_checkin_response_json_for_test(&old_resp);
        let old_sig = kp.sign_bytes("grdr.checkin.v1\0", &old_canonical);
        assert!(
            apply_verified_checkin(&mut guard, &old_canonical, &trusted, &old_sig, now).is_err()
        );

        let _ = DiscoveryReport {
            device_name: String::new(),
            os: String::new(),
            arch: String::new(),
            install_profile: InstallProfile::User,
            agents: Vec::new(),
            mcp_servers: Vec::new(),
            artifacts: Vec::new(),
            scanned_paths: Vec::new(),
            warnings: Vec::new(),
            scanned_at: now,
        };
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn connect_checkin_stays_connected_across_ticks_and_blocks_unauthenticated_tofu() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            ".grdr-uplink-connect-tofu-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let init_res =
            DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User);
        assert!(
            init_res.is_ok(),
            "init daemon state: {:?}",
            init_res.as_ref().err()
        );
        let Ok(state) = init_res else {
            return;
        };
        let (device_id, hostname) = match state.inner.lock() {
            Ok(guard) => (guard.device_id.clone(), guard.hostname.clone()),
            Err(_) => {
                let _ = std::fs::remove_dir_all(&base);
                return;
            }
        };

        let server_kp_res = SigningKeypair::generate();
        assert!(server_kp_res.is_ok(), "keygen");
        let Ok(server_kp) = server_kp_res else {
            let _ = std::fs::remove_dir_all(&base);
            return;
        };
        let server_trusted = TrustedKeyInfo {
            key_id: server_kp.key_id().to_string(),
            public_key_b64: server_kp.public_key_b64(),
        };
        let t1 = jiff::Timestamp::now();
        let tick1_resp = DeviceCheckinResponse {
            device: Device {
                id: device_id.clone(),
                hostname: hostname.clone(),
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
                last_seen: t1,
                public_key: None,
            },
            packs: Vec::new(),
            grants: Vec::new(),
            kill_switch: KillSwitchState::Inactive,
            server_time: t1,
            trusted_keys: vec![server_trusted.clone()],
        };
        let tick1_json =
            grdr_store_local::daemon_codecs::encode_checkin_response_json_for_test(&tick1_resp);
        let r1 = apply_checkin_reply(
            &state,
            "https://connect.guardrailshq.example",
            &tick1_json,
            "",
        );
        assert!(
            r1.is_ok(),
            "tick 1 Connect checkin must succeed even with non-empty server trusted_keys: {r1:?}"
        );
        if let Ok(guard) = state.inner.lock() {
            assert!(
                guard.trusted_keys.is_empty(),
                "unauthenticated Connect checkin must never TOFU-pin resp.trusted_keys"
            );
            assert!(matches!(guard.uplink, UplinkState::Connected { .. }));
        }

        // Tick 2 must remain Connected rather than failing closed on unsigned JSON.
        let r2 = apply_checkin_reply(
            &state,
            "https://connect.guardrailshq.example",
            &tick1_json,
            "",
        );
        assert!(
            r2.is_ok(),
            "tick 2 Connect checkin must remain Connected: {r2:?}"
        );
        if let Ok(guard) = state.inner.lock() {
            assert!(guard.trusted_keys.is_empty());
            assert!(matches!(guard.uplink, UplinkState::Connected { .. }));
        }

        // Unsigned Connect payload carrying a pack signed only by its self-asserted key must fail closed.
        let mut unpinned_pack = grdr_model::PolicyPack {
            id: "pack.unpinned".to_owned(),
            name: "Unpinned".to_owned(),
            description: "tofu pack".to_owned(),
            version: "1.0.0".to_owned(),
            channel: "test".to_owned(),
            rules: Vec::new(),
            key_id: None,
            signature: None,
        };
        let sign_res = grdr_model::SigningKeypairExt::sign_pack(&server_kp, &mut unpinned_pack);
        assert!(sign_res.is_ok(), "sign pack");
        let injected_resp = DeviceCheckinResponse {
            packs: vec![unpinned_pack],
            trusted_keys: vec![server_trusted],
            ..tick1_resp
        };
        let injected_json =
            grdr_store_local::daemon_codecs::encode_checkin_response_json_for_test(&injected_resp);
        let r_inj = apply_checkin_reply(
            &state,
            "https://connect.guardrailshq.example",
            &injected_json,
            "",
        );
        assert!(
            r_inj.is_err(),
            "unpinned Connect checkin must reject packs signed only by unauthenticated resp.trusted_keys"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
