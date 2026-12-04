// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Standard `grdr-server` Connect JSON validation and IPC outbound credential decoding for `grdr-uplink`.

use grdr_crypto::sha256_hex;
use grdr_model::{SignatureStatus, verify_grant, verify_pack};
use grdr_proto::api::verdict::IngestBatchResponse;
use grdr_wire::checkin_reply::decode_checkin_reply;
use grdr_wire::fleet_response::{
    HEADER_RESPONSE_CERT, HEADER_SERVER_TIME, HEADER_SIGNATURE, HEADER_SIGNATURE_INPUT,
};
use grdr_wire::limits::embedded_limits;
use reqwest::header::HeaderMap;

use crate::auth::OutboundAuth;
use crate::auth_certs::credential_file_max_bytes;
use crate::error::UplinkError;
use crate::lanes::{Lane, WatermarkAdvance};
use crate::watermark::WatermarkTracker;

const DEFAULT_MAX_CONNECT_BODY_BYTES: usize = 1_048_576;
const MAX_CONNECT_TIME_SKEW_S: u64 = 3_600;

pub(crate) fn has_rfc9421_response_headers(headers: &HeaderMap) -> bool {
    [
        HEADER_SIGNATURE_INPUT,
        HEADER_SIGNATURE,
        HEADER_SERVER_TIME,
        HEADER_RESPONSE_CERT,
    ]
    .into_iter()
    .any(|name| headers.contains_key(name))
}

pub(crate) fn decode_configure_auth_payload(raw: &[u8]) -> Result<OutboundAuth, UplinkError> {
    let cap = credential_file_max_bytes();
    if raw.is_empty() || raw.len() > cap {
        return Err(UplinkError::InvalidEndpoint {
            detail: format!("configure_auth payload empty or exceeds {cap} byte cap"),
        });
    }
    serde_json::from_slice::<OutboundAuth>(raw).map_err(|e| UplinkError::InvalidEndpoint {
        detail: format!("invalid configure_auth JSON payload: {e}"),
    })
}

pub(crate) fn validate_connect_checkin_response(
    body: &[u8],
    expected_device_id: &str,
    now_wall_s: i64,
) -> Result<(), UplinkError> {
    let max_bytes = embedded_limits().map_or(DEFAULT_MAX_CONNECT_BODY_BYTES, |l| l.max_frame_bytes);
    if body.is_empty() || body.len() > max_bytes {
        return Err(UplinkError::AckUnverified {
            reason: "Connect check_in response empty or exceeds limit".to_owned(),
        });
    }
    let resp = decode_checkin_reply(body).map_err(|e| UplinkError::AckUnverified {
        reason: format!("Connect DeviceCheckinResponse invalid: {e}"),
    })?;
    if resp.device.id != expected_device_id {
        return Err(UplinkError::AckUnverified {
            reason: format!(
                "Connect check_in device_id '{}' != '{expected_device_id}'",
                resp.device.id
            ),
        });
    }
    if resp.server_time.as_second().abs_diff(now_wall_s) > MAX_CONNECT_TIME_SKEW_S {
        return Err(UplinkError::AckUnverified {
            reason: "Connect check_in server_time outside 3600s freshness window".to_owned(),
        });
    }
    for pack in &resp.packs {
        if verify_pack(pack, &[]) != SignatureStatus::Verified {
            return Err(UplinkError::AckUnverified {
                reason: format!(
                    "Connect check_in policy pack `{}` failed signature check without pinned fleet keys",
                    pack.id
                ),
            });
        }
    }
    for grant in &resp.grants {
        if verify_grant(grant, &[]) != SignatureStatus::Verified {
            return Err(UplinkError::AckUnverified {
                reason: format!(
                    "Connect check_in grant `{}` failed signature check without pinned fleet keys",
                    grant.grant_id
                ),
            });
        }
    }
    Ok(())
}

pub(crate) fn apply_connect_ingest_ack(
    watermarks: &mut WatermarkTracker,
    lane: Lane,
    last_seq: u64,
    expected_count: usize,
    body: &[u8],
) -> Result<(WatermarkAdvance, String), UplinkError> {
    let ack: IngestBatchResponse =
        serde_json::from_slice(body).map_err(|e| UplinkError::AckUnverified {
            reason: format!("Connect IngestBatchResponse JSON invalid: {e}"),
        })?;
    let accepted = usize::try_from(ack.accepted).unwrap_or(0);
    if accepted < expected_count {
        let _ = watermarks.reject_unverified_ack();
        return Err(UplinkError::AckUnverified {
            reason: format!(
                "Connect IngestBatchResponse accepted {accepted} of {expected_count} record(s)"
            ),
        });
    }
    let advance = watermarks.apply_verified_ack_for_lane(lane, last_seq, last_seq, "connect");
    Ok((advance, sha256_hex(body)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use grdr_crypto::SigningKeypair;
    use grdr_model::{
        ActionClass, ControlPoint, DecisionReceipt, Device, DeviceCheckinRequest,
        DeviceCheckinResponse, InstallProfile, KillSwitchState, TrustedKeyInfo, Verdict,
    };
    use grdr_os_clock::SystemClock;
    use grdr_wire::checkin_reply::{checkin_reply_to_proto, sign_checkin_reply};
    use grdr_wire::messages::UplinkCommandFrame;
    use jiff::Timestamp;

    use crate::auth::{
        EphemeralTransportSigner, FleetTrustAnchor, RequestKind, ResponseKeyCertificate,
        TransportKeyCertificate, sign_fleet_response,
    };
    use crate::worker::{UplinkWorkerConfig, UplinkWorkerState};

    #[derive(Debug)]
    struct RecordedReq {
        path: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    type MockHttpResponse = (&'static str, Vec<(&'static str, String)>, Vec<u8>);

    fn spawn_connect_test_server(
        responses: Vec<MockHttpResponse>,
    ) -> (
        u16,
        Arc<Mutex<Vec<RecordedReq>>>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec_ref = Arc::clone(&recorded);
        let handle = std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            for (status, extra_headers, resp_body) in responses {
                let Ok((mut sock, _)) = listener.accept() else {
                    break;
                };
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut hdr_end = None;
                let mut content_len = 0usize;
                while let Ok(n) = sock.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(buf.get(..n).unwrap_or(&[]));
                    if hdr_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        hdr_end = Some(pos.saturating_add(4));
                        let hdr_str = String::from_utf8_lossy(raw.get(..pos).unwrap_or(&[]));
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(he) = hdr_end
                        && raw.len() >= he.saturating_add(content_len)
                    {
                        break;
                    }
                }
                if let Some(he) = hdr_end {
                    let hdr_str =
                        String::from_utf8_lossy(raw.get(..he.saturating_sub(4)).unwrap_or(&[]));
                    let mut lines = hdr_str.lines();
                    let first = lines.next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("").to_owned();
                    let mut hmap = BTreeMap::new();
                    for l in lines {
                        if let Some((k, v)) = l.split_once(':') {
                            hmap.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                        }
                    }
                    let body_slice = raw
                        .get(he..he.saturating_add(content_len))
                        .unwrap_or(&[])
                        .to_vec();
                    if let Ok(mut guard) = rec_ref.lock() {
                        guard.push(RecordedReq {
                            path,
                            headers: hmap,
                            body: body_slice,
                        });
                    }
                }
                let mut out = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp_body.len()
                );
                for (k, v) in extra_headers {
                    out.push_str(&format!("{k}: {v}\r\n"));
                }
                out.push_str("\r\n");
                let _ = sock.write_all(out.as_bytes());
                let _ = sock.write_all(&resp_body);
                let _ = sock.flush();
            }
        });
        (port, recorded, handle)
    }

    #[test]
    fn live_connect_roundtrip_sends_auth_headers_and_accepts_connect_and_signed_replies() {
        let clock = SystemClock::new();
        let now_ts = grdr_os_clock::Clock::now_wall(&clock).expect("now");
        let now_s = now_ts.as_second();
        let base_dir = {
            #[cfg(windows)]
            {
                ["LOCALAPPDATA", "USERPROFILE"]
                    .into_iter()
                    .find_map(|key| std::env::var_os(key).map(std::path::PathBuf::from))
                    .filter(|p| p.is_absolute() && p.is_dir())
                    .unwrap_or_else(std::env::temp_dir)
            }
            #[cfg(not(windows))]
            {
                std::env::temp_dir()
            }
        };
        let stage_dir = base_dir.join(format!(
            "grdr-connect-live-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&stage_dir);

        let checkin_resp = DeviceCheckinResponse {
            device: Device {
                id: "dev-connect-1".to_owned(),
                hostname: "ws-connect".to_owned(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                install_profile: InstallProfile::User,
                daemon_version: "0.1.0".to_owned(),
                online: true,
                hook_effective: true,
                agents: Vec::new(),
                mcp_servers: Vec::new(),
                artifacts: Vec::new(),
                user_id: None,
                user_display: None,
                last_seen: now_ts,
                public_key: None,
                last_refusal: None,
            },
            packs: Vec::new(),
            grants: Vec::new(),
            kill_switch: KillSwitchState::Inactive,
            server_time: now_ts,
            trusted_keys: vec![TrustedKeyInfo::general(
                "srv-connect-key-1",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            )],
        };
        let checkin_bytes =
            serde_json::to_vec(&checkin_reply_to_proto(&checkin_resp)).expect("checkin json");
        let ingest_ok = serde_json::to_vec(&IngestBatchResponse {
            accepted: 1,
            findings_created: 0,
        })
        .expect("ingest ok");
        let ingest_partial = serde_json::to_vec(&IngestBatchResponse {
            accepted: 0,
            findings_created: 0,
        })
        .expect("ingest partial");

        let (port, recorded, srv) = spawn_connect_test_server(vec![
            ("200 OK", Vec::new(), checkin_bytes.clone()),
            ("200 OK", Vec::new(), ingest_ok),
            ("200 OK", Vec::new(), ingest_partial),
            ("200 OK", Vec::new(), checkin_bytes.clone()),
        ]);
        let live_url = format!("http://127.0.0.1:{port}");

        let mut st = UplinkWorkerState::with_config(
            stage_dir.clone(),
            UplinkWorkerConfig {
                device_id: "dev-connect-1".to_owned(),
                server_url: Some(live_url.clone()),
                ..UplinkWorkerConfig::default()
            },
            &clock,
        )
        .expect("init worker");
        st.enable_test_http_loopback();

        // Provision outbound auth over IPC without placing tokens in argv.
        let auth_ev = st.handle_command(
            &UplinkCommandFrame {
                command_id: "auth-1".to_owned(),
                action: "configure_auth".to_owned(),
                lane: "decision".to_owned(),
                seq_hint: 0,
                payload: br#"{"enroll_token":"enroll-xyz","bearer_token":"bearer-abc"}"#.to_vec(),
            },
            &clock,
        );
        assert!(auth_ev.degraded_reason.is_empty(), "{auth_ev:?}");

        let checkin_req = serde_json::to_vec(&DeviceCheckinRequest {
            device_id: Some("dev-connect-1".to_owned()),
            hostname: "ws-connect".to_owned(),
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
            device_public_key: None,
            last_refusal: None,
        })
        .expect("req json");

        let ci_ev = st.handle_command(
            &UplinkCommandFrame {
                command_id: "ci-1".to_owned(),
                action: "check_in".to_owned(),
                lane: "decision".to_owned(),
                seq_hint: 0,
                payload: checkin_req.clone(),
            },
            &clock,
        );
        assert!(ci_ev.degraded_reason.is_empty(), "{ci_ev:?}");
        assert_eq!(ci_ev.checkin_blob, checkin_bytes);

        let rcp_bytes = serde_json::to_vec(&DecisionReceipt {
            receipt_id: "rcp-1".to_owned(),
            attempt_id: "att-1".to_owned(),
            session_id: "sess-1".to_owned(),
            device_id: "dev-connect-1".to_owned(),
            agent_name: "claude".to_owned(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "echo hi".to_owned(),
            verdict: Verdict::Allow,
            would_be: None,
            rule_id: None,
            pack_id: None,
            mode_applied: None,
            grant_id: None,
            reason: "ok".to_owned(),
            next_step: String::new(),
            receipt_digest: sha256_hex(b"rcp-1"),
            decided_at: Timestamp::UNIX_EPOCH,
            key_id: None,
            signature: None,
            signature_verified: None,
        })
        .expect("rcp json");
        let flush_1 = serde_json::to_vec(&serde_json::json!({
            "records": [{"seq": 1, "entry_hash_hex": sha256_hex(&rcp_bytes), "payload": rcp_bytes}],
            "server_url": live_url,
        }))
        .expect("flush json");
        let flush_ev = st.handle_command(
            &UplinkCommandFrame {
                command_id: "fl-1".to_owned(),
                action: "flush_spool".to_owned(),
                lane: "decision".to_owned(),
                seq_hint: 1,
                payload: flush_1,
            },
            &clock,
        );
        assert!(flush_ev.degraded_reason.is_empty(), "{flush_ev:?}");
        assert_eq!(flush_ev.durable_through_seq, 1);

        // Partial acceptance (`accepted: 0`) must fail closed and preserve record in queue.
        let rcp_2 = serde_json::to_vec(&DecisionReceipt {
            receipt_id: "rcp-2".to_owned(),
            attempt_id: "att-2".to_owned(),
            session_id: "sess-1".to_owned(),
            device_id: "dev-connect-1".to_owned(),
            agent_name: "claude".to_owned(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "echo two".to_owned(),
            verdict: Verdict::Allow,
            would_be: None,
            rule_id: None,
            pack_id: None,
            mode_applied: None,
            grant_id: None,
            reason: "ok".to_owned(),
            next_step: String::new(),
            receipt_digest: sha256_hex(b"rcp-2"),
            decided_at: Timestamp::UNIX_EPOCH,
            key_id: None,
            signature: None,
            signature_verified: None,
        })
        .expect("rcp 2");
        let flush_2 = serde_json::to_vec(&serde_json::json!({
            "records": [{"seq": 2, "entry_hash_hex": sha256_hex(&rcp_2), "payload": rcp_2}],
            "server_url": live_url,
        }))
        .expect("flush 2");
        let flush_fail = st.handle_command(
            &UplinkCommandFrame {
                command_id: "fl-2".to_owned(),
                action: "flush_spool".to_owned(),
                lane: "decision".to_owned(),
                seq_hint: 2,
                payload: flush_2,
            },
            &clock,
        );
        assert!(!flush_fail.degraded_reason.is_empty());
        assert_eq!(st.durable_through_for(Lane::Decision), 1);

        // Second check_in tick with non-empty server trusted_keys must also succeed cleanly.
        let ci2_ev = st.handle_command(
            &UplinkCommandFrame {
                command_id: "ci-2".to_owned(),
                action: "check_in".to_owned(),
                lane: "decision".to_owned(),
                seq_hint: 0,
                payload: checkin_req.clone(),
            },
            &clock,
        );
        assert!(ci2_ev.degraded_reason.is_empty(), "{ci2_ev:?}");
        assert_eq!(ci2_ev.checkin_blob, checkin_bytes);

        let _ = srv.join();
        let seen = recorded.lock().expect("lock recorded");
        assert_eq!(seen.len(), 4);
        assert!(seen.get(3).is_some_and(
            |r| r.path == "/grdr.api.inventory.v1alpha1.InventoryService/DeviceCheckin"
        ));
        let first = seen.first().expect("first request");
        assert_eq!(
            first.path,
            "/grdr.api.inventory.v1alpha1.InventoryService/DeviceCheckin"
        );
        assert_eq!(
            first.headers.get("authorization").map(String::as_str),
            Some("Bearer bearer-abc")
        );
        assert_eq!(
            first
                .headers
                .get("x-guardrails-enroll-token")
                .map(String::as_str),
            Some("enroll-xyz")
        );
        assert!(!first.body.is_empty());
        let second = seen.get(1).expect("second request");
        assert_eq!(
            second.path,
            "/grdr.api.verdict.v1alpha1.VerdictService/IngestBatch"
        );

        // With pinned FleetTrustAnchor active, unsigned Connect reply MUST still fail closed (no downgrade).
        let fleet_kp = SigningKeypair::generate().expect("fleet kp");
        let resp_kp = SigningKeypair::generate().expect("resp kp");
        let r_cert = ResponseKeyCertificate::issue(
            &fleet_kp,
            "dep-live",
            "cell-0",
            &resp_kp,
            now_s.saturating_sub(60),
            now_s.saturating_add(3600),
        )
        .expect("rcert");
        let mut keys = BTreeMap::new();
        keys.insert(fleet_kp.key_id().to_owned(), fleet_kp.public_key_b64());
        let anchor = FleetTrustAnchor {
            deployment_id: "dep-live".to_owned(),
            fleet_public_keys: keys,
        };
        let (p2, _, s2) =
            spawn_connect_test_server(vec![("200 OK", Vec::new(), checkin_bytes.clone())]);
        let dev_kp = SigningKeypair::generate().expect("dev kp");
        let tr_kp = SigningKeypair::generate().expect("tr kp");
        let t_cert = TransportKeyCertificate::issue(
            &dev_kp,
            "dev-connect-1",
            "dep-live",
            &tr_kp,
            now_s,
            3600,
        )
        .expect("tcert");
        let signer = EphemeralTransportSigner::new_verified_against_device(
            tr_kp,
            t_cert,
            &dev_kp.public_key_b64(),
            now_s,
        )
        .expect("signer");
        let mut pinned_st = UplinkWorkerState::with_config(
            stage_dir.join("pinned"),
            UplinkWorkerConfig {
                device_id: "dev-connect-1".to_owned(),
                server_url: Some(format!("http://127.0.0.1:{p2}")),
                pinned_anchor: Some(anchor),
                transport_signer: Some(signer.clone()),
                ..UplinkWorkerConfig::default()
            },
            &clock,
        )
        .expect("pinned worker");
        pinned_st.enable_test_http_loopback();
        let checkin_req_sig = checkin_req.clone();
        let downgrade_ev = pinned_st.handle_command(
            &UplinkCommandFrame {
                command_id: "pinned-unsigned".to_owned(),
                action: "check_in".to_owned(),
                lane: "decision".to_owned(),
                seq_hint: 0,
                payload: checkin_req,
            },
            &clock,
        );
        assert!(
            downgrade_ev.degraded_reason.contains("GRDR-UPLINK-0006"),
            "unsigned reply with pinned anchor must fail closed: {downgrade_ev:?}"
        );

        // Live signed RFC 9421 + x-grdr-checkin-signature response passes verification over HTTP.
        let req_nonce = grdr_wire::generate_nonce().expect("nonce");
        let target_url =
            "http://127.0.0.1:0/grdr.api.inventory.v1alpha1.InventoryService/DeviceCheckin"
                .to_string();
        let pre_hdrs = signer
            .sign_request(
                "POST",
                &target_url,
                &checkin_req_sig,
                RequestKind::CheckIn,
                now_s,
                Some(&req_nonce),
            )
            .expect("sign req");
        let rcert_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&r_cert).expect("cert json"),
        );
        let (sc_cd, sc_sin, sc_sig) = sign_fleet_response(
            &resp_kp,
            Some(&r_cert),
            &pre_hdrs.request_sig_digest_b64,
            &checkin_bytes,
            now_s,
        )
        .expect("sign resp");
        let body_sig = sign_checkin_reply(&resp_kp, &checkin_bytes);
        let (p3, _, s3) = spawn_connect_test_server(vec![(
            "200 OK",
            vec![
                ("content-digest", sc_cd),
                ("signature-input", sc_sin),
                ("signature", sc_sig),
                ("grdr-response-cert", rcert_b64.clone()),
                ("x-grdr-server-time", now_s.to_string()),
                ("x-grdr-checkin-signature", body_sig.clone()),
            ],
            checkin_bytes.clone(),
        )]);
        let signed_dir = serde_json::to_vec(&serde_json::json!({
            "server_url": format!("http://127.0.0.1:{p3}"),
            "request_json": checkin_req_sig,
            "request_headers": pre_hdrs,
        }))
        .expect("signed directive");
        let signed_ev = pinned_st.handle_command(
            &UplinkCommandFrame {
                command_id: "pinned-signed".to_owned(),
                action: "check_in".to_owned(),
                lane: "decision".to_owned(),
                seq_hint: 0,
                payload: signed_dir,
            },
            &clock,
        );
        assert!(signed_ev.degraded_reason.is_empty(), "{signed_ev:?}");
        assert_eq!(signed_ev.checkin_blob, checkin_bytes);
        assert_eq!(signed_ev.checkin_signature_b64, body_sig);
        assert_eq!(signed_ev.checkin_response_cert_b64, rcert_b64);
        assert!(signed_ev.durable_through_hash.is_empty());
        let _ = s3.join();
        let _ = s2.join();
        let _ = std::fs::remove_dir_all(&stage_dir);
    }
}
