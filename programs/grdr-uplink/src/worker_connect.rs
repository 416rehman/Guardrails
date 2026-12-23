// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Standard `grdr-server` Connect JSON validation and IPC outbound credential decoding for `grdr-uplink`.

use std::collections::VecDeque;

use grdr_crypto::sha256_hex;
use grdr_proto::api::verdict::IngestBatchResponse;
use grdr_wire::device_request::{CHECKIN_PATH, DEVICE_NOT_ENROLLED, ENROL_DEVICE_PATH};
use grdr_wire::messages::{UplinkCommandFrame, UplinkEventFrame};
use serde_json::Value;

use crate::auth::{
    EphemeralTransportSigner, FleetTrustAnchor, OutboundAuth, RequestKind, ResponseVerifier,
    SignedResponse,
};
use crate::auth_certs::credential_file_max_bytes;
use crate::error::UplinkError;
use crate::lanes::{Lane, WatermarkAdvance};
use crate::rfc9421::Rfc9421RequestHeaders;
use crate::watermark::WatermarkTracker;
use crate::worker_http::{LiveEnv, checkin_unverified};
use crate::worker_pool::WorkerHttpPool;
use crate::worker_verify::{CheckInDirective, check_and_record_replay, degraded_event};
use crate::worker_wire::{
    append_rpc_path, build_bound_request_headers, extract_signed_response_headers,
};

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

pub(crate) fn configure_auth(
    cmd: &UplinkCommandFrame,
    outbound_auth: &mut OutboundAuth,
    durable_through_seq: u64,
    last_hash_hex: &str,
) -> UplinkEventFrame {
    match decode_configure_auth_payload(&cmd.payload) {
        Ok(auth) => {
            *outbound_auth = auth;
            UplinkEventFrame {
                command_id: cmd.command_id.clone(),
                ack_lane: "auth-configured".to_string(),
                durable_through_seq,
                durable_through_hash: last_hash_hex.to_string(),
                checkin_blob: Vec::new(),
                staged_manifest_path: String::new(),
                degraded_reason: String::new(),
                ..UplinkEventFrame::default()
            }
        }
        Err(err) => degraded_event(&cmd.command_id, &cmd.lane, durable_through_seq, &err),
    }
}

pub(crate) fn configure_transport(
    cmd: &UplinkCommandFrame,
    device_id: &str,
    anchor: Option<&FleetTrustAnchor>,
    transport_signer: &mut Option<EphemeralTransportSigner>,
    durable_through_seq: u64,
) -> UplinkEventFrame {
    let result = anchor
        .ok_or_else(|| UplinkError::CertificateInvalid {
            reason: "transport provisioning requires a pinned fleet anchor".into(),
        })
        .and_then(|anchor| {
            EphemeralTransportSigner::from_ipc(&cmd.payload, device_id, &anchor.deployment_id)
        });
    match result {
        Ok(signer) => {
            *transport_signer = Some(signer);
            UplinkEventFrame {
                command_id: cmd.command_id.clone(),
                ack_lane: "transport-configured".into(),
                ..UplinkEventFrame::default()
            }
        }
        Err(err) => degraded_event(&cmd.command_id, &cmd.lane, durable_through_seq, &err),
    }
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

pub(crate) fn post_checkin(
    pool: &WorkerHttpPool,
    client: &reqwest::Client,
    env: LiveEnv<'_>,
    directive: &CheckInDirective,
    verifier: &mut ResponseVerifier,
    seen_digests: &mut VecDeque<String>,
    default_server_url: Option<&str>,
) -> Result<(reqwest::header::HeaderMap, Vec<u8>, Rfc9421RequestHeaders), UplinkError> {
    let target = append_rpc_path(&directive.server_url, CHECKIN_PATH)?;
    let request = build_bound_request_headers(
        directive.request_headers.as_ref(),
        env.signer,
        RequestKind::CheckIn,
        &target,
        &directive.request_json,
        env.now_wall_s,
    )?;
    let (status, headers, body) = pool.post_bounded_json_response(
        client,
        &target,
        &directive.request_json,
        &request,
        &OutboundAuth::default(),
    )?;
    let may_enrol = directive.allow_enrol
        && !request_is_leaving(&directive.request_json)
        && enrolment_destination_matches(default_server_url, &target);
    if status.is_success() {
        if may_enrol
            && let (Some(signer), Some(token)) = (env.signer, &env.outbound_auth.enroll_token)
        {
            verify_intermediate_reply(
                verifier,
                seen_digests,
                &request,
                &headers,
                &body,
                env.now_wall_s,
                env.now_mono_ms,
            )?;
            return send_enrolment_request(pool, client, env, directive, signer, token);
        }
        return Ok((headers, body, request));
    }
    if status == reqwest::StatusCode::NOT_FOUND
        && may_enrol
        && let (Some(signer), Some(token)) = (env.signer, &env.outbound_auth.enroll_token)
    {
        verify_intermediate_reply(
            verifier,
            seen_digests,
            &request,
            &headers,
            &body,
            env.now_wall_s,
            env.now_mono_ms,
        )?;
        if !enrolment_required(&body) {
            return Err(UplinkError::AckUnverified {
                reason: "fleet response did not authorize device enrollment".to_owned(),
            });
        }
        return send_enrolment_request(pool, client, env, directive, signer, token);
    }
    Err(UplinkError::from_response(status, &headers))
}

fn verify_intermediate_reply(
    verifier: &mut ResponseVerifier,
    seen_digests: &mut VecDeque<String>,
    request: &Rfc9421RequestHeaders,
    headers: &reqwest::header::HeaderMap,
    body: &[u8],
    now_wall_s: i64,
    now_mono_ms: u64,
) -> Result<(), UplinkError> {
    let proof = extract_signed_response_headers(headers)?;
    verifier.verify_response(
        request,
        &SignedResponse {
            content_digest: &proof.content_digest,
            signature_input: &proof.signature_input,
            signature: &proof.signature,
            response_cert: proof.response_cert.as_ref(),
            server_time_unix_s: proof.server_time_unix_s,
            body,
        },
        now_wall_s,
        now_mono_ms,
    )?;
    check_and_record_replay(seen_digests, &request.request_sig_digest_b64)
}

fn send_enrolment_request(
    pool: &WorkerHttpPool,
    client: &reqwest::Client,
    env: LiveEnv<'_>,
    directive: &CheckInDirective,
    signer: &EphemeralTransportSigner,
    token: &str,
) -> Result<(reqwest::header::HeaderMap, Vec<u8>, Rfc9421RequestHeaders), UplinkError> {
    let target = append_rpc_path(&directive.server_url, ENROL_DEVICE_PATH)?;
    let nonce = grdr_wire::generate_nonce().map_err(checkin_unverified)?;
    let request = signer.sign_enrolment(
        &target,
        &directive.request_json,
        env.now_wall_s,
        &nonce,
        token,
    )?;
    let auth = OutboundAuth {
        enroll_token: Some(token.to_owned()),
        bearer_token: None,
    };
    let (headers, body) =
        pool.post_bounded_json(client, &target, &directive.request_json, &request, &auth)?;
    Ok((headers, body, request))
}

pub(crate) fn request_is_leaving(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("leaving").and_then(Value::as_bool))
        == Some(true)
}

fn enrolment_destination_matches(configured_url: Option<&str>, checkin_url: &str) -> bool {
    checkin_url.starts_with("https://")
        && configured_url.is_some_and(|origin| {
            append_rpc_path(origin, CHECKIN_PATH).is_ok_and(|url| url == checkin_url)
        })
}

fn enrolment_required(body: &[u8]) -> bool {
    let Ok(error) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    error.get("code").and_then(Value::as_str) == Some("not_found")
        && error
            .get("details")
            .and_then(Value::as_array)
            .is_some_and(|details| {
                details.iter().any(|detail| {
                    detail.get("type").and_then(Value::as_str)
                        == Some("grdr.common.v1alpha1.ErrorDetail")
                        && detail.pointer("/debug/code").and_then(Value::as_str)
                            == Some(DEVICE_NOT_ENROLLED)
                })
            })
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
    use grdr_os_clock::{ManualClock, SystemClock};
    use grdr_wire::checkin_reply::{checkin_reply_to_proto, sign_checkin_reply};
    use grdr_wire::messages::UplinkCommandFrame;
    use jiff::Timestamp;

    use crate::auth::{
        EphemeralTransportSigner, FleetTrustAnchor, RequestKind, ResponseKeyCertificate,
        TransportKeyCertificate, sign_fleet_response,
    };
    use crate::worker::{UplinkWorkerConfig, UplinkWorkerState};

    #[test]
    fn enrolment_requires_the_configured_https_destination() {
        let origin = "https://fleet.example";
        let checkin = append_rpc_path(origin, CHECKIN_PATH).unwrap();
        let other = append_rpc_path("https://other.example", CHECKIN_PATH).unwrap();
        let http_origin = "http://fleet.example";
        let http = append_rpc_path(http_origin, CHECKIN_PATH).unwrap();
        assert!(enrolment_destination_matches(Some(origin), &checkin));
        assert!(!enrolment_destination_matches(Some(origin), &other));
        assert!(!enrolment_destination_matches(Some(http_origin), &http));
        assert!(!enrolment_destination_matches(None, &checkin));
    }

    #[test]
    fn enrolment_requires_the_fleet_error_code() {
        let error = |code: &str| {
            serde_json::to_vec(&serde_json::json!({
                "code": "not_found",
                "details": [{
                    "type": "grdr.common.v1alpha1.ErrorDetail",
                    "debug": {"code": code}
                }]
            }))
            .unwrap()
        };
        assert!(enrolment_required(&error(DEVICE_NOT_ENROLLED)));
        assert!(!enrolment_required(&error("GRDR-API-0404")));
        assert!(!enrolment_required(b"{}"));
    }

    #[derive(Debug)]
    struct RecordedReq {
        path: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    type MockHttpResponse = (&'static str, Vec<(&'static str, String)>, Vec<u8>);

    fn serve_recorded_http<S: std::io::Read + std::io::Write>(
        mut sock: S,
        status: &'static str,
        extra_headers: Vec<(&'static str, String)>,
        resp_body: Vec<u8>,
        rec_ref: &Arc<Mutex<Vec<RecordedReq>>>,
    ) {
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
            let hdr_str = String::from_utf8_lossy(raw.get(..he.saturating_sub(4)).unwrap_or(&[]));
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
            for (status, extra_headers, resp_body) in responses {
                let Ok((sock, _)) = listener.accept() else {
                    break;
                };
                serve_recorded_http(sock, status, extra_headers, resp_body, &rec_ref);
            }
        });
        (port, recorded, handle)
    }

    fn spawn_connect_tls_test_server<F>(
        count: usize,
        responder: F,
    ) -> (
        u16,
        String,
        Arc<Mutex<Vec<RecordedReq>>>,
        std::thread::JoinHandle<()>,
    )
    where
        F: Fn(usize, &RecordedReq) -> MockHttpResponse + Send + 'static,
    {
        const LEAF_DER: &[u8] = include_bytes!("../tests/fixtures/test-leaf.der");
        const LEAF_KEY_DER: &[u8] = include_bytes!("../tests/fixtures/test-leaf.key.der");
        let leaf_pin =
            crate::tls_pin::extract_x509_spki_sha256_hex(LEAF_DER).expect("leaf spki pin");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(LEAF_KEY_DER.to_vec()),
        );
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .with_no_client_auth()
                .with_single_cert(
                    vec![rustls::pki_types::CertificateDer::from(LEAF_DER.to_vec())],
                    key,
                )
                .expect("server cert"),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind tls loopback");
        let port = listener.local_addr().expect("addr").port();
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec_ref = Arc::clone(&recorded);
        let handle = std::thread::spawn(move || {
            for idx in 0..count {
                let Ok((sock, _)) = listener.accept() else {
                    break;
                };
                let Ok(conn) = rustls::ServerConnection::new(Arc::clone(&config)) else {
                    break;
                };
                let mut tls = rustls::StreamOwned::new(conn, sock);
                serve_recorded_http_dynamic(&mut tls, idx, &responder, &rec_ref);
            }
        });
        (port, leaf_pin, recorded, handle)
    }

    fn serve_recorded_http_dynamic<S: std::io::Read + std::io::Write, F>(
        sock: &mut S,
        idx: usize,
        responder: &F,
        rec_ref: &Arc<Mutex<Vec<RecordedReq>>>,
    ) where
        F: Fn(usize, &RecordedReq) -> MockHttpResponse,
    {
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
        let he = hdr_end.unwrap_or(raw.len());
        let hdr_str = String::from_utf8_lossy(raw.get(..he.saturating_sub(4)).unwrap_or(&[]));
        let mut lines = hdr_str.lines();
        let first = lines.next().unwrap_or("");
        let path = first.split_whitespace().nth(1).unwrap_or("").to_owned();
        let mut hmap = BTreeMap::new();
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                hmap.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let req = RecordedReq {
            path,
            headers: hmap,
            body: raw
                .get(he..he.saturating_add(content_len))
                .unwrap_or(&[])
                .to_vec(),
        };
        let (status, extra_headers, resp_body) = responder(idx, &req);
        if let Ok(mut guard) = rec_ref.lock() {
            guard.push(req);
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

    #[test]
    fn live_connect_roundtrip_omits_enrollment_tokens_and_verifies_signed_replies() {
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
            tls_pins: Vec::new(),
            enrolment: None,
            org_intel_packs: Vec::new(),
        };
        let checkin_bytes =
            serde_json::to_vec(&checkin_reply_to_proto(&checkin_resp)).expect("checkin json");
        let ingest_ok = serde_json::to_vec(&IngestBatchResponse {
            accepted: 1,
            findings_created: 0,
        })
        .expect("ingest ok");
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
            deployment_root: crate::deployment_root::DeploymentRootPin::Unpinned,
        };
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

        let (port, recorded, srv) = spawn_connect_test_server(vec![
            ("200 OK", Vec::new(), checkin_bytes.clone()),
            ("200 OK", Vec::new(), ingest_ok),
        ]);
        let live_url = format!("http://127.0.0.1:{port}");

        let mut st = UplinkWorkerState::with_config(
            stage_dir.clone(),
            UplinkWorkerConfig {
                device_id: "dev-connect-1".to_owned(),
                server_url: Some(live_url.clone()),
                pinned_anchor: Some(anchor),
                transport_signer: Some(signer.clone()),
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
            server_tls: None,
            leaving: false,
            inventory_delta: None,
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
        assert!(
            ci_ev.degraded_reason.contains("GRDR-UPLINK-0006"),
            "{ci_ev:?}"
        );
        assert!(ci_ev.checkin_blob.is_empty());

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
            claimed_session_id: None,
            root_session_id: None,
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
        assert!(
            flush_ev.degraded_reason.contains("GRDR-UPLINK-0006"),
            "{flush_ev:?}"
        );
        assert_eq!(flush_ev.durable_through_seq, 0);
        assert_eq!(st.retained_unacked_count(), 1);

        let _ = srv.join();
        let seen = recorded.lock().expect("lock recorded");
        assert_eq!(seen.len(), 2);
        let first = seen.first().expect("first request");
        assert_eq!(
            first.path,
            "/grdr.api.inventory.v1alpha1.InventoryService/DeviceCheckin"
        );
        assert_eq!(first.headers.get("authorization").map(String::as_str), None);
        assert_eq!(
            first
                .headers
                .get("x-guardrails-enroll-token")
                .map(String::as_str),
            None
        );
        assert!(!first.body.is_empty());
        assert!(first.headers.contains_key("signature"));
        let second = seen.get(1).expect("second request");
        assert_eq!(
            second.path,
            "/grdr.api.verdict.v1alpha1.VerdictService/IngestBatch"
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
                &checkin_req,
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
            "request_json": checkin_req,
            "request_headers": pre_hdrs,
        }))
        .expect("signed directive");
        let signed_ev = st.handle_command(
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
        let _ = std::fs::remove_dir_all(&stage_dir);
    }

    #[test]
    fn post_checkin_with_enroll_token_re_enrols_released_and_rejects_still_admitted_over_https() {
        use grdr_model::DeviceEnrolment;
        use grdr_model::enrolment::DeviceAdmission;

        let clock = SystemClock::new();
        let now_ts = grdr_os_clock::Clock::now_wall(&clock).expect("now");
        let now_s = now_ts.as_second();
        let stage_base = {
            #[cfg(windows)]
            {
                ["LOCALAPPDATA", "USERPROFILE"]
                    .into_iter()
                    .find_map(|key| std::env::var_os(key).map(std::path::PathBuf::from))
                    .unwrap_or_else(std::env::temp_dir)
            }
            #[cfg(not(windows))]
            {
                std::env::temp_dir()
            }
        };
        let stage_dir = stage_base.join(format!(
            "grdr-connect-reenrol-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&stage_dir);

        let fleet_kp = SigningKeypair::generate().expect("fleet kp");
        let resp_kp = SigningKeypair::generate().expect("resp kp");
        let r_cert = ResponseKeyCertificate::issue(
            &fleet_kp,
            "dep-reenrol",
            "cell-0",
            &resp_kp,
            now_s.saturating_sub(60),
            now_s.saturating_add(3600),
        )
        .expect("rcert");
        let rcert_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&r_cert).expect("cert json"),
        );
        let dev_kp = SigningKeypair::generate().expect("dev kp");
        let tr_kp = SigningKeypair::generate().expect("tr kp");
        let t_cert = TransportKeyCertificate::issue(
            &dev_kp,
            "dev-reenrol-1",
            "dep-reenrol",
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

        let make_reply = move |admission: DeviceAdmission, req: &RecordedReq| -> MockHttpResponse {
            let resp = DeviceCheckinResponse {
                device: Device {
                    id: "dev-reenrol-1".to_owned(),
                    hostname: "ws-reenrol".to_owned(),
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
                trusted_keys: Vec::new(),
                tls_pins: Vec::new(),
                org_intel_packs: Vec::new(),
                enrolment: Some(DeviceEnrolment {
                    org_id: "org-alpha".to_owned(),
                    admission,
                    readers: Vec::new(),
                    locked_rules: Vec::new(),
                }),
            };
            let bytes = serde_json::to_vec(&checkin_reply_to_proto(&resp)).expect("checkin json");
            let req_binding = req
                .headers
                .get(&grdr_wire::fleet_response::HEADER_REQUEST_BINDING.to_ascii_lowercase())
                .map(String::as_str)
                .unwrap_or("");
            let (cd, sin, sig) =
                sign_fleet_response(&resp_kp, Some(&r_cert), req_binding, &bytes, now_s)
                    .expect("sign resp");
            let body_sig = sign_checkin_reply(&resp_kp, &bytes);
            (
                "200 OK",
                vec![
                    ("content-digest", cd),
                    ("signature-input", sin),
                    ("signature", sig),
                    ("grdr-response-cert", rcert_b64.clone()),
                    ("x-grdr-server-time", now_s.to_string()),
                    ("x-grdr-checkin-signature", body_sig),
                ],
                bytes,
            )
        };

        let make_reply_box = make_reply.clone();
        // 9 HTTP exchanges:
        // 0+1: released CHECKIN (200 Released) -> ENROL_DEVICE (200 Admitted)
        // 2+3+4: two routine CHECKINs + an un-authed Join CHECKIN -> CHECKIN only (no ENROL_DEVICE)
        // 5+6: per-join configure_auth on force-left machine CHECKIN (200 Admitted) -> ENROL_DEVICE (403 Refused)
        // 7: routine CHECKIN after 403 refusal -> CHECKIN only (no ENROL_DEVICE)
        // 8: leaving CHECKIN with configure_auth set -> CHECKIN only (no ENROL_DEVICE)
        let (port, pin, recorded, srv) =
            spawn_connect_tls_test_server(9, move |idx, req| match idx {
                0 => make_reply_box(DeviceAdmission::Released, req),
                1..=5 => make_reply_box(DeviceAdmission::Admitted, req),
                6 => ("403 Forbidden", Vec::new(), b"{}".to_vec()),
                7 => make_reply_box(DeviceAdmission::Admitted, req),
                _ => make_reply_box(DeviceAdmission::Released, req),
            });

        let mut keys = BTreeMap::new();
        keys.insert(fleet_kp.key_id().to_owned(), fleet_kp.public_key_b64());
        let live_url = format!("https://127.0.0.1:{port}");
        let mut st = UplinkWorkerState::with_config(
            stage_dir.clone(),
            UplinkWorkerConfig {
                device_id: "dev-reenrol-1".to_owned(),
                server_url: Some(live_url.clone()),
                pinned_anchor: Some(FleetTrustAnchor {
                    deployment_id: "dep-reenrol".to_owned(),
                    fleet_public_keys: keys,
                    deployment_root: crate::deployment_root::DeploymentRootPin::Unpinned,
                }),
                transport_signer: Some(signer),
                tls_pins: crate::tls_pin::TlsPinPolicy {
                    pinned_spki_sha256: vec![pin],
                    pinned_certs_der: Vec::new(),
                },
                ..UplinkWorkerConfig::default()
            },
            &clock,
        )
        .expect("init worker");

        let configure_join_auth = |st: &mut UplinkWorkerState, id: &str| {
            let auth_ev = st.handle_command(
                &UplinkCommandFrame {
                    command_id: id.to_owned(),
                    action: "configure_auth".to_owned(),
                    lane: "decision".to_owned(),
                    seq_hint: 0,
                    payload: br#"{"enroll_token":"enroll-fresh-key"}"#.to_vec(),
                },
                &clock,
            );
            assert!(auth_ev.degraded_reason.is_empty(), "{auth_ev:?}");
        };
        configure_join_auth(&mut st, "auth-reenrol");

        let make_cmd = |intent: grdr_wire::messages::CheckinIntent, leaving: bool| {
            serde_json::to_vec(&grdr_wire::messages::UplinkCheckinCommand {
                intent,
                request: DeviceCheckinRequest {
                    device_id: Some("dev-reenrol-1".to_owned()),
                    hostname: "ws-reenrol".to_owned(),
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
                    server_tls: None,
                    leaving,
                    inventory_delta: None,
                },
            })
            .expect("cmd json")
        };

        // Released machine re-joining proceeds from 200 CHECKIN -> ENROL_DEVICE with enroll_token.
        let reenrol_ev = st.handle_command(
            &UplinkCommandFrame {
                command_id: "ci-reenrol".to_owned(),
                action: "check_in".to_owned(),
                lane: "decision".to_owned(),
                seq_hint: 0,
                payload: make_cmd(grdr_wire::messages::CheckinIntent::Join, false),
            },
            &clock,
        );
        assert!(reenrol_ev.degraded_reason.is_empty(), "{reenrol_ev:?}");

        // Consecutive routine check-ins (and an unconfigured join check-in) never re-hit ENROL_DEVICE.
        for (cid, intent) in [
            ("ci-routine-1", grdr_wire::messages::CheckinIntent::Routine),
            ("ci-routine-2", grdr_wire::messages::CheckinIntent::Routine),
            (
                "ci-unconfigured-join",
                grdr_wire::messages::CheckinIntent::Join,
            ),
        ] {
            let ev = st.handle_command(
                &UplinkCommandFrame {
                    command_id: cid.to_owned(),
                    action: "check_in".to_owned(),
                    lane: "decision".to_owned(),
                    seq_hint: 0,
                    payload: make_cmd(intent, false),
                },
                &clock,
            );
            assert!(ev.degraded_reason.is_empty(), "{cid}: {ev:?}");
            assert!(!ev.checkin_blob.is_empty(), "{cid}");
        }

        // Per-join configure_auth on force-left (still-Admitted) machine goes to ENROL_DEVICE and refuses final 403.
        configure_join_auth(&mut st, "auth-force-left");
        let refused_ev = st.handle_command(
            &UplinkCommandFrame {
                command_id: "ci-force-left".to_owned(),
                action: "check_in".to_owned(),
                lane: "decision".to_owned(),
                seq_hint: 0,
                payload: make_cmd(grdr_wire::messages::CheckinIntent::Join, false),
            },
            &clock,
        );
        assert!(refused_ev.refusal_final, "{refused_ev:?}");
        assert_eq!(refused_ev.error_code, "GRDR-UPLINK-0016");

        let post_refusal_ev = st.handle_command(
            &UplinkCommandFrame {
                command_id: "ci-after-refusal".to_owned(),
                action: "check_in".to_owned(),
                lane: "decision".to_owned(),
                seq_hint: 0,
                payload: make_cmd(grdr_wire::messages::CheckinIntent::Routine, false),
            },
            &clock,
        );
        assert!(
            post_refusal_ev.degraded_reason.is_empty(),
            "{post_refusal_ev:?}"
        );

        // Leaving request does not proceed to ENROL_DEVICE even if enroll_token is set.
        configure_join_auth(&mut st, "auth-leave");
        let leave_ev = st.handle_command(
            &UplinkCommandFrame {
                command_id: "ci-leave".to_owned(),
                action: "check_in".to_owned(),
                lane: "decision".to_owned(),
                seq_hint: 0,
                payload: make_cmd(grdr_wire::messages::CheckinIntent::Leave, true),
            },
            &clock,
        );
        assert!(leave_ev.degraded_reason.is_empty(), "{leave_ev:?}");

        let _ = srv.join();
        let seen = recorded.lock().expect("lock recorded");
        assert_eq!(seen.len(), 9);
        assert_eq!(seen[0].path, CHECKIN_PATH);
        assert_eq!(
            seen[0].headers.get("x-guardrails-enroll-token"),
            None,
            "initial check-in never carries enroll_token"
        );
        assert_eq!(seen[1].path, ENROL_DEVICE_PATH);
        assert_eq!(
            seen[1]
                .headers
                .get("x-guardrails-enroll-token")
                .map(String::as_str),
            Some("enroll-fresh-key")
        );
        assert_eq!(seen[2].path, CHECKIN_PATH);
        assert_eq!(seen[3].path, CHECKIN_PATH);
        assert_eq!(seen[4].path, CHECKIN_PATH);
        assert_eq!(seen[5].path, CHECKIN_PATH);
        assert_eq!(seen[6].path, ENROL_DEVICE_PATH);
        assert_eq!(
            seen[6]
                .headers
                .get("x-guardrails-enroll-token")
                .map(String::as_str),
            Some("enroll-fresh-key")
        );
        assert_eq!(seen[7].path, CHECKIN_PATH);
        assert_eq!(seen[8].path, CHECKIN_PATH);
        let _ = std::fs::remove_dir_all(&stage_dir);
    }

    #[test]
    fn routine_checkin_never_redirects_to_enrol_while_token_is_in_memory() {
        use grdr_model::DeviceEnrolment;
        use grdr_model::enrolment::DeviceAdmission;

        let clock = SystemClock::new();
        let now_ts = grdr_os_clock::Clock::now_wall(&clock).expect("now");
        let now_s = now_ts.as_second();
        let stage_base = {
            #[cfg(windows)]
            {
                ["LOCALAPPDATA", "USERPROFILE"]
                    .into_iter()
                    .find_map(|key| std::env::var_os(key).map(std::path::PathBuf::from))
                    .unwrap_or_else(std::env::temp_dir)
            }
            #[cfg(not(windows))]
            {
                std::env::temp_dir()
            }
        };
        let stage_dir = stage_base.join(format!(
            "grdr-connect-routine-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&stage_dir);

        let fleet_kp = SigningKeypair::generate().expect("fleet kp");
        let resp_kp = SigningKeypair::generate().expect("resp kp");
        let r_cert = ResponseKeyCertificate::issue(
            &fleet_kp,
            "dep-routine",
            "cell-0",
            &resp_kp,
            now_s.saturating_sub(60),
            now_s.saturating_add(3600),
        )
        .expect("rcert");
        let rcert_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&r_cert).expect("cert json"),
        );
        let dev_kp = SigningKeypair::generate().expect("dev kp");
        let tr_kp = SigningKeypair::generate().expect("tr kp");
        let t_cert = TransportKeyCertificate::issue(
            &dev_kp,
            "dev-routine-1",
            "dep-routine",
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

        let sign_reply =
            move |status: &'static str, bytes: Vec<u8>, req: &RecordedReq| -> MockHttpResponse {
                let req_binding = req
                    .headers
                    .get(&grdr_wire::fleet_response::HEADER_REQUEST_BINDING.to_ascii_lowercase())
                    .map(String::as_str)
                    .unwrap_or("");
                let (cd, sin, sig) =
                    sign_fleet_response(&resp_kp, Some(&r_cert), req_binding, &bytes, now_s)
                        .expect("sign resp");
                let body_sig = sign_checkin_reply(&resp_kp, &bytes);
                (
                    status,
                    vec![
                        ("content-digest", cd),
                        ("signature-input", sin),
                        ("signature", sig),
                        ("grdr-response-cert", rcert_b64.clone()),
                        ("x-grdr-server-time", now_s.to_string()),
                        ("x-grdr-checkin-signature", body_sig),
                    ],
                    bytes,
                )
            };
        let make_ok = {
            let sign_reply = sign_reply.clone();
            move |req: &RecordedReq| {
                let resp = DeviceCheckinResponse {
                    device: Device {
                        id: "dev-routine-1".to_owned(),
                        hostname: "ws-routine".to_owned(),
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
                    trusted_keys: Vec::new(),
                    tls_pins: Vec::new(),
                    org_intel_packs: Vec::new(),
                    enrolment: Some(DeviceEnrolment {
                        org_id: "org-alpha".to_owned(),
                        admission: DeviceAdmission::Admitted,
                        readers: Vec::new(),
                        locked_rules: Vec::new(),
                    }),
                };
                let bytes =
                    serde_json::to_vec(&checkin_reply_to_proto(&resp)).expect("checkin json");
                sign_reply("200 OK", bytes, req)
            }
        };
        let make_404 = move |req: &RecordedReq| {
            let body = serde_json::to_vec(&serde_json::json!({
                "code": "not_found",
                "details": [{
                    "type": "grdr.common.v1alpha1.ErrorDetail",
                    "debug": {"code": DEVICE_NOT_ENROLLED}
                }]
            }))
            .expect("404 json");
            sign_reply("404 Not Found", body, req)
        };

        let (port, pin, recorded, srv) =
            spawn_connect_tls_test_server(6, move |idx, req| match idx {
                0 | 1 | 3..=5 => make_ok(req),
                2 => make_404(req),
                _ => make_ok(req),
            });

        let mut keys = BTreeMap::new();
        keys.insert(fleet_kp.key_id().to_owned(), fleet_kp.public_key_b64());
        let live_url = format!("https://127.0.0.1:{port}");
        let mut st = UplinkWorkerState::with_config(
            stage_dir.clone(),
            UplinkWorkerConfig {
                device_id: "dev-routine-1".to_owned(),
                server_url: Some(live_url),
                pinned_anchor: Some(FleetTrustAnchor {
                    deployment_id: "dep-routine".to_owned(),
                    fleet_public_keys: keys,
                    deployment_root: crate::deployment_root::DeploymentRootPin::Unpinned,
                }),
                transport_signer: Some(signer),
                tls_pins: crate::tls_pin::TlsPinPolicy {
                    pinned_spki_sha256: vec![pin],
                    pinned_certs_der: Vec::new(),
                },
                ..UplinkWorkerConfig::default()
            },
            &clock,
        )
        .expect("init worker");

        let auth_ev = st.handle_command(
            &UplinkCommandFrame {
                command_id: "auth-routine".to_owned(),
                action: "configure_auth".to_owned(),
                lane: "decision".to_owned(),
                seq_hint: 0,
                payload: br#"{"enroll_token":"enroll-active-key"}"#.to_vec(),
            },
            &clock,
        );
        assert!(auth_ev.degraded_reason.is_empty(), "{auth_ev:?}");

        let make_cmd = |intent: grdr_wire::messages::CheckinIntent| {
            serde_json::to_vec(&grdr_wire::messages::UplinkCheckinCommand {
                intent,
                request: DeviceCheckinRequest {
                    device_id: Some("dev-routine-1".to_owned()),
                    hostname: "ws-routine".to_owned(),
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
                    server_tls: None,
                    leaving: false,
                    inventory_delta: None,
                },
            })
            .expect("cmd json")
        };

        // Two Routine check-ins while enroll_token is set must hit CHECKIN_PATH only and leave the key intact.
        for cid in ["routine-before-1", "routine-before-2"] {
            let ev = st.handle_command(
                &UplinkCommandFrame {
                    command_id: cid.to_owned(),
                    action: "check_in".to_owned(),
                    lane: "decision".to_owned(),
                    seq_hint: 0,
                    payload: make_cmd(grdr_wire::messages::CheckinIntent::Routine),
                },
                &clock,
            );
            assert!(ev.degraded_reason.is_empty(), "{cid}: {ev:?}");
        }

        // The Join check-in still finds the preserved token and enrols on 404.
        let join_ev = st.handle_command(
            &UplinkCommandFrame {
                command_id: "join-1".to_owned(),
                action: "check_in".to_owned(),
                lane: "decision".to_owned(),
                seq_hint: 0,
                payload: make_cmd(grdr_wire::messages::CheckinIntent::Join),
            },
            &clock,
        );
        assert!(join_ev.degraded_reason.is_empty(), "{join_ev:?}");

        // Consecutive routine check-ins after enrolment hit CHECKIN_PATH only.
        for cid in ["routine-after-1", "routine-after-2"] {
            let ev = st.handle_command(
                &UplinkCommandFrame {
                    command_id: cid.to_owned(),
                    action: "check_in".to_owned(),
                    lane: "decision".to_owned(),
                    seq_hint: 0,
                    payload: make_cmd(grdr_wire::messages::CheckinIntent::Routine),
                },
                &clock,
            );
            assert!(ev.degraded_reason.is_empty(), "{cid}: {ev:?}");
        }

        let _ = srv.join();
        let seen = recorded.lock().expect("lock recorded");
        assert_eq!(seen.len(), 6);
        assert_eq!(seen[0].path, CHECKIN_PATH);
        assert_eq!(seen[1].path, CHECKIN_PATH);
        assert_eq!(seen[2].path, CHECKIN_PATH);
        assert_eq!(seen[3].path, ENROL_DEVICE_PATH);
        assert_eq!(seen[4].path, CHECKIN_PATH);
        assert_eq!(seen[5].path, CHECKIN_PATH);
        let _ = std::fs::remove_dir_all(&stage_dir);
    }

    /// A staging directory must sit under a folder only this user owns; on Windows the system
    /// temp folder is not one.
    fn private_stage_base() -> std::path::PathBuf {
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
    }

    #[test]
    fn server_backpressure_defers_the_batch_and_keeps_it_queued() {
        let clock = ManualClock::new(Timestamp::now(), std::time::Duration::from_secs(60));
        let stage_dir = private_stage_base().join(format!(
            "grdr-connect-retry-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&stage_dir);
        let now_s = grdr_os_clock::Clock::now_wall(&clock)
            .expect("now")
            .as_second();
        let fleet_kp = SigningKeypair::generate().expect("fleet kp");
        let mut keys = BTreeMap::new();
        keys.insert(fleet_kp.key_id().to_owned(), fleet_kp.public_key_b64());
        let anchor = FleetTrustAnchor {
            deployment_id: "dep-retry".to_owned(),
            fleet_public_keys: keys,
            deployment_root: crate::deployment_root::DeploymentRootPin::Unpinned,
        };
        let dev_kp = SigningKeypair::generate().expect("dev kp");
        let tr_kp = SigningKeypair::generate().expect("tr kp");
        let t_cert = TransportKeyCertificate::issue(
            &dev_kp,
            "dev-retry-1",
            "dep-retry",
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
        let (port, recorded, srv) = spawn_connect_test_server(vec![
            (
                "429 Too Many Requests",
                vec![("Retry-After", "5".to_owned())],
                br#"{"code":"resource_exhausted"}"#.to_vec(),
            ),
            (
                "503 Service Unavailable",
                Vec::new(),
                br#"{"code":"unavailable"}"#.to_vec(),
            ),
        ]);
        let live_url = format!("http://127.0.0.1:{port}");
        let mut st = UplinkWorkerState::with_config(
            stage_dir.clone(),
            UplinkWorkerConfig {
                device_id: "dev-retry-1".to_owned(),
                server_url: Some(live_url.clone()),
                pinned_anchor: Some(anchor),
                transport_signer: Some(signer),
                ..UplinkWorkerConfig::default()
            },
            &clock,
        )
        .expect("init worker");
        st.enable_test_http_loopback();
        let auth_ev = st.handle_command(
            &UplinkCommandFrame {
                command_id: "auth-1".to_owned(),
                action: "configure_auth".to_owned(),
                lane: "decision".to_owned(),
                seq_hint: 0,
                payload: br#"{"bearer_token":"bearer-abc"}"#.to_vec(),
            },
            &clock,
        );
        assert!(auth_ev.degraded_reason.is_empty(), "{auth_ev:?}");

        let rcp = serde_json::to_vec(&DecisionReceipt {
            receipt_id: "rcp-retry".to_owned(),
            attempt_id: "att-retry".to_owned(),
            claimed_session_id: None,
            root_session_id: None,
            session_id: "sess-retry".to_owned(),
            device_id: "dev-retry-1".to_owned(),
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
            receipt_digest: sha256_hex(b"rcp-retry"),
            decided_at: Timestamp::UNIX_EPOCH,
            key_id: None,
            signature: None,
            signature_verified: None,
        })
        .expect("rcp json");
        let flush = serde_json::to_vec(&serde_json::json!({
            "records": [{"seq": 1, "entry_hash_hex": sha256_hex(&rcp), "payload": rcp}],
            "server_url": live_url,
        }))
        .expect("flush json");
        let frame = |id: &str| UplinkCommandFrame {
            command_id: id.to_owned(),
            action: "flush_spool".to_owned(),
            lane: "decision".to_owned(),
            seq_hint: 1,
            payload: flush.clone(),
        };

        let deferred = st.handle_command(&frame("fl-1"), &clock);
        assert!(
            deferred.degraded_reason.starts_with("[GRDR-UPLINK-0019]"),
            "{deferred:?}"
        );
        assert!(deferred.degraded_reason.contains("retry after 5000 ms"));
        assert_eq!(st.durable_through_for(Lane::Decision), 0);

        clock
            .advance(std::time::Duration::from_millis(4_999))
            .expect("advance clock");
        let waiting = st.handle_command(&frame("fl-2"), &clock);
        assert!(
            waiting.degraded_reason.starts_with("[GRDR-UPLINK-0019]"),
            "{waiting:?}"
        );
        assert_eq!(
            recorded.lock().expect("lock recorded").len(),
            1,
            "nothing is resent inside the Retry-After window"
        );

        clock
            .advance(std::time::Duration::from_millis(5_002))
            .expect("advance clock");
        let resent = st.handle_command(&frame("fl-3"), &clock);
        assert!(
            resent.degraded_reason.starts_with("[GRDR-UPLINK-0019]"),
            "{resent:?}"
        );
        assert!(resent.degraded_reason.contains("HTTP 503"));
        assert_eq!(
            resent.durable_through_seq, 0,
            "the batch stays unacknowledged"
        );

        let _ = srv.join();
        assert_eq!(recorded.lock().expect("lock recorded").len(), 2);
        let _ = std::fs::remove_dir_all(&stage_dir);
    }
}
