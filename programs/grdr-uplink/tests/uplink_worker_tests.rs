// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::error::Error;
use std::process::{Child, Command, Stdio};

use grdr_crypto::{SigningKeypair, sha256_hex};
use grdr_ipc_os::proto_io::{DuplexPipe, ProtoIpcStream};
use grdr_model::{
    ActionClass, ArtifactEntry, ArtifactKind, ArtifactScope, ControlPoint, DecisionReceipt,
    DeviceCheckinRequest, InstallProfile, Verdict,
};
use grdr_os_clock::{Clock, SystemClock};
use grdr_uplink::allowlist::AllowEntry;
use grdr_uplink::auth::{
    EphemeralTransportSigner, FleetTrustAnchor, RequestKind, ResponseKeyCertificate,
    TransportKeyCertificate, sign_fleet_response,
};
use grdr_uplink::dialer::NetworkMode;
use grdr_uplink::lanes::Lane;
use grdr_uplink::worker::{UplinkWorkerConfig, UplinkWorkerState};
use grdr_wire::checkin_reply::verify_checkin_reply;
use grdr_wire::frame::{IPC_WIRE_VERSION, WireFrame, WirePayload};
use grdr_wire::generate_nonce;
use grdr_wire::messages::{
    ChannelProfileKind, CreditGrantFrame, EndpointServiceKind, HeartbeatFrame, HelloFrame,
    UplinkCommandFrame,
};
use grdr_wire::peer_auth::{ClientIdentityPolicy, OsPeerClaims, Profile, open};
use jiff::Timestamp;

fn sample_receipt_payload(receipt_id: &str, device_id: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let r = DecisionReceipt {
        receipt_id: receipt_id.to_string(),
        attempt_id: format!("att-{receipt_id}"),
        session_id: "sess-1".to_string(),
        device_id: device_id.to_string(),
        agent_name: "claude".to_string(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: "echo test".to_string(),
        verdict: Verdict::Allow,
        would_be: None,
        rule_id: None,
        pack_id: None,
        mode_applied: None,
        grant_id: None,
        reason: "ok".to_string(),
        next_step: String::new(),
        receipt_digest: sha256_hex(receipt_id.as_bytes()),
        decided_at: Timestamp::UNIX_EPOCH,
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    };
    Ok(serde_json::to_vec(&r)?)
}

fn flush_directive_bytes(
    seq: u64,
    entry_hash_hex: &str,
    payload: Vec<u8>,
    server_url: Option<&str>,
    verified_ack: Option<serde_json::Value>,
) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(serde_json::to_vec(&serde_json::json!({
        "epoch": 1,
        "records": [{
            "seq": seq,
            "entry_hash_hex": entry_hash_hex,
            "payload": payload,
        }],
        "server_url": server_url,
        "verified_ack": verified_ack,
    }))?)
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn uplink_daemon_worker_handles_handshake_heartbeat_credit_flow_and_offline_flush() {
    let res = run_uplink_worker_test();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn uplink_worker_enforces_p8_pinned_acks_multi_chunk_staging_and_isolated_egress() {
    let res = run_uplink_worker_security_checks();
    assert!(res.is_ok(), "{res:?}");
}

fn private_stage_base_dir() -> std::path::PathBuf {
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

fn run_uplink_worker_test() -> Result<(), Box<dyn Error>> {
    let exe = env!("CARGO_BIN_EXE_grdr-uplink");
    let stage = private_stage_base_dir().join(format!("grdr-uplink-it-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&stage);

    let mut child = ChildGuard(
        Command::new(exe)
            .args(["daemon-worker", "--staging-root"])
            .arg(&stage)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let stdin = child.0.stdin.take().ok_or("missing stdin")?;
    let stdout = child.0.stdout.take().ok_or("missing stdout")?;

    let (mut chan, ready) = open(
        ProtoIpcStream::new(DuplexPipe::new(stdout, stdin)),
        &OsPeerClaims::Inherited,
        0,
        &ClientIdentityPolicy {
            profile: Profile::Inherited,
            allowed_server_uids: Vec::new(),
            expected_windows_sids: Vec::new(),
            minimum_integrity_rid: 0,
            require_start_time_before_connect: false,
            require_kernel_peer_token: false,
        },
        HelloFrame {
            protocol_version: IPC_WIRE_VERSION,
            service: EndpointServiceKind::ProviderUplink as i32,
            profile: ChannelProfileKind::Inherited as i32,
            client_nonce: uuid::Uuid::now_v7().as_bytes().to_vec(),
            pid: std::process::id(),
            capabilities: vec!["uplink.v1".to_string()],
        },
        1_048_576,
    )?;
    if ready.protocol_version != IPC_WIRE_VERSION {
        return Err("unexpected uplink ReadyFrame version".into());
    }

    chan.send_frame(WireFrame::with_payload(
        1,
        1,
        WirePayload::Heartbeat(HeartbeatFrame {
            seq: 1,
            monotonic_ms: 100,
            rss_bytes: 0,
            queue_depth: 0,
            epoch: 1,
        }),
    ))?;
    let hb_reply = chan.recv_frame()?;
    let Some(WirePayload::Heartbeat(hb)) = hb_reply.payload else {
        return Err("expected Heartbeat reply from uplink worker".into());
    };
    if hb.rss_bytes == 0 {
        return Err("uplink heartbeat must report non-zero live RSS".into());
    }

    chan.send_frame(WireFrame::with_payload(
        1,
        10,
        WirePayload::UplinkCommand(UplinkCommandFrame {
            command_id: "it-config-auth".to_string(),
            action: "configure_auth".to_string(),
            lane: "decision".to_string(),
            seq_hint: 0,
            payload: br#"{"enroll_token":"enr-it-1","bearer_token":"br-it-1"}"#.to_vec(),
        }),
    ))?;
    let auth_reply = chan.recv_frame()?;
    if !matches!(
        auth_reply.payload,
        Some(WirePayload::UplinkEvent(ref ev)) if ev.ack_lane == "auth-configured" && ev.degraded_reason.is_empty()
    ) {
        return Err(format!("configure_auth over IPC failed: {auth_reply:?}").into());
    }

    let wal_hash = sha256_hex(b"audit-record");
    chan.send_frame(WireFrame::with_payload(
        1,
        2,
        WirePayload::UplinkCommand(UplinkCommandFrame {
            command_id: "it-flush-offline".to_string(),
            action: "flush_spool".to_string(),
            lane: "decision".to_string(),
            seq_hint: 42,
            payload: flush_directive_bytes(
                42,
                &wal_hash,
                sample_receipt_payload("rcp-42", "dev-it")?,
                None,
                None,
            )?,
        }),
    ))?;
    let ev_reply = chan.recv_frame()?;
    let Some(WirePayload::UplinkEvent(ev)) = ev_reply.payload else {
        return Err("expected UplinkEvent reply".into());
    };
    if ev.durable_through_seq != 0
        || !ev.degraded_reason.contains("AckUnverified")
            && !ev.degraded_reason.contains("offline-queued")
    {
        return Err(format!("offline flush must NOT advance durable_through: {ev:?}").into());
    }

    // Raw non-JSON flush_spool directive must fail with GRDR-UPLINK-0001 instead of wrapping raw bytes.
    chan.send_frame(WireFrame::with_payload(
        1,
        3,
        WirePayload::UplinkCommand(UplinkCommandFrame {
            command_id: "it-flush-malformed".to_string(),
            action: "flush_spool".to_string(),
            lane: "decision".to_string(),
            seq_hint: 43,
            payload: b"not-json-directive".to_vec(),
        }),
    ))?;
    let mal_reply = chan.recv_frame()?;
    let Some(WirePayload::UplinkEvent(mal_ev)) = mal_reply.payload else {
        return Err("expected UplinkEvent reply for malformed directive".into());
    };
    if !mal_ev.degraded_reason.contains("GRDR-UPLINK-0001") {
        return Err(
            format!("malformed flush_spool must reject with GRDR-UPLINK-0001: {mal_ev:?}").into(),
        );
    }

    // Exercise >64 frames with explicit CreditGrant replenishment.
    for i in 0..70u64 {
        if i % 16 == 15 {
            chan.send_frame(WireFrame::with_payload(
                0,
                i,
                WirePayload::CreditGrant(CreditGrantFrame { delta: 32 }),
            ))?;
        }
        chan.send_frame(WireFrame::with_payload(
            1,
            i.saturating_add(10),
            WirePayload::UplinkCommand(UplinkCommandFrame {
                command_id: format!("credit-{i}"),
                action: "query_watermarks".to_string(),
                lane: "decision".to_string(),
                seq_hint: 0,
                payload: Vec::new(),
            }),
        ))?;
        let reply = chan.recv_frame()?;
        if !matches!(reply.payload, Some(WirePayload::UplinkEvent(_))) {
            return Err("expected UplinkEvent reply under >64 credit flow".into());
        }
    }

    drop(chan);
    drop(child);
    let _ = std::fs::remove_dir_all(&stage);
    Ok(())
}

fn run_uplink_worker_security_checks() -> Result<(), Box<dyn Error>> {
    let clock = SystemClock::new();
    let stage_dir =
        private_stage_base_dir().join(format!("grdr-uplink-sec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&stage_dir);

    let fleet_kp = SigningKeypair::generate()?;
    let resp_kp = SigningKeypair::generate()?;
    let device_kp = SigningKeypair::generate()?;
    let transport_kp = SigningKeypair::generate()?;
    let mut keys = BTreeMap::new();
    keys.insert(fleet_kp.key_id().to_string(), fleet_kp.public_key_b64());
    let anchor = FleetTrustAnchor {
        deployment_id: "dep-1".to_string(),
        fleet_public_keys: keys,
        deployment_root: grdr_uplink::deployment_root::DeploymentRootPin::Unpinned,
    };

    let mut st = UplinkWorkerState::with_config(
        stage_dir.clone(),
        UplinkWorkerConfig {
            device_id: "dev-real-01".to_string(),
            server_url: None,
            network_mode: NetworkMode::Isolated {
                allow_list: vec![AllowEntry::parse("cell.fleet.example")?],
            },
            pinned_anchor: Some(anchor),
            ..UplinkWorkerConfig::default()
        },
        &clock,
    )?;

    // Reject unknown lane cleanly.
    let bad_lane = st.handle_command(
        &UplinkCommandFrame {
            command_id: "bad-lane".to_string(),
            action: "flush_spool".to_string(),
            lane: "bogus".to_string(),
            seq_hint: 1,
            payload: flush_directive_bytes(1, &sha256_hex(b"x"), b"x".to_vec(), None, None)?,
        },
        &clock,
    );
    if bad_lane.degraded_reason.is_empty() {
        return Err("unknown flush lane must fail closed".into());
    }

    // Unacked flush keeps record buffered with durable_through == 0.
    let unacked_hash = sha256_hex(b"spine-ev-1");
    let unacked = st.handle_command(
        &UplinkCommandFrame {
            command_id: "offline-1".to_string(),
            action: "flush_spool".to_string(),
            lane: "spine".to_string(),
            seq_hint: 8,
            payload: flush_directive_bytes(8, &unacked_hash, b"spine-ev-1".to_vec(), None, None)?,
        },
        &clock,
    );
    if unacked.durable_through_seq != 0 || st.retained_unacked_count() == 0 {
        return Err("offline flush must stay buffered and keep durable_through=0".into());
    }

    // Signed verified ack advances Spine watermark and returns exact WAL entry_hash_hex.
    let now_s = clock.now_wall()?.as_second();
    let t_cert = TransportKeyCertificate::issue(
        &device_kp,
        "dev-real-01",
        "dep-1",
        &transport_kp,
        now_s.saturating_sub(60),
        3_600,
    )?;
    let signer = EphemeralTransportSigner::new_verified_against_device(
        transport_kp,
        t_cert,
        &device_kp.public_key_b64(),
        now_s,
    )?;
    let body = br#"{"acks":[{"lane":"LANE_SPINE","ackedThrough":9,"durableThrough":9,"status":"LANE_ACK_STATUS_DURABLE","expectedSeq":10}],"serverEpoch":1,"deviceId":"dev-real-01"}"#;
    let nonce = generate_nonce()?;
    let req_headers = signer.sign_request(
        "POST",
        "https://cell.fleet.example/v1/push",
        b"{}",
        RequestKind::PushBatch,
        now_s,
        Some(&nonce),
    )?;
    let r_cert = ResponseKeyCertificate::issue(
        &fleet_kp,
        "dep-1",
        "cell-0",
        &resp_kp,
        now_s.saturating_sub(60),
        now_s.saturating_add(3_600),
    )?;
    let (cd, sig_in, sig) = sign_fleet_response(
        &resp_kp,
        Some(&r_cert),
        &req_headers.request_sig_digest_b64,
        body,
        now_s,
    )?;
    let spine_9_hash = sha256_hex(b"spine-ev-9");
    let signed_payload = flush_directive_bytes(
        9,
        &spine_9_hash,
        b"spine-ev-9".to_vec(),
        None,
        Some(serde_json::json!({
            "request_headers": req_headers,
            "content_digest": cd,
            "signature_input": sig_in,
            "signature": sig,
            "response_cert": r_cert,
            "server_time_unix_s": now_s,
            "response_body": body.to_vec()
        })),
    )?;
    let acked = st.handle_command(
        &UplinkCommandFrame {
            command_id: "signed-flush".to_string(),
            action: "flush_spool".to_string(),
            lane: "spine".to_string(),
            seq_hint: 9,
            payload: signed_payload.clone(),
        },
        &clock,
    );
    if !acked.degraded_reason.is_empty()
        || acked.durable_through_seq != 9
        || acked.durable_through_hash != spine_9_hash
        || st.durable_through_for(Lane::Decision) != 0
    {
        return Err(
            format!("verified spine ack failed WAL hash/isolation check: {acked:?}").into(),
        );
    }

    // Replay of identical signed request_sig_digest_b64 must fail closed.
    let replay_ev = st.handle_command(
        &UplinkCommandFrame {
            command_id: "signed-flush-replay".to_string(),
            action: "flush_spool".to_string(),
            lane: "spine".to_string(),
            seq_hint: 11,
            payload: signed_payload,
        },
        &clock,
    );
    if replay_ev.degraded_reason.is_empty() {
        return Err("replayed signed flush ack must fail closed".into());
    }

    // ServerEpochChanged must trigger backfill requeue of sent unacked records on that lane.
    let epoch_queued = st.handle_command(
        &UplinkCommandFrame {
            command_id: "epoch-offline".to_string(),
            action: "flush_spool".to_string(),
            lane: "spine".to_string(),
            seq_hint: 10,
            payload: flush_directive_bytes(
                10,
                &sha256_hex(b"spine-ev-10"),
                b"spine-ev-10".to_vec(),
                None,
                None,
            )?,
        },
        &clock,
    );
    if epoch_queued.degraded_reason.is_empty()
        || st.queued_total() != 0
        || st.retained_unacked_count() == 0
    {
        return Err(
            format!("expected sent_unacked record before epoch flip: {epoch_queued:?}").into(),
        );
    }
    let epoch_body = br#"{"acks":[{"lane":"LANE_SPINE","ackedThrough":9,"durableThrough":9,"status":"LANE_ACK_STATUS_DURABLE","expectedSeq":10}],"serverEpoch":2,"deviceId":"dev-real-01"}"#;
    let epoch_nonce = generate_nonce()?;
    let epoch_req_hdr = signer.sign_request(
        "POST",
        "https://cell.fleet.example/v1/push",
        b"{}",
        RequestKind::PushBatch,
        now_s,
        Some(&epoch_nonce),
    )?;
    let (ecd, esig_in, esig) = sign_fleet_response(
        &resp_kp,
        Some(&r_cert),
        &epoch_req_hdr.request_sig_digest_b64,
        epoch_body,
        now_s,
    )?;
    let epoch_payload = flush_directive_bytes(
        11,
        &sha256_hex(b"spine-ev-11"),
        b"spine-ev-11".to_vec(),
        None,
        Some(serde_json::json!({
            "request_headers": epoch_req_hdr,
            "content_digest": ecd,
            "signature_input": esig_in,
            "signature": esig,
            "response_cert": r_cert,
            "server_time_unix_s": now_s,
            "response_body": epoch_body.to_vec()
        })),
    )?;
    let epoch_ev = st.handle_command(
        &UplinkCommandFrame {
            command_id: "epoch-flip".to_string(),
            action: "flush_spool".to_string(),
            lane: "spine".to_string(),
            seq_hint: 11,
            payload: epoch_payload,
        },
        &clock,
    );
    // Both seq 10 (backfill_from_seq) and seq 11 must be requeued on epoch change.
    if !epoch_ev.degraded_reason.is_empty() || st.queued_total() != 2 {
        return Err(
            format!(
                "ServerEpochChanged must requeue backfill_from_seq and newer records (got {}): {epoch_ev:?}",
                st.queued_total()
            )
            .into(),
        );
    }

    // Mismatched deviceId or wrong lane inside signed PushAck body must fail closed.
    let bad_body = br#"{"acks":[{"lane":"LANE_DECISION","ackedThrough":99,"durableThrough":99,"status":"LANE_ACK_STATUS_DURABLE","expectedSeq":100}],"serverEpoch":1,"deviceId":"dev-other"}"#;
    let nonce_bad = generate_nonce()?;
    let bad_req_hdr = signer.sign_request(
        "POST",
        "https://cell.fleet.example/v1/push",
        b"{}",
        RequestKind::PushBatch,
        now_s,
        Some(&nonce_bad),
    )?;
    let (bcd, bsig_in, bsig) = sign_fleet_response(
        &resp_kp,
        Some(&r_cert),
        &bad_req_hdr.request_sig_digest_b64,
        bad_body,
        now_s,
    )?;
    let mismatched_payload = flush_directive_bytes(
        12,
        &sha256_hex(b"spine-ev-3"),
        b"spine-ev-3".to_vec(),
        None,
        Some(serde_json::json!({
            "request_headers": bad_req_hdr,
            "content_digest": bcd,
            "signature_input": bsig_in,
            "signature": bsig,
            "response_cert": r_cert,
            "server_time_unix_s": now_s,
            "response_body": bad_body.to_vec()
        })),
    )?;
    let mismatch_ev = st.handle_command(
        &UplinkCommandFrame {
            command_id: "signed-flush-mismatch".to_string(),
            action: "flush_spool".to_string(),
            lane: "spine".to_string(),
            seq_hint: 12,
            payload: mismatched_payload,
        },
        &clock,
    );
    if mismatch_ev.degraded_reason.is_empty() || st.durable_through_for(Lane::Decision) != 0 {
        return Err("PushAck body device/lane mismatch must be rejected".into());
    }

    // CheckIn P8 nested artifact user_id and raw home path rejection.
    let p8_req = DeviceCheckinRequest {
        device_id: Some("dev-real-01".to_string()),
        hostname: "host".to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
        install_profile: InstallProfile::User,
        daemon_version: "0.1.0".to_string(),
        hook_effective: true,
        agents: Vec::new(),
        mcp_servers: Vec::new(),
        artifacts: vec![ArtifactEntry {
            id: "a1".to_string(),
            name: "skill".to_string(),
            kind: ArtifactKind::Skill,
            kind_other: None,
            scope: ArtifactScope::User,
            source_agent: "claude".to_string(),
            source_agents: vec!["claude".to_string()],
            path: "/home/alice/.claude/skill.md".to_string(),
            content_digest: sha256_hex(b"skill"),
            file_count: 1,
            total_bytes: 10,
            usage_count: 1,
            pinned: false,
            risk_signals: Vec::new(),
            device_id: "dev-real-01".to_string(),
            device_name: "host".to_string(),
            user_id: Some("alice".to_string()),
            detected_at: clock.now_wall()?,
        }],
        user_id: None,
        user_display: None,
        device_public_key: None,
        last_refusal: None,
        server_tls: None,
        leaving: false,
        inventory_delta: None,
    };
    let wrap_checkin_directive = |req: &DeviceCheckinRequest,
                                  hdr: &serde_json::Value,
                                  content_digest: &str,
                                  signature_input: &str,
                                  signature: &str|
     -> Result<Vec<u8>, Box<dyn Error>> {
        let req_json = serde_json::to_vec(req)?;
        Ok(serde_json::to_vec(&serde_json::json!({
            "server_url": "https://cell.fleet.example/v1/checkin",
            "resolved_ips": ["93.184.216.34"],
            "request_json": req_json,
            "request_headers": hdr,
            "content_digest": content_digest,
            "signature_input": signature_input,
            "signature": signature,
            "response_cert": r_cert,
            "server_time_unix_s": now_s,
            "response_payload": b"ok".to_vec()
        }))?)
    };
    let req_headers_val = serde_json::to_value(&req_headers)?;
    let p8_ev = st.handle_command(
        &UplinkCommandFrame {
            command_id: "p8-bad".to_string(),
            action: "check_in".to_string(),
            lane: "checkin".to_string(),
            seq_hint: 0,
            payload: wrap_checkin_directive(&p8_req, &req_headers_val, &cd, &sig_in, &sig)?,
        },
        &clock,
    );
    if !p8_ev.degraded_reason.contains("P8 privacy violation") {
        return Err(format!("nested artifact P8 leak must be rejected: {p8_ev:?}").into());
    }

    // Long (>64B) nested path P8 leak and raw hostname leak must both fail closed without 64B truncation.
    let mut long_p8 = p8_req.clone();
    if let Some(first) = long_p8.artifacts.first_mut() {
        first.user_id = None;
        first.path = format!("/opt/shared/{}/Users/alice/.secret", "a".repeat(80));
    }
    let long_p8_ev = st.handle_command(
        &UplinkCommandFrame {
            command_id: "p8-long-bad".to_string(),
            action: "check_in".to_string(),
            lane: "checkin".to_string(),
            seq_hint: 0,
            payload: wrap_checkin_directive(&long_p8, &req_headers_val, &cd, &sig_in, &sig)?,
        },
        &clock,
    );
    if !long_p8_ev.degraded_reason.contains("P8 privacy violation") {
        return Err(format!("P8 path beyond 64 bytes must still fail P8: {long_p8_ev:?}").into());
    }
    let host_p8 = DeviceCheckinRequest {
        hostname: "alice-laptop\\ahmad".to_string(),
        user_id: None,
        artifacts: Vec::new(),
        ..p8_req.clone()
    };
    let host_p8_ev = st.handle_command(
        &UplinkCommandFrame {
            command_id: "p8-host-bad".to_string(),
            action: "check_in".to_string(),
            lane: "checkin".to_string(),
            seq_hint: 0,
            payload: wrap_checkin_directive(&host_p8, &req_headers_val, &cd, &sig_in, &sig)?,
        },
        &clock,
    );
    if !host_p8_ev.degraded_reason.contains("P8 privacy violation") {
        return Err(format!(
            "raw Windows account/hostname backslash in hostname must fail P8: {host_p8_ev:?}"
        )
        .into());
    }

    for bad_kind_other in [
        "/home/alice/skill",
        "sk-secret12345",
        "ghp_secret12345",
        "bad\nkind",
    ] {
        let mut bad_other_req = p8_req.clone();
        if let Some(first) = bad_other_req.artifacts.first_mut() {
            first.user_id = None;
            first.path = "skills/custom/tool.md".to_string();
            first.kind = ArtifactKind::Other;
            first.kind_other = Some(bad_kind_other.to_string());
        }
        let bad_other_ev = st.handle_command(
            &UplinkCommandFrame {
                command_id: "p8-kind-other-bad".to_string(),
                action: "check_in".to_string(),
                lane: "checkin".to_string(),
                seq_hint: 0,
                payload: wrap_checkin_directive(
                    &bad_other_req,
                    &req_headers_val,
                    &cd,
                    &sig_in,
                    &sig,
                )?,
            },
            &clock,
        );
        if !bad_other_ev
            .degraded_reason
            .contains("P8 privacy violation in device checkin artifact entry")
        {
            return Err(format!(
                "P8 secret/PII/control char in artifact.kind_other `{bad_kind_other}` must fail: {bad_other_ev:?}"
            )
            .into());
        }
    }

    // Valid ArtifactKind::Other + safe kind_other must pass validate_checkin_p8 and check_in verification.
    let mut ok_other_req = p8_req.clone();
    if let Some(first) = ok_other_req.artifacts.first_mut() {
        first.user_id = None;
        first.path = "skills/custom/tool.md".to_string();
        first.kind = ArtifactKind::Other;
        first.kind_other = Some("mcp-prompt".to_string());
    }
    let ok_req_json = serde_json::to_vec(&ok_other_req)?;
    let ok_nonce = generate_nonce()?;
    let ok_req_hdr = signer.sign_request(
        "POST",
        "https://cell.fleet.example/v1/checkin",
        &ok_req_json,
        RequestKind::CheckIn,
        now_s,
        Some(&ok_nonce),
    )?;
    let (ok_cd, ok_sig_in, ok_sig) = sign_fleet_response(
        &resp_kp,
        Some(&r_cert),
        &ok_req_hdr.request_sig_digest_b64,
        b"ok",
        now_s,
    )?;
    let ok_hdr_val = serde_json::to_value(&ok_req_hdr)?;
    let ok_other_ev = st.handle_command(
        &UplinkCommandFrame {
            command_id: "p8-kind-other-ok".to_string(),
            action: "check_in".to_string(),
            lane: "checkin".to_string(),
            seq_hint: 0,
            payload: wrap_checkin_directive(
                &ok_other_req,
                &ok_hdr_val,
                &ok_cd,
                &ok_sig_in,
                &ok_sig,
            )?,
        },
        &clock,
    );
    if !ok_other_ev.degraded_reason.is_empty() {
        return Err(format!(
            "valid ArtifactKind::Other + safe kind_other must pass P8 validation: {ok_other_ev:?}"
        )
        .into());
    }

    // Isolated mode check_in refuses unlisted egress BEFORE DNS (even with zero resolved_ips).
    let pre_dns_directive = serde_json::to_vec(&serde_json::json!({
        "server_url": "https://evil.unlisted.example/v1/checkin",
        "resolved_ips": [],
        "request_headers": req_headers,
        "content_digest": cd,
        "signature_input": sig_in,
        "signature": sig,
        "server_time_unix_s": now_s,
        "response_payload": b"ok".to_vec()
    }))?;
    let pre_dns_ev = st.handle_command(
        &UplinkCommandFrame {
            command_id: "egress-pre-dns".to_string(),
            action: "check_in".to_string(),
            lane: "checkin".to_string(),
            seq_hint: 0,
            payload: pre_dns_directive,
        },
        &clock,
    );
    if !pre_dns_ev.degraded_reason.contains("GRDR-CFG-0020") {
        return Err(
            format!("isolated mode must reject unlisted host before DNS: {pre_dns_ev:?}").into(),
        );
    }

    // Isolated mode check_in refuses unlisted egress even with signed response.
    let unlisted_directive = serde_json::to_vec(&serde_json::json!({
        "server_url": "https://evil.unlisted.example/v1/checkin",
        "resolved_ips": ["198.51.100.5"],
        "request_headers": req_headers,
        "content_digest": cd,
        "signature_input": sig_in,
        "signature": sig,
        "server_time_unix_s": now_s,
        "response_payload": b"ok".to_vec()
    }))?;
    let unlisted_ev = st.handle_command(
        &UplinkCommandFrame {
            command_id: "egress-bad".to_string(),
            action: "check_in".to_string(),
            lane: "checkin".to_string(),
            seq_hint: 0,
            payload: unlisted_directive,
        },
        &clock,
    );
    if !unlisted_ev.degraded_reason.contains("GRDR-CFG-0020") {
        return Err(format!("isolated mode must reject unlisted host: {unlisted_ev:?}").into());
    }

    // Multi-chunk artifact staging only promotes once declared total size is reached.
    let art = b"part-one-part-two";
    let digest = sha256_hex(art);
    let (c1, c2) = art.split_at(8);
    let ev1 = st.handle_command(
        &UplinkCommandFrame {
            command_id: "stage-1".to_string(),
            action: "stage_artifact".to_string(),
            lane: digest.clone(),
            seq_hint: u64::try_from(art.len())?,
            payload: c1.to_vec(),
        },
        &clock,
    );
    if ev1.ack_lane != "staging-partial" || !ev1.staged_manifest_path.is_empty() {
        return Err(format!("partial chunk must not finalize: {ev1:?}").into());
    }
    let ev2 = st.handle_command(
        &UplinkCommandFrame {
            command_id: "stage-2".to_string(),
            action: "stage_artifact".to_string(),
            lane: digest.clone(),
            seq_hint: u64::try_from(art.len())?,
            payload: c2.to_vec(),
        },
        &clock,
    );
    if ev2.ack_lane != "staged" || ev2.staged_manifest_path.is_empty() {
        return Err(format!("final chunk must finalize staged file: {ev2:?}").into());
    }

    // Oversized seq_hint > 32 MiB fails closed.
    let bad_size = st.handle_command(
        &UplinkCommandFrame {
            command_id: "stage-big".to_string(),
            action: "stage_artifact".to_string(),
            lane: digest,
            seq_hint: 64 * 1024 * 1024,
            payload: b"abc".to_vec(),
        },
        &clock,
    );
    if bad_size.degraded_reason.is_empty() {
        return Err("oversized stage_artifact seq_hint must fail closed".into());
    }

    if verify_checkin_reply(&[], b"{}", "sig", &r_cert).is_ok() {
        return Err("empty pinned keys must fail".into());
    }
    let dup_key = grdr_model::TrustedKeyInfo::new(
        "k-dup",
        fleet_kp.public_key_b64(),
        &[grdr_model::KeyPurpose::CheckinReply],
    );
    if verify_checkin_reply(&[dup_key.clone(), dup_key], b"{}", "sig", &r_cert).is_ok() {
        return Err("duplicate key_id in pinned keys must fail closed".into());
    }
    let _ = std::fs::remove_dir_all(&stage_dir);
    Ok(())
}

#[test]
fn uplink_accepts_daemon_checkin_request_schema_and_invokes_live_dialer() {
    let res = run_daemon_schema_and_live_dialer_test();
    assert!(res.is_ok(), "{res:?}");
}

fn run_daemon_schema_and_live_dialer_test() -> Result<(), Box<dyn Error>> {
    let clock = SystemClock::new();
    let stage_dir = private_stage_base_dir().join(format!(
        "grdr-uplink-live-dial-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&stage_dir);

    let fleet_kp = SigningKeypair::generate()?;
    let mut keys = BTreeMap::new();
    keys.insert(
        fleet_kp.key_id().to_string(),
        fleet_kp.public_key_b64().to_string(),
    );
    let anchor = FleetTrustAnchor {
        deployment_id: "dep-live-1".to_string(),
        fleet_public_keys: keys,
        deployment_root: grdr_uplink::deployment_root::DeploymentRootPin::Unpinned,
    };
    let device_key = SigningKeypair::generate()?;
    let transport_key = SigningKeypair::generate()?;
    let now_s = clock.now_wall()?.as_second();
    let cert = TransportKeyCertificate::issue(
        &device_key,
        "dev-live-1",
        &anchor.deployment_id,
        &transport_key,
        now_s,
        3_600,
    )?;
    let signer = EphemeralTransportSigner::new_verified_against_device(
        transport_key,
        cert,
        &device_key.public_key_b64(),
        now_s,
    )?;

    // Spin up a bounded loopback listener that immediately accepts and closes TCP without TLS,
    // forcing `Dialer` + `reqwest::Client` to execute an actual outbound HTTPS dial in `Isolated` mode.
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let server_thread = std::thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((stream, _)) = listener.accept() {
                drop(stream);
            }
        }
    });
    let live_url = format!("https://127.0.0.1:{port}");

    let mut st = UplinkWorkerState::with_config(
        stage_dir.clone(),
        UplinkWorkerConfig {
            device_id: "dev-live-1".to_string(),
            server_url: Some(live_url.clone()),
            network_mode: NetworkMode::Isolated {
                allow_list: vec![AllowEntry::parse("127.0.0.1/32")?],
            },
            pinned_anchor: Some(anchor.clone()),
            transport_signer: Some(signer),
            ..UplinkWorkerConfig::default()
        },
        &clock,
    )?;

    let raw_checkin = serde_json::to_vec(&DeviceCheckinRequest {
        device_id: Some("dev-live-1".to_string()),
        hostname: "host-workstation".to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
        install_profile: InstallProfile::User,
        daemon_version: "0.1.0".to_string(),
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
    })?;

    let ev = st.handle_command(
        &UplinkCommandFrame {
            command_id: "live-ci-1".to_string(),
            action: "check_in".to_string(),
            lane: "decision".to_string(),
            seq_hint: 0,
            payload: raw_checkin.clone(),
        },
        &clock,
    );
    if ev
        .degraded_reason
        .contains("invalid check_in directive payload")
    {
        return Err(format!("schema mismatch regression: {ev:?}").into());
    }
    if !ev.degraded_reason.contains("GRDR-UPLINK-0013") {
        return Err(format!(
            "expected live reqwest TLS/HTTP execution error against closed TCP listener, got: {ev:?}"
        )
        .into());
    }

    // Flush spool via live Dialer path must also invoke HTTPS transport and preserve queued items on failure.
    let flush_dir = flush_directive_bytes(
        1,
        &sha256_hex(b"rec-1"),
        sample_receipt_payload("rcp-live-1", "dev-live-1")?,
        Some(&live_url),
        None,
    )?;
    let fev = st.handle_command(
        &UplinkCommandFrame {
            command_id: "live-flush-1".to_string(),
            action: "flush_spool".to_string(),
            lane: "decision".to_string(),
            seq_hint: 1,
            payload: flush_dir,
        },
        &clock,
    );
    if !fev.degraded_reason.contains("GRDR-UPLINK-0013") || st.queued_total() == 0 {
        return Err(format!(
            "expected live flush_spool transport failure preserving queue, got: {fev:?}, queued={}",
            st.queued_total()
        )
        .into());
    }

    // SSRF guard in Standard mode must still block raw DeviceCheckinRequest targeting 127.0.0.1.
    let mut std_worker = UplinkWorkerState::with_config(
        stage_dir.join("std"),
        UplinkWorkerConfig {
            device_id: "dev-live-1".to_string(),
            server_url: Some(format!("https://127.0.0.1:{port}")),
            network_mode: NetworkMode::Standard,
            pinned_anchor: Some(anchor),
            ..UplinkWorkerConfig::default()
        },
        &clock,
    )?;
    let ssrf_ev = std_worker.handle_command(
        &UplinkCommandFrame {
            command_id: "live-ci-ssrf".to_string(),
            action: "check_in".to_string(),
            lane: "decision".to_string(),
            seq_hint: 0,
            payload: raw_checkin,
        },
        &clock,
    );
    if !ssrf_ev.degraded_reason.contains("GRDR-CFG-0020") {
        return Err(format!("Standard mode must reject loopback SSRF target: {ssrf_ev:?}").into());
    }

    let _ = server_thread.join();
    let _ = std::fs::remove_dir_all(&stage_dir);
    Ok(())
}
