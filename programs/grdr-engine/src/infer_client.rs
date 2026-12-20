// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Networkless, `--stdio` Ed25519-signed advisory inference bridge for `grdr-engine`.

use std::collections::BTreeSet;
use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use grdr_crypto::SigningKeypair;
use grdr_model::{
    ActionAttempt, Finding, FindingClass, FindingLifecycle, FindingSeverity, InstallProfile,
    TrustedKeyInfo,
};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir_for_inspection,
    open_nofollow_file, verify_open_dir_trust, verify_open_file_trust,
};
use grdr_wire::{
    MAX_FRAME_BYTES, WIRE_PROTOCOL_VERSION, WireEnvelope, decode_frame, encode_frame,
    generate_nonce, sign_envelope, verify_envelope,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::types::EngineError;

const INFER_IO_TIMEOUT_MS: u64 = 400;
const INFER_REQUEST_BUDGET_MS: u64 = 250;
const INFER_WIRE_HEADER_BYTES: usize = 10;
const INFER_MAX_HANDSHAKE_BYTES: usize = 8 * 1024;
const INFER_MAX_RAW_CONTENT_CHARS: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum InferFramedDataClass {
    Untrusted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct InferWireRequest {
    request_id: String,
    record_id: String,
    session_id: String,
    data_class: InferFramedDataClass,
    raw_content: String,
    max_latency_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct InferStdioHandshake {
    protocol_version: u16,
    host_public_info: TrustedKeyInfo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AdvisoryAction {
    NoChange,
    AddAdvisoryLabel,
    RaiseReviewPriority,
    EscalateFinding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AdvisorySeverityCap {
    Info,
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AdvisoryLabel {
    PromptInjectionSuspected,
    SecretExposureSuspected,
    PolicyEvasionSuspected,
    AnomalousToolSequence,
    SemanticIntentDrift,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum UnavailableReason {
    Timeout,
    ModelFault,
    MalformedOutput,
    TamperedFrame,
    QuoteNotGrounded,
    PermissiveOutputRejected,
    InputLimitExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingCandidate {
    record_id: String,
    label: AdvisoryLabel,
    severity: AdvisorySeverityCap,
    exact_quote: String,
    confidence_bps: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifiedAdvisory {
    action: AdvisoryAction,
    risk_score: u16,
    labels: BTreeSet<AdvisoryLabel>,
    findings: Vec<FindingCandidate>,
    evaluator_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
enum ModelAdvisorySignal {
    Advisory(VerifiedAdvisory),
    CouldNotLook(UnavailableReason),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InferWireResponse {
    request_id: String,
    signal: ModelAdvisorySignal,
}

pub(crate) fn verify_infer_binary_trust(
    infer_bin: &Path,
    install_profile: InstallProfile,
) -> Result<(), EngineError> {
    if !infer_bin.is_absolute() {
        return Err(EngineError::PeerRejected(format!(
            "infer binary path must be absolute: {}",
            infer_bin.display()
        )));
    }
    check_no_ancestor_symlinks(infer_bin)
        .map_err(|err| EngineError::PeerRejected(format!("infer binary unsafe path: {err}")))?;

    let protected = install_profile == InstallProfile::Protected;
    for anc in infer_bin.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc.parent().is_none() {
            continue;
        }
        let dir = open_nofollow_dir_for_inspection(anc).map_err(|err| {
            EngineError::PeerRejected(format!("infer ancestor dir unsafe: {err}"))
        })?;
        verify_open_dir_trust(&dir, anc, protected).map_err(|err| {
            EngineError::PeerRejected(format!("infer ancestor dir untrusted: {err}"))
        })?;
    }

    let file = open_nofollow_file(infer_bin, OpenNofollowAccess::ReadOnly, 0)
        .map_err(|err| EngineError::PeerRejected(format!("infer binary open failed: {err}")))?;
    verify_open_file_trust(&file, protected)
        .map_err(|err| EngineError::PeerRejected(format!("infer binary untrusted: {err}")))?;
    Ok(())
}

/// Says once per engine run, on stderr the daemon logs, that advisory inference is off and why,
/// so a sandbox or install fault that disables it is never silent.
fn report_infer_unavailable(reason: &str) {
    static REPORTED: AtomicBool = AtomicBool::new(false);
    if !REPORTED.swap(true, Ordering::Relaxed) {
        eprintln!("GRDR-ENGINE-0007: advisory inference cannot run: {reason}");
    }
}

pub(crate) fn run_advisory_infer_check(
    infer_bin: &Path,
    install_profile: InstallProfile,
    attempt: &ActionAttempt,
    now_wall: Timestamp,
    device_name: &str,
    findings: &mut Vec<Finding>,
    advisory_labels: &mut Vec<String>,
) {
    if let Err(err) = verify_infer_binary_trust(infer_bin, install_profile) {
        report_infer_unavailable(&err.to_string());
        return;
    }
    let Ok(caller_kp) = SigningKeypair::generate() else {
        return;
    };
    let pub_b64 = caller_kp.public_key_b64();
    let mut cmd = Command::new(infer_bin);
    cmd.args([
        "--stdio",
        "--caller-key-id",
        caller_kp.key_id(),
        "--caller-pub-key",
        &pub_b64,
    ])
    .env_clear()
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    copy_safe_spawn_env(&mut cmd);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            report_infer_unavailable(&format!("start failed: {err}"));
            return;
        }
    };
    let Some(mut child_stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return;
    };
    let Some(child_stdout) = child.stdout.take() else {
        drop(child_stdin);
        let _ = child.kill();
        let _ = child.wait();
        return;
    };

    let req = InferWireRequest {
        request_id: sanitize_infer_scope_id(&attempt.id, "req"),
        record_id: sanitize_infer_scope_id(&attempt.id, "rec"),
        session_id: sanitize_infer_scope_id(&attempt.session_id, "sess"),
        data_class: InferFramedDataClass::Untrusted,
        raw_content: attempt
            .target
            .chars()
            .take(INFER_MAX_RAW_CONTENT_CHARS)
            .collect(),
        max_latency_ms: INFER_REQUEST_BUDGET_MS,
    };

    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let res =
            perform_stdio_infer_exchange(&caller_kp, now_wall, req, &mut child_stdin, child_stdout);
        let _ = tx.send(res);
    });

    let signal = match rx.recv_timeout(Duration::from_millis(INFER_IO_TIMEOUT_MS)) {
        Ok(Ok(sig)) => {
            let _ = child.wait();
            sig
        }
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            return;
        }
    };

    if let ModelAdvisorySignal::Advisory(advisory) = signal {
        for lbl in &advisory.labels {
            let key = advisory_label_name(*lbl);
            if !advisory_labels.iter().any(|existing| existing == key) {
                advisory_labels.push(key.to_owned());
            }
        }
        if advisory.risk_score > 0 {
            findings.push(Finding {
                organisation: None,
                id: format!("fnd_infer_{}", attempt.id),
                session_id: attempt.session_id.clone(),
                device_id: attempt.device_id.clone(),
                device_name: device_name.to_owned(),
                agent_name: attempt.agent_name.clone(),
                class: FindingClass::Threat,
                finding_class_other: None,
                severity: FindingSeverity::Medium,
                lifecycle: FindingLifecycle::Open,
                rule_id: Some("grdr.infer.advisory".to_owned()),
                title: "Advisory model risk signal".to_owned(),
                summary: format!(
                    "Advisory risk_score={} (restrict-only)",
                    advisory.risk_score
                ),
                target: redact_advisory_target(&attempt.target),
                detected_at: now_wall,
            });
        }
    }
}

const fn advisory_label_name(label: AdvisoryLabel) -> &'static str {
    match label {
        AdvisoryLabel::PromptInjectionSuspected => "advisory.prompt-injection-suspected",
        AdvisoryLabel::SecretExposureSuspected => "advisory.secret-exposure-suspected",
        AdvisoryLabel::PolicyEvasionSuspected => "advisory.policy-evasion-suspected",
        AdvisoryLabel::AnomalousToolSequence => "advisory.anomalous-tool-sequence",
        AdvisoryLabel::SemanticIntentDrift => "advisory.semantic-intent-drift",
    }
}

fn perform_stdio_infer_exchange(
    caller_kp: &SigningKeypair,
    now_wall: Timestamp,
    req: InferWireRequest,
    child_stdin: &mut std::process::ChildStdin,
    child_stdout: std::process::ChildStdout,
) -> Result<ModelAdvisorySignal, EngineError> {
    let mut reader = BufReader::new(child_stdout);
    let handshake_line = read_bounded_line(&mut reader, INFER_MAX_HANDSHAKE_BYTES)?;
    let handshake: InferStdioHandshake = serde_json::from_str(&handshake_line)
        .map_err(|err| EngineError::ProtocolError(format!("infer handshake json: {err}")))?;
    if handshake.protocol_version != WIRE_PROTOCOL_VERSION {
        return Err(EngineError::ProtocolError(format!(
            "unsupported infer protocol version {}",
            handshake.protocol_version
        )));
    }

    let nonce = generate_nonce().map_err(|err| EngineError::ProtocolError(err.to_string()))?;
    let expected_req_id = req.request_id.clone();
    let signed_req = sign_envelope(caller_kp, nonce, now_wall, req)
        .map_err(|err| EngineError::ProtocolError(err.to_string()))?;
    let frame_bytes =
        encode_frame(&signed_req).map_err(|err| EngineError::IpcFrame(err.to_string()))?;
    child_stdin
        .write_all(&frame_bytes)
        .map_err(|err| EngineError::IpcFrame(format!("write infer frame: {err}")))?;
    child_stdin
        .flush()
        .map_err(|err| EngineError::IpcFrame(format!("flush infer frame: {err}")))?;

    let mut hdr = [0_u8; INFER_WIRE_HEADER_BYTES];
    reader
        .read_exact(&mut hdr)
        .map_err(|err| EngineError::IpcFrame(format!("read infer header: {err}")))?;
    let [_, _, _, _, _, _, l0, l1, l2, l3] = hdr;
    let payload_len = usize::try_from(u32::from_be_bytes([l0, l1, l2, l3]))
        .map_err(|_| EngineError::IpcFrame("infer length overflow".to_owned()))?;
    let total_len = INFER_WIRE_HEADER_BYTES
        .checked_add(payload_len)
        .ok_or_else(|| EngineError::IpcFrame("infer length overflow".to_owned()))?;
    if payload_len == 0 || total_len > MAX_FRAME_BYTES {
        return Err(EngineError::IpcFrame(format!(
            "invalid infer response frame length {payload_len}"
        )));
    }
    let mut full = vec![0_u8; total_len];
    let (prefix, body) = full.split_at_mut(INFER_WIRE_HEADER_BYTES);
    prefix.copy_from_slice(&hdr);
    reader
        .read_exact(body)
        .map_err(|err| EngineError::IpcFrame(format!("read infer body: {err}")))?;

    let (resp_env, consumed): (WireEnvelope<InferWireResponse>, usize) =
        decode_frame(&full).map_err(|err| EngineError::IpcFrame(err.to_string()))?;
    if consumed != full.len() {
        return Err(EngineError::IpcFrame(
            "trailing bytes after infer response frame".to_owned(),
        ));
    }
    verify_envelope(&resp_env, &[handshake.host_public_info])
        .map_err(|err| EngineError::PeerRejected(format!("infer signature rejected: {err}")))?;
    if resp_env.payload.request_id != expected_req_id {
        return Err(EngineError::ProtocolError(
            "infer response request_id mismatch".to_owned(),
        ));
    }
    Ok(resp_env.payload.signal)
}

fn read_bounded_line(
    reader: &mut BufReader<std::process::ChildStdout>,
    max_bytes: usize,
) -> Result<String, EngineError> {
    let mut buf = Vec::new();
    let mut byte = [0_u8; 1];
    while buf.len() < max_bytes {
        let read = reader
            .read(&mut byte)
            .map_err(|err| EngineError::IpcFrame(format!("read handshake: {err}")))?;
        if read == 0 {
            break;
        }
        let [ch] = byte;
        if ch == b'\n' {
            break;
        }
        buf.push(ch);
    }
    if buf.is_empty() || buf.len() >= max_bytes {
        return Err(EngineError::IpcFrame(
            "invalid or oversized infer handshake line".to_owned(),
        ));
    }
    String::from_utf8(buf).map_err(|_| EngineError::IpcFrame("non-UTF8 infer handshake".to_owned()))
}

fn sanitize_infer_scope_id(raw: &str, prefix: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '_')
        .take(64)
        .collect();
    if cleaned.is_empty() {
        prefix.to_owned()
    } else {
        cleaned
    }
}

fn redact_advisory_target(target: &str) -> String {
    target.chars().take(256).collect()
}

fn copy_safe_spawn_env(cmd: &mut Command) {
    #[cfg(windows)]
    for key in ["SYSTEMROOT", "WINDIR"] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    #[cfg(not(windows))]
    for key in ["LANG", "LC_ALL"] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
}
