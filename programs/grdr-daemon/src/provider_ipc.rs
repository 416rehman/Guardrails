// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Peer-authenticated IPC `VerdictProvider` transport and `HookBrokerEngine` wiring inside
//! `grdr-daemon` (`docs/design/07` section 7, `docs/design/26`).

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use grdr_broker::{
    BrokerBrand, DEFAULT_PROVIDER_DEADLINE_MS, HookBrokerEngine, IpcVerdictProvider,
    PeerAuthenticatedTransport, ProviderEvalError, ProviderKind, ProviderVerdictKind,
    load_providers_dir,
};
use grdr_model::{
    ActionAttempt, ActionClass, CodedError, DecisionReceipt, Finding, FindingClass,
    FindingLifecycle, FindingSeverity, Grant, InstallProfile, PolicyPack, TrustedKeyInfo, Verdict,
};
use grdr_peer_os::OsLocalFs;
use grdr_ports::DecisionEnginePort;
use grdr_wire::messages::{EngineForwardFrame, WireActionClass, WireVerdict};
use jiff::Timestamp;

use crate::decision::forward_to_engine_slot;
use crate::decision_outcome::EngineOutcome;
use crate::p8_scrub::scrub_p8_text;
use crate::state::{ChildSlot, DaemonData, now_wall};

const MAX_PROVIDER_REQUEST_BYTES: usize = 65_536;

/// OS peer-authenticated local IPC transport (`SO_PEERCRED` / `getpeereid` on Unix domain
/// sockets, `GetNamedPipeServerProcessId` + owner SID check on Windows named pipes).
/// Rejects unauthenticated HTTP and refuses `mtls://` until mTLS client identity is configured.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OsIpcTransport {
    profile: InstallProfile,
}

impl OsIpcTransport {
    pub(crate) const fn new(profile: InstallProfile) -> Self {
        Self { profile }
    }
}

impl PeerAuthenticatedTransport for OsIpcTransport {
    fn call(
        &self,
        endpoint: &str,
        request_bytes: &[u8],
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<Vec<u8>, ProviderEvalError> {
        if request_bytes.len() > MAX_PROVIDER_REQUEST_BYTES {
            return Err(ProviderEvalError::MalformedResponse(
                "provider IPC request exceeds maximum size".to_owned(),
            ));
        }
        if endpoint.starts_with("mtls://") {
            return Err(ProviderEvalError::Unavailable(
                "mTLS provider transport is not configured on this daemon".to_owned(),
            ));
        }
        #[cfg(unix)]
        if let Some(rest) = endpoint.strip_prefix("unix:///") {
            return call_unix_socket(
                rest,
                self.profile,
                request_bytes,
                timeout,
                max_response_bytes,
            );
        }
        #[cfg(windows)]
        if endpoint.starts_with(r"\\.\pipe\") {
            return call_windows_pipe(
                endpoint,
                self.profile,
                request_bytes,
                timeout,
                max_response_bytes,
            );
        }
        let _ = (timeout, max_response_bytes);
        Err(ProviderEvalError::Unavailable(
            "unsupported peer-authenticated provider endpoint on this OS".to_owned(),
        ))
    }
}

fn write_length_prefixed(stream: &mut impl Write, payload: &[u8]) -> Result<(), ProviderEvalError> {
    let len = u32::try_from(payload.len())
        .map_err(|_| ProviderEvalError::MalformedResponse("request exceeds u32 length".into()))?;
    stream
        .write_all(&len.to_be_bytes())
        .and_then(|()| stream.write_all(payload))
        .and_then(|()| stream.flush())
        .map_err(|err| ProviderEvalError::Unavailable(format!("provider IPC write failed: {err}")))
}

fn read_length_prefixed(
    stream: &mut impl Read,
    max_response_bytes: usize,
) -> Result<Vec<u8>, ProviderEvalError> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|err| match err.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
                ProviderEvalError::Timeout
            }
            _ => ProviderEvalError::Unavailable(format!("provider IPC read failed: {err}")),
        })?;
    let resp_len = usize::try_from(u32::from_be_bytes(len_buf)).map_err(|_| {
        ProviderEvalError::MalformedResponse("provider IPC response length invalid".into())
    })?;
    if resp_len == 0 || resp_len > max_response_bytes {
        return Err(ProviderEvalError::MalformedResponse(
            "provider IPC response empty or exceeds bound".into(),
        ));
    }
    let mut buf = vec![0u8; resp_len];
    stream
        .read_exact(&mut buf)
        .map_err(|err| match err.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
                ProviderEvalError::Timeout
            }
            _ => ProviderEvalError::Unavailable(format!("provider IPC body read failed: {err}")),
        })?;
    Ok(buf)
}

#[cfg(unix)]
fn call_unix_socket(
    path_without_leading_slash: &str,
    profile: InstallProfile,
    request_bytes: &[u8],
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<Vec<u8>, ProviderEvalError> {
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;

    let path = PathBuf::from(format!("/{path_without_leading_slash}"));
    grdr_peer_os::fs_open::check_no_ancestor_symlinks(&path).map_err(|err| {
        ProviderEvalError::Unavailable(format!("provider socket path rejected: {err}"))
    })?;
    let mut stream = UnixStream::connect(&path).map_err(|err| {
        ProviderEvalError::Unavailable(format!("connect provider socket failed: {err}"))
    })?;
    let (peer_uid, _) = grdr_peer_os::unix_peer::read_unix_socket_peer_ids(stream.as_fd())
        .map_err(|err| {
            ProviderEvalError::Unavailable(format!("read provider peer credentials failed: {err}"))
        })?;
    let Some((my_uid, _)) = grdr_peer_os::unix_peer::current_effective_ids() else {
        return Err(ProviderEvalError::Unavailable(
            "cannot resolve current effective uid".to_owned(),
        ));
    };
    let peer_trusted = match profile {
        InstallProfile::User => peer_uid == my_uid,
        InstallProfile::Protected => peer_uid == 0 || peer_uid == my_uid,
    };
    if !peer_trusted {
        return Err(ProviderEvalError::Unavailable(format!(
            "provider socket peer uid {peer_uid} rejected"
        )));
    }
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    write_length_prefixed(&mut stream, request_bytes)?;
    read_length_prefixed(&mut stream, max_response_bytes)
}

#[cfg(windows)]
fn call_windows_pipe(
    endpoint: &str,
    profile: InstallProfile,
    request_bytes: &[u8],
    _timeout: Duration,
    max_response_bytes: usize,
) -> Result<Vec<u8>, ProviderEvalError> {
    use std::os::windows::io::AsHandle as _;

    let mut pipe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(endpoint)
        .map_err(|err| {
            ProviderEvalError::Unavailable(format!("open provider named pipe failed: {err}"))
        })?;
    let wire_profile = match profile {
        InstallProfile::User => grdr_wire::peer_auth::Profile::User,
        InstallProfile::Protected => grdr_wire::peer_auth::Profile::Protected,
    };
    let claims =
        grdr_peer_os::win_peer::read_windows_pipe_server(pipe.as_handle(), wire_profile, &[], &[])
            .map_err(|err| {
                ProviderEvalError::Unavailable(format!(
                    "verify provider named pipe peer failed: {err}"
                ))
            })?;
    let my_sid = grdr_peer_os::win_peer::current_process_sid().map_err(|err| {
        ProviderEvalError::Unavailable(format!("resolve current process SID failed: {err}"))
    })?;
    let owner_sid = claims.pipe_owner_sid.as_deref().unwrap_or("");
    let trusted_owner = match profile {
        InstallProfile::User => owner_sid == my_sid,
        InstallProfile::Protected => {
            owner_sid == my_sid || owner_sid == "S-1-5-18" || owner_sid == "S-1-5-32-544"
        }
    };
    if !trusted_owner {
        return Err(ProviderEvalError::Unavailable(format!(
            "provider named pipe owner SID `{owner_sid}` rejected"
        )));
    }
    write_length_prefixed(&mut pipe, request_bytes)?;
    read_length_prefixed(&mut pipe, max_response_bytes)
}

/// Collect pinned trusted keys that may verify `providers.d/` manifests.
pub(crate) fn provider_trust_keys(data: &DaemonData) -> Vec<TrustedKeyInfo> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for key in data
        .operator_pinned_keys
        .iter()
        .chain(data.trusted_keys.iter())
    {
        if seen.insert(key.key_id.clone()) {
            out.push(key.clone());
        }
    }
    out
}

/// Load signed `providers.d/` manifests under `data_dir` and build a `HookBrokerEngine`.
/// Any signature or schema error refuses the entire set and returns a `CoverageGap` finding.
pub(crate) fn load_hook_broker_from_dir(
    data_dir: &Path,
    trusted_keys: &[TrustedKeyInfo],
    profile: InstallProfile,
    product_name: &str,
) -> (Option<HookBrokerEngine>, Option<Finding>) {
    let dir = data_dir.join("providers.d");
    let manifests = match load_providers_dir(&dir, &OsLocalFs, trusted_keys) {
        Ok(list) => list,
        Err(err) => {
            tracing::warn!(code = %err.code, detail = %err.message, "providers.d rejected");
            return (None, Some(provider_load_gap_finding(&err, now_wall())));
        }
    };
    if manifests.is_empty() {
        return (None, None);
    }
    let transport = OsIpcTransport::new(profile);
    let mut providers: Vec<Arc<dyn grdr_broker::VerdictProvider>> = Vec::new();
    for manifest in &manifests {
        if matches!(manifest.kind, ProviderKind::Native | ProviderKind::Acs) {
            match IpcVerdictProvider::new(manifest, transport) {
                Ok(prov) => providers.push(Arc::new(prov)),
                Err(err) => {
                    tracing::warn!(code = %err.code, id = %manifest.id, "provider manifest skipped");
                    return (None, Some(provider_load_gap_finding(&err, now_wall())));
                }
            }
        }
    }
    if providers.is_empty() {
        return (None, None);
    }
    let brand = BrokerBrand::with_product_name(product_name);
    match HookBrokerEngine::with_deadline(providers, brand, DEFAULT_PROVIDER_DEADLINE_MS) {
        Ok(engine) => (Some(engine), None),
        Err(err) => (None, Some(provider_load_gap_finding(&err, now_wall()))),
    }
}

fn provider_load_gap_finding(err: &CodedError, detected_at: Timestamp) -> Finding {
    Finding {
        id: format!("find-provider-load-{}", uuid::Uuid::now_v7().simple()),
        session_id: String::new(),
        device_id: String::new(),
        device_name: String::new(),
        agent_name: String::new(),
        class: FindingClass::CoverageGap,
        finding_class_other: None,
        severity: FindingSeverity::High,
        lifecycle: FindingLifecycle::Open,
        rule_id: Some(err.code.clone()),
        title: "providers-d-rejected".to_owned(),
        summary: scrub_p8_text(&err.message),
        target: "providers.d".to_owned(),
        detected_at,
    }
}

struct DaemonCoreReceiptAdapter<'a> {
    initial: Option<DecisionReceipt>,
    engine_slot: &'a Mutex<ChildSlot>,
    fwd_template: &'a EngineForwardFrame,
}

impl DecisionEnginePort for DaemonCoreReceiptAdapter<'_> {
    fn load_packs(&mut self, _packs: Vec<PolicyPack>) -> Result<(), CodedError> {
        Ok(())
    }

    fn add_grant(&mut self, _grant: Grant) -> Result<(), CodedError> {
        Ok(())
    }

    fn evaluate(&mut self, attempt: &ActionAttempt) -> Result<DecisionReceipt, CodedError> {
        if let Some(receipt) = self.initial.take() {
            return Ok(receipt);
        }
        let mut fwd = self.fwd_template.clone();
        fwd.request_id = format!("fwd-reeval-{}", uuid::Uuid::now_v7().simple());
        fwd.target = attempt.target.clone();
        if matches!(
            attempt.action_class,
            ActionClass::Exec | ActionClass::Elevate
        ) {
            fwd.command_line = attempt.target.clone();
        }
        let res = forward_to_engine_slot(self.engine_slot, fwd).map_err(|miss| {
            let msg = match miss {
                crate::decision_outcome::EngineMiss::Unavailable(detail)
                | crate::decision_outcome::EngineMiss::TooLarge(detail) => detail,
            };
            CodedError::new(
                "GRDR-DAEM-0004",
                format!("engine re-evaluation after provider modify failed: {msg}"),
                "Ensure grdr-engine is healthy and reachable.",
            )
        })?;
        Ok(receipt_from_wire(
            attempt,
            WireVerdict::try_from(res.verdict).unwrap_or(WireVerdict::Block),
            res.rule_id,
            res.reason,
        ))
    }
}

fn receipt_from_wire(
    attempt: &ActionAttempt,
    verdict: WireVerdict,
    rule_id: String,
    reason: String,
) -> DecisionReceipt {
    DecisionReceipt {
        receipt_id: String::new(),
        attempt_id: attempt.id.clone(),
        session_id: attempt.session_id.clone(),
        device_id: attempt.device_id.clone(),
        agent_name: attempt.agent_name.clone(),
        action_class: attempt.action_class,
        control_point: attempt.control_point,
        target: attempt.target.clone(),
        verdict: match verdict {
            WireVerdict::Allow => Verdict::Allow,
            WireVerdict::Ask => Verdict::StepUp,
            WireVerdict::Block | WireVerdict::Unspecified => Verdict::Deny,
        },
        would_be: None,
        rule_id: (!rule_id.is_empty()).then_some(rule_id),
        pack_id: None,
        mode_applied: None,
        grant_id: None,
        reason,
        next_step: String::new(),
        receipt_digest: String::new(),
        decided_at: attempt.timestamp,
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    }
}

pub(crate) fn evaluate_with_broker(
    broker_slot: &Mutex<Option<HookBrokerEngine>>,
    engine_slot: &Mutex<ChildSlot>,
    attempt: &ActionAttempt,
    fwd_template: &EngineForwardFrame,
    out: &mut EngineOutcome,
    now_mono_ms: u64,
) {
    let Ok(mut guard) = broker_slot.lock() else {
        out.verdict = WireVerdict::Block;
        out.rule_id = "GRDR-DAEM-0004".to_owned();
        out.reason = "provider broker lock poisoned; failing closed".to_owned();
        out.approval = None;
        return;
    };
    let Some(broker) = guard.as_mut() else {
        return;
    };
    let mut scrubbed_attempt = attempt.clone();
    scrubbed_attempt.target = scrub_p8_text(&attempt.target);
    let mut adapter = DaemonCoreReceiptAdapter {
        initial: Some(receipt_from_wire(
            &scrubbed_attempt,
            out.verdict,
            out.rule_id.clone(),
            out.reason.clone(),
        )),
        engine_slot,
        fwd_template,
    };
    let decision = broker.evaluate_action(&scrubbed_attempt, Some(&mut adapter), now_mono_ms);
    let broker_wire = match decision.verdict {
        ProviderVerdictKind::Allow => WireVerdict::Allow,
        ProviderVerdictKind::Modify | ProviderVerdictKind::Defer | ProviderVerdictKind::StepUp => {
            WireVerdict::Ask
        }
        ProviderVerdictKind::Deny => WireVerdict::Block,
    };
    if broker_wire == WireVerdict::Block
        || (broker_wire == WireVerdict::Ask && out.verdict == WireVerdict::Allow)
    {
        out.verdict = broker_wire;
        out.rule_id = decision.reason_code;
        if !decision.message.is_empty() {
            out.reason = decision.message;
        }
        if broker_wire == WireVerdict::Block {
            out.approval = None;
        }
    }
}

pub(crate) fn action_class_from_wire(raw: i32) -> ActionClass {
    match WireActionClass::from_wire_i32(raw) {
        Some(WireActionClass::Exec) => ActionClass::Exec,
        Some(WireActionClass::FileRead) => ActionClass::FileRead,
        Some(WireActionClass::FileWrite) => ActionClass::FileWrite,
        Some(WireActionClass::FileDelete) => ActionClass::FileDelete,
        Some(WireActionClass::NetConnect) => ActionClass::NetConnect,
        Some(WireActionClass::NetRequest) => ActionClass::NetRequest,
        Some(WireActionClass::LlmRequest) => ActionClass::LlmRequest,
        Some(WireActionClass::McpConnect) => ActionClass::McpConnect,
        Some(WireActionClass::McpCall) => ActionClass::McpCall,
        Some(WireActionClass::CredUse) => ActionClass::CredUse,
        Some(WireActionClass::AgentSpawn) => ActionClass::AgentSpawn,
        Some(WireActionClass::ConfigChange) => ActionClass::ConfigChange,
        Some(WireActionClass::Elevate) => ActionClass::Elevate,
        Some(WireActionClass::UiAct) => ActionClass::UiAct,
        Some(WireActionClass::DataFlow) => ActionClass::DataFlow,
        Some(WireActionClass::Unspecified) | None => ActionClass::Exec,
    }
}

#[cfg(test)]
mod tests {
    use grdr_broker::{ProviderVerdictResponse, sign_provider_manifest_dsse};
    use grdr_crypto::SigningKeypair;
    use grdr_model::{ControlPoint, KeyPurpose};

    use super::*;

    fn test_signer() -> (SigningKeypair, Vec<TrustedKeyInfo>) {
        let kp = SigningKeypair::generate().expect("generate key");
        let info = TrustedKeyInfo {
            key_id: kp.key_id().to_owned(),
            public_key_b64: kp.public_key_b64(),
            purposes: vec![KeyPurpose::ConnectorPlugin],
        };
        (kp, vec![info])
    }

    fn sample_attempt(target: &str) -> ActionAttempt {
        ActionAttempt {
            id: "att-ipc-1".into(),
            session_id: "sess-ipc-1".into(),
            device_id: "dev-1".into(),
            device_name: "host".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: target.into(),
            summary: target.into(),
            timestamp: Timestamp::UNIX_EPOCH,
            ..Default::default()
        }
    }

    fn serve_one_response(stream: &mut (impl Read + Write), provider_id: &str) {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).expect("read req len");
        let req_len = usize::try_from(u32::from_be_bytes(len_buf)).expect("req len");
        let mut req_buf = vec![0u8; req_len];
        stream.read_exact(&mut req_buf).expect("read req body");
        let resp = serde_json::to_vec(&ProviderVerdictResponse {
            provider_id: provider_id.to_owned(),
            verdict: ProviderVerdictKind::StepUp,
            reason_code: format!("provider/{provider_id}/review"),
            reason: "requires step-up review".to_owned(),
            rewritten_target: None,
            latency_ms: 2,
        })
        .expect("serialize resp");
        let resp_len = u32::try_from(resp.len()).expect("resp len u32");
        stream
            .write_all(&resp_len.to_be_bytes())
            .and_then(|()| stream.write_all(&resp))
            .and_then(|()| stream.flush())
            .expect("write resp");
    }

    fn run_broker_tightening_check(endpoint: &str) {
        let root = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!("grdr-brk-daemon-{}", uuid::Uuid::now_v7().simple()));
        let prov_dir = root.join("providers.d");
        std::fs::create_dir_all(&prov_dir).expect("create providers.d");
        let (signer, trusted_keys) = test_signer();
        let manifest = format!(
            "schema: grdr.hook-broker.provider/v1alpha1\nid: com.example.live\nendpoint: {endpoint}\ncapabilities:\n  action_classes: [exec]\n  max_capture_level: metadata_only\n  on_failure: fail_closed\n  trust_model: deterministic_rule\n  may_modify: false\n  timeout_ms: 500\n  priority: 10\n"
        );
        std::fs::write(prov_dir.join("01-live.yaml"), &manifest).expect("write manifest");
        std::fs::write(
            prov_dir.join("01-live.yaml.sig"),
            sign_provider_manifest_dsse(manifest.as_bytes(), &signer).expect("sign manifest"),
        )
        .expect("write sig");

        let (broker, refusal) = load_hook_broker_from_dir(
            &root,
            &trusted_keys,
            InstallProfile::User,
            &BrokerBrand::workspace_default().product_name,
        );
        assert!(refusal.is_none(), "unexpected refusal: {refusal:?}");
        let broker_slot = Mutex::new(broker);
        let engine_slot = Mutex::new(ChildSlot::empty());
        let mut out = EngineOutcome {
            verdict: WireVerdict::Allow,
            rule_id: "policy.allow".to_owned(),
            reason: "ok".to_owned(),
            labels: Vec::new(),
            floor_fallback: false,
            degraded_reason: String::new(),
            consumed_grant_ids: Vec::new(),
            authored_records: Vec::new(),
            approval: None,
            approval_denied: false,
        };
        evaluate_with_broker(
            &broker_slot,
            &engine_slot,
            &sample_attempt("echo hello"),
            &EngineForwardFrame::default(),
            &mut out,
            1_000,
        );
        assert_eq!(out.verdict, WireVerdict::Ask);
        assert_eq!(out.rule_id, "provider/com.example.live/review");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn live_windows_named_pipe_provider_tightens_allow_with_peer_auth() {
        let pipe_name = format!(r"\\.\pipe\grdr-brk-test-{}", uuid::Uuid::now_v7().simple());
        let sddl = "D:(A;;GA;;;OW)(A;;0x00120083;;;AU)S:(ML;;NW;;;ME)";
        let mut acceptor =
            grdr_ipc_os::windows_pipe_server::WindowsNamedPipeAcceptor::bind(&pipe_name, sddl)
                .expect("bind named pipe");
        let srv = std::thread::spawn(move || {
            let mut stream = acceptor
                .accept(Duration::from_secs(5))
                .expect("accept client");
            serve_one_response(&mut stream, "com.example.live");
        });
        run_broker_tightening_check(&pipe_name);
        srv.join().expect("join pipe server");
    }

    #[cfg(unix)]
    #[test]
    fn live_unix_socket_provider_tightens_allow_with_peer_auth() {
        let base = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("/var/run"));
        let sock_dir = base.join(format!(".grdr-brk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sock_dir);
        std::fs::create_dir_all(&sock_dir).expect("create sock dir");
        let sock_path = sock_dir.join("p.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock_path).expect("bind unix sock");
        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            serve_one_response(&mut stream, "com.example.live");
        });
        let endpoint = format!("unix://{}", sock_path.display());
        run_broker_tightening_check(&endpoint);
        srv.join().expect("join unix server");
        let _ = std::fs::remove_dir_all(&sock_dir);
    }
}
