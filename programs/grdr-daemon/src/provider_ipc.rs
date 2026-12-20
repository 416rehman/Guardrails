// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Peer-authenticated IPC `VerdictProvider` transport and `HookBrokerEngine` wiring inside
//! `grdr-daemon` (`docs/design/07` section 7, `docs/design/26`).

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
/// sockets, overlapped `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` named pipes with server
/// process token + owner SID verification on Windows). Rejects unauthenticated HTTP and refuses
/// `mtls://` until mTLS client identity is configured.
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
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return Err(ProviderEvalError::Timeout);
        };
        #[cfg(unix)]
        if let Some(rest) = endpoint.strip_prefix("unix:///") {
            return call_unix_socket(
                rest,
                self.profile,
                request_bytes,
                deadline,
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
                deadline,
                max_response_bytes,
            );
        }
        let _ = (timeout, deadline, max_response_bytes);
        Err(ProviderEvalError::Unavailable(
            "unsupported peer-authenticated provider endpoint on this OS".to_owned(),
        ))
    }
}

fn map_ipc_err(err: grdr_ipc_os::IpcError) -> ProviderEvalError {
    match err {
        grdr_ipc_os::IpcError::DeadlineExceeded { .. } => ProviderEvalError::Timeout,
        other => ProviderEvalError::Unavailable(other.to_string()),
    }
}

fn encode_length_prefixed(payload: &[u8]) -> Result<Vec<u8>, ProviderEvalError> {
    let len = u32::try_from(payload.len())
        .map_err(|_| ProviderEvalError::MalformedResponse("request exceeds u32 length".into()))?;
    let mut out = Vec::with_capacity(payload.len().saturating_add(4));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn validate_response_len(
    len_buf: [u8; 4],
    max_response_bytes: usize,
) -> Result<usize, ProviderEvalError> {
    let resp_len = usize::try_from(u32::from_be_bytes(len_buf)).map_err(|_| {
        ProviderEvalError::MalformedResponse("provider IPC response length invalid".into())
    })?;
    if resp_len == 0 || resp_len > max_response_bytes {
        return Err(ProviderEvalError::MalformedResponse(
            "provider IPC response empty or exceeds bound".into(),
        ));
    }
    Ok(resp_len)
}

#[cfg(unix)]
fn call_unix_socket(
    path_without_leading_slash: &str,
    profile: InstallProfile,
    request_bytes: &[u8],
    deadline: Instant,
    max_response_bytes: usize,
) -> Result<Vec<u8>, ProviderEvalError> {
    use std::path::PathBuf;

    let path = PathBuf::from(format!("/{path_without_leading_slash}"));
    grdr_peer_os::fs_open::check_no_ancestor_symlinks(&path).map_err(|err| {
        ProviderEvalError::Unavailable(format!("provider socket path rejected: {err}"))
    })?;
    let stream = grdr_ipc_os::unix_domain_connect::connect_unix_deadline(&path, deadline)
        .map_err(map_ipc_err)?;
    let mut link =
        grdr_ipc_os::UnixDomainLink::from_stream(stream, now_wall()).map_err(map_ipc_err)?;
    let (peer_uid, _) = grdr_peer_os::unix_peer::read_unix_socket_peer_ids(link.borrowed_fd())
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
    let framed = encode_length_prefixed(request_bytes)?;
    link.write_all_raw_until(&framed, deadline)
        .map_err(map_ipc_err)?;
    let mut len_buf = [0u8; 4];
    link.read_exact_raw_until(&mut len_buf, deadline)
        .map_err(map_ipc_err)?;
    let resp_len = validate_response_len(len_buf, max_response_bytes)?;
    let mut buf = vec![0u8; resp_len];
    link.read_exact_raw_until(&mut buf, deadline)
        .map_err(map_ipc_err)?;
    Ok(buf)
}

#[cfg(windows)]
fn call_windows_pipe(
    endpoint: &str,
    profile: InstallProfile,
    request_bytes: &[u8],
    timeout: Duration,
    deadline: Instant,
    max_response_bytes: usize,
) -> Result<Vec<u8>, ProviderEvalError> {
    use grdr_ipc_os::{
        Connector as _, FixedTimestampSource, IpcDeadline, LocalEndpointAddress,
        WindowsNamedPipeConnector,
    };

    let timeout_ms = u64::try_from(timeout.as_millis().max(1)).unwrap_or(u64::MAX);
    let ipc_deadline = IpcDeadline::from_millis_capped(timeout_ms, timeout_ms);
    let addr = LocalEndpointAddress::WindowsPipe {
        pipe_name: endpoint.to_owned(),
    };
    let clock = FixedTimestampSource::new(now_wall());
    let link = WindowsNamedPipeConnector::default()
        .connect(&addr, ipc_deadline, &clock)
        .map_err(map_ipc_err)?;
    // Use Profile::User here so win_peer always inspects the live server process token and
    // is_app_container flag (Profile::Protected skips token inspection when service_names is empty).
    let claims = grdr_peer_os::win_peer::read_windows_pipe_server(
        link.borrowed_handle(),
        grdr_wire::peer_auth::Profile::User,
        &[],
        &[],
    )
    .map_err(|err| {
        ProviderEvalError::Unavailable(format!("verify provider named pipe peer failed: {err}"))
    })?;
    if claims.is_app_container {
        return Err(ProviderEvalError::Unavailable(
            "provider named pipe server running in AppContainer rejected".to_owned(),
        ));
    }
    let my_sid = grdr_peer_os::win_peer::current_process_sid().map_err(|err| {
        ProviderEvalError::Unavailable(format!("resolve current process SID failed: {err}"))
    })?;
    let owner_sid = claims.pipe_owner_sid.as_deref().unwrap_or("");
    let proc_sid = claims.peer_sid.as_str();
    let sid_trusted = |sid: &str| match profile {
        InstallProfile::User => sid == my_sid,
        InstallProfile::Protected => sid == my_sid || sid == "S-1-5-18" || sid == "S-1-5-32-544",
    };
    if !sid_trusted(owner_sid) || !sid_trusted(proc_sid) {
        return Err(ProviderEvalError::Unavailable(format!(
            "provider named pipe identity rejected (owner={owner_sid}, proc={proc_sid})"
        )));
    }
    let framed = encode_length_prefixed(request_bytes)?;
    link.write_all_raw_until(&framed, deadline)
        .map_err(map_ipc_err)?;
    let mut len_buf = [0u8; 4];
    link.read_exact_raw_until(&mut len_buf, deadline)
        .map_err(map_ipc_err)?;
    let resp_len = validate_response_len(len_buf, max_response_bytes)?;
    let mut buf = vec![0u8; resp_len];
    link.read_exact_raw_until(&mut buf, deadline)
        .map_err(map_ipc_err)?;
    Ok(buf)
}

/// Collect explicitly pinned operator/fleet keys that may verify `providers.d/` manifests.
pub(crate) fn provider_trust_keys(data: &DaemonData) -> Vec<TrustedKeyInfo> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for key in data
        .operator_pinned_keys
        .iter()
        .chain(data.fleet_pinned_keys.iter())
    {
        if seen.insert(key.key_id.clone()) {
            out.push(key.clone());
        }
    }
    out
}

/// Load signed `providers.d/` manifests under `data_dir` and build a shared `HookBrokerEngine`.
/// Any signature or schema error refuses the entire set and returns `CoverageGap` findings.
pub(crate) fn load_hook_broker_from_dir(
    data_dir: &Path,
    trusted_keys: &[TrustedKeyInfo],
    profile: InstallProfile,
    product_name: &str,
    device_id: &str,
    device_name: &str,
) -> (Option<Arc<HookBrokerEngine>>, Vec<Finding>) {
    let dir = data_dir.join("providers.d");
    let manifests = match load_providers_dir(&dir, &OsLocalFs, trusted_keys) {
        Ok(list) => list,
        Err(err) => {
            tracing::warn!(code = %err.code, detail = %err.message, "providers.d rejected");
            return (
                None,
                vec![provider_gap_finding(
                    &err.code,
                    "providers-d-rejected",
                    &err.message,
                    "providers.d",
                    device_id,
                    device_name,
                    now_wall(),
                )],
            );
        }
    };
    if manifests.is_empty() {
        return (None, Vec::new());
    }
    let mut findings = Vec::new();
    let transport = OsIpcTransport::new(profile);
    let mut providers: Vec<Arc<dyn grdr_broker::VerdictProvider>> = Vec::new();
    for manifest in &manifests {
        match manifest.kind {
            ProviderKind::Native | ProviderKind::Acs => {
                match IpcVerdictProvider::new(manifest, transport) {
                    Ok(prov) => providers.push(Arc::new(prov)),
                    Err(err) => {
                        tracing::warn!(code = %err.code, id = %manifest.id, "provider manifest rejected");
                        findings.push(provider_gap_finding(
                            &err.code,
                            "providers-d-rejected",
                            &err.message,
                            &manifest.id,
                            device_id,
                            device_name,
                            now_wall(),
                        ));
                        return (None, findings);
                    }
                }
            }
            ProviderKind::CommandHook => {
                tracing::warn!(
                    id = %manifest.id,
                    "signed command-hook manifest not executed directly by grdr-daemon"
                );
                findings.push(provider_gap_finding(
                    "GRDR-DAEM-0004",
                    "provider-command-hook-unsupported",
                    "daemon does not execute command-hook providers directly",
                    &manifest.id,
                    device_id,
                    device_name,
                    now_wall(),
                ));
            }
        }
    }
    if providers.is_empty() {
        return (None, findings);
    }
    let brand = BrokerBrand::with_product_name(product_name);
    match HookBrokerEngine::with_deadline(providers, brand, DEFAULT_PROVIDER_DEADLINE_MS) {
        Ok(engine) => (Some(Arc::new(engine)), findings),
        Err(err) => {
            findings.push(provider_gap_finding(
                &err.code,
                "providers-d-rejected",
                &err.message,
                "providers.d",
                device_id,
                device_name,
                now_wall(),
            ));
            (None, findings)
        }
    }
}

fn provider_gap_finding(
    code: &str,
    title: &str,
    detail: &str,
    target: &str,
    device_id: &str,
    device_name: &str,
    detected_at: Timestamp,
) -> Finding {
    Finding {
        id: format!("find-provider-load-{}", uuid::Uuid::now_v7().simple()),
        session_id: String::new(),
        device_id: device_id.to_owned(),
        device_name: device_name.to_owned(),
        agent_name: String::new(),
        class: FindingClass::CoverageGap,
        finding_class_other: None,
        severity: FindingSeverity::High,
        lifecycle: FindingLifecycle::Open,
        rule_id: Some(code.to_owned()),
        title: title.to_owned(),
        summary: scrub_p8_text(detail),
        target: target.to_owned(),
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

/// Evaluates `broker` without holding any daemon state or broker-slot mutex across blocking IPC.
/// When a provider tightens `Allow` to `Ask` or `Block`, claimed single-use grants are cleared so
/// blocked/held actions never burn grants. Note: `Ask` leaves `out.approval = None` intentionally
/// (fail-safe: no interactive approval prompt binding is minted without a governing policy rule).
pub(crate) fn evaluate_with_broker(
    broker: &HookBrokerEngine,
    engine_slot: &Mutex<ChildSlot>,
    attempt: &ActionAttempt,
    fwd_template: &EngineForwardFrame,
    out: &mut EngineOutcome,
    now_mono_ms: u64,
) {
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
        out.consumed_grant_ids.clear();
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
    use std::io::{Read, Write};

    use grdr_broker::{
        ProviderCapabilities, ProviderCaptureCeiling, ProviderOnFailure, ProviderTrustModel,
        ProviderVerdictResponse, VerdictProvider, sign_provider_manifest_dsse,
    };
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

        let (broker, findings) = load_hook_broker_from_dir(
            &root,
            &trusted_keys,
            InstallProfile::User,
            &BrokerBrand::workspace_default().product_name,
            "dev-test",
            "host-test",
        );
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
        let broker = broker.expect("broker loaded");
        let engine_slot = Mutex::new(ChildSlot::empty());
        let mut out = EngineOutcome {
            verdict: WireVerdict::Allow,
            rule_id: "policy.allow".to_owned(),
            reason: "ok".to_owned(),
            labels: Vec::new(),
            floor_fallback: false,
            degraded_reason: String::new(),
            consumed_grant_ids: vec!["grant-once-1".to_owned()],
            authored_records: Vec::new(),
            approval: None,
            approval_denied: false,
        };
        evaluate_with_broker(
            &broker,
            &engine_slot,
            &sample_attempt("echo hello"),
            &EngineForwardFrame::default(),
            &mut out,
            1_000,
        );
        assert_eq!(out.verdict, WireVerdict::Ask);
        assert_eq!(out.rule_id, "provider/com.example.live/review");
        assert!(out.consumed_grant_ids.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn provider_tightening_allow_to_block_clears_consumed_grant_ids() {
        struct DenyProvider(ProviderCapabilities);
        impl VerdictProvider for DenyProvider {
            fn capabilities(&self) -> &ProviderCapabilities {
                &self.0
            }
            fn evaluate(
                &self,
                _request: &grdr_broker::ProviderEvalRequest,
            ) -> Result<ProviderVerdictResponse, ProviderEvalError> {
                Ok(ProviderVerdictResponse {
                    provider_id: self.0.provider_id.clone(),
                    verdict: ProviderVerdictKind::Deny,
                    reason_code: "provider/p.block/deny".to_owned(),
                    reason: "blocked".to_owned(),
                    rewritten_target: None,
                    latency_ms: 1,
                })
            }
        }
        let caps = ProviderCapabilities {
            provider_id: "p.block".to_owned(),
            action_classes: ["exec".to_owned()].into_iter().collect(),
            max_capture_level: ProviderCaptureCeiling::MetadataOnly,
            on_failure: ProviderOnFailure::FailClosed,
            trust_model: ProviderTrustModel::DeterministicRule,
            may_modify: false,
            timeout_ms: 200,
            priority: 10,
        };
        let broker = HookBrokerEngine::new(
            vec![Arc::new(DenyProvider(caps))],
            BrokerBrand::workspace_default(),
        )
        .expect("broker");
        let engine_slot = Mutex::new(ChildSlot::empty());
        let mut out = EngineOutcome {
            verdict: WireVerdict::Allow,
            rule_id: "policy.allow".to_owned(),
            reason: "ok".to_owned(),
            labels: Vec::new(),
            floor_fallback: false,
            degraded_reason: String::new(),
            consumed_grant_ids: vec!["grant-once-1".to_owned()],
            authored_records: Vec::new(),
            approval: None,
            approval_denied: false,
        };
        evaluate_with_broker(
            &broker,
            &engine_slot,
            &sample_attempt("echo ok"),
            &EngineForwardFrame::default(),
            &mut out,
            1_000,
        );
        assert_eq!(out.verdict, WireVerdict::Block);
        assert!(out.consumed_grant_ids.is_empty());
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
        use std::os::unix::fs::DirBuilderExt as _;

        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(std::path::PathBuf::from)
            .filter(|p| {
                let s = p.to_string_lossy().to_ascii_lowercase();
                !s.starts_with("/tmp") && !s.starts_with("/var/tmp") && !s.starts_with("/dev/shm")
            })
            .or_else(|| std::env::var_os("HOME").map(std::path::PathBuf::from))
            .unwrap_or_else(|| std::path::PathBuf::from("/var/run"));
        let sock_dir = base.join(format!(".grdr-brk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sock_dir);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&sock_dir)
            .expect("create private sock dir");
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
