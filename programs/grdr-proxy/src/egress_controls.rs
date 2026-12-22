// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Runtime egress controls: replica-loss fail-closed reset, sharded session kill,
//! session secret taint tracking, decoy honeytokens, production targets,
//! CoW snapshot obligation enforcement, and clipboard-write `ui.act` sensing.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use grdr_crypto::{domain_hmac_sha256, fill_random};
use grdr_llm_proto::egress_controls::{
    ClipboardUiActSignal, EgressControls, enforce_snapshot_obligation,
};
use grdr_model::eval::ObligationKind;
use grdr_model::{ControlPointCaps, ObligationSupport, SessionLabel, Verdict};
use grdr_ports::WorkspaceCapturePort;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ProxyError;
use crate::honeytoken::{HoneytokenMatcher, new_honeytoken_matcher, register_honeytoken};

const MAX_RETAINED_FINDINGS: usize = 1_024;
const CLIPBOARD_HMAC_DOMAIN: &str = "grdr.clipboard.ui_act.v1";
const SNAPSHOT_UNMET_REASON: &str =
    "GRDR-PROXY-0003: policy requires CoW snapshot obligation that control point cannot enforce";

#[derive(Clone)]
struct ZeroizedHmacKey(Zeroizing<[u8; 32]>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaSyncState {
    #[default]
    Synchronized,
    ResetFailClosed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatFindingEvent {
    pub rule_id: String,
    pub session_id: String,
    pub title: String,
    pub target: String,
}

#[derive(Debug, Clone)]
pub struct ProxyRuntimeControls {
    pub replica_state: ReplicaSyncState,
    pub sharded_kill_sessions: BTreeSet<String>,
    pub session_labels: BTreeMap<String, BTreeSet<SessionLabel>>,
    honeytokens: Arc<HoneytokenMatcher>,
    clipboard_hmac_key: ZeroizedHmacKey,
    egress: EgressControls,
    snapshot_capture: Option<Arc<dyn WorkspaceCapturePort>>,
    pub control_point_caps: ControlPointCaps,
    pub findings: Vec<ThreatFindingEvent>,
}

impl std::fmt::Debug for ZeroizedHmacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED_HMAC_KEY]")
    }
}

impl ProxyRuntimeControls {
    pub fn try_new(mut control_point_caps: ControlPointCaps) -> Result<Self, ProxyError> {
        let egress =
            EgressControls::try_new().map_err(|error| ProxyError::Transport(error.to_string()))?;
        let mut raw_key = Zeroizing::new([0u8; 32]);
        fill_random(raw_key.as_mut())
            .map_err(|e| ProxyError::Transport(format!("CSPRNG clipboard key init failed: {e}")))?;
        control_point_caps.snapshot = ObligationSupport::Unsupported;
        Ok(Self {
            replica_state: ReplicaSyncState::Synchronized,
            sharded_kill_sessions: BTreeSet::new(),
            session_labels: BTreeMap::new(),
            honeytokens: Arc::new(new_honeytoken_matcher()?),
            clipboard_hmac_key: ZeroizedHmacKey(raw_key),
            egress,
            snapshot_capture: None,
            control_point_caps,
            findings: Vec::new(),
        })
    }

    pub fn trigger_replica_state_reset(&mut self) {
        self.replica_state = ReplicaSyncState::ResetFailClosed;
        self.record_finding(
            "session.state-reset",
            "global",
            "Gateway policy state replica lost; entering fail-closed reset",
            "gateway-replica",
        );
    }

    pub fn record_finding(&mut self, rule_id: &str, session_id: &str, title: &str, target: &str) {
        let ev = self.push_finding(rule_id, session_id, title, target);
        tracing::debug!(rule_id = %ev.rule_id, session_id = %ev.session_id, "recorded egress threat finding");
    }

    pub fn restore_synchronized_state(&mut self) {
        self.replica_state = ReplicaSyncState::Synchronized;
    }

    pub fn kill_session_shard(&mut self, session_id: &str) {
        self.sharded_kill_sessions.insert(session_id.to_string());
    }

    pub fn clear_killed_session(&mut self, session_id: &str) {
        self.sharded_kill_sessions.remove(session_id);
    }

    #[must_use]
    pub fn is_session_blocked_by_kill_or_reset(&self, session_id: &str) -> Option<&'static str> {
        if self.replica_state == ReplicaSyncState::ResetFailClosed {
            return Some("session.state-reset");
        }
        if self.sharded_kill_sessions.contains(session_id) {
            return Some("session.egress-killed");
        }
        None
    }

    pub fn mark_session_label(&mut self, session_id: &str, label: SessionLabel) {
        self.session_labels
            .entry(session_id.to_string())
            .or_default()
            .insert(label);
    }

    #[must_use]
    pub fn session_has_secret_taint(&self, session_id: &str) -> bool {
        self.session_labels.get(session_id).is_some_and(|set| {
            set.contains(&SessionLabel::CredentialAccessed)
                || set.contains(&SessionLabel::TaintedExfilRisk)
        })
    }

    pub fn register_honeytoken_plaintext(
        &mut self,
        token_id: &str,
        token_value: &str,
    ) -> Result<(), ProxyError> {
        register_honeytoken(Arc::make_mut(&mut self.honeytokens), token_id, token_value)
    }

    /// A cheap snapshot for scanning large payloads without holding the controls lock.
    #[must_use]
    pub fn honeytoken_matcher(&self) -> Arc<HoneytokenMatcher> {
        Arc::clone(&self.honeytokens)
    }

    #[must_use]
    pub fn check_honeytokens(&self, text: &str) -> Option<&str> {
        self.honeytokens.find_in_text(text)
    }

    pub fn add_production_target(&mut self, target: &str) {
        self.egress.add_production_target(target);
    }

    #[must_use]
    pub fn is_production_target(&self, target: &str) -> bool {
        self.egress.is_production_target(target)
    }

    #[must_use]
    pub fn clipboard_write(&self, command_or_args: &str) -> Option<ClipboardUiActSignal> {
        self.egress
            .clipboard_write_signal(command_or_args, |input| {
                domain_hmac_sha256(
                    self.clipboard_hmac_key.0.as_slice(),
                    CLIPBOARD_HMAC_DOMAIN,
                    input,
                )
            })
    }

    /// Sets snapshot obligation support. `Supported` requires an attached capture port; without
    /// one the capability stays `Unsupported` so the obligation fails closed.
    pub fn set_snapshot_support(&mut self, support: ObligationSupport) {
        self.control_point_caps.snapshot = match support {
            ObligationSupport::Supported if self.snapshot_capture.is_none() => {
                ObligationSupport::Unsupported
            }
            other => other,
        };
    }

    /// Makes the `snapshot` obligation satisfiable: from now on it is met only after `capture`
    /// has copied every concrete workspace file target the action is about to change.
    pub fn attach_snapshot_capture(&mut self, capture: Arc<dyn WorkspaceCapturePort>) {
        self.control_point_caps.snapshot = ObligationSupport::Supported;
        self.snapshot_capture = Some(capture);
    }

    #[must_use]
    pub fn snapshot_capture_state(
        &self,
    ) -> (ObligationSupport, Option<Arc<dyn WorkspaceCapturePort>>) {
        (
            self.control_point_caps.snapshot,
            self.snapshot_capture.clone(),
        )
    }

    pub fn enforce_cow_snapshot_obligation(
        &self,
        obligations: &[ObligationKind],
        verdict: Verdict,
        session_id: &str,
        targets: &[String],
    ) -> Result<Verdict, (&'static str, String)> {
        enforce_cow_snapshot_with_capture(
            self.control_point_caps.snapshot,
            self.snapshot_capture.as_deref(),
            obligations,
            verdict,
            session_id,
            targets,
        )
    }

    pub fn record_phantom_misuse(
        &mut self,
        session_id: &str,
        host: &str,
        detail: &str,
    ) -> ThreatFindingEvent {
        self.push_finding(
            "cred.phantom.misuse",
            session_id,
            &format!("Phantom credential misuse detected ({detail})"),
            host,
        )
    }

    pub fn push_finding(
        &mut self,
        rule_id: &str,
        session_id: &str,
        title: &str,
        target: &str,
    ) -> ThreatFindingEvent {
        let ev = ThreatFindingEvent {
            rule_id: rule_id.to_string(),
            session_id: session_id.to_string(),
            title: title.to_string(),
            target: target.to_string(),
        };
        if self.findings.len() >= MAX_RETAINED_FINDINGS {
            self.findings.remove(0);
        }
        self.findings.push(ev.clone());
        ev
    }
}

pub(crate) fn enforce_cow_snapshot_with_capture(
    support: ObligationSupport,
    capture: Option<&dyn WorkspaceCapturePort>,
    obligations: &[ObligationKind],
    verdict: Verdict,
    session_id: &str,
    targets: &[String],
) -> Result<Verdict, (&'static str, String)> {
    let verdict =
        enforce_snapshot_obligation(support, obligations, verdict, SNAPSHOT_UNMET_REASON)?;
    if !obligations.contains(&ObligationKind::Snapshot) {
        return Ok(verdict);
    }
    let Some(capture) = capture else {
        return Err(("policy.obligation-unmet", SNAPSHOT_UNMET_REASON.to_owned()));
    };
    if targets.is_empty() {
        return Err((
            "policy.obligation-unmet",
            format!("{SNAPSHOT_UNMET_REASON} (no concrete file targets)"),
        ));
    }
    capture
        .capture_before_write(session_id, targets)
        .map_err(|err| {
            (
                "policy.obligation-unmet",
                format!("{SNAPSHOT_UNMET_REASON} ({})", err.code),
            )
        })?;
    Ok(verdict)
}

/// Clones the snapshot capability under `state.controls`, drops the mutex before disk I/O, and
/// runs `capture_before_write` on Tokio's blocking pool.
pub(crate) async fn enforce_snapshot_for_state<C: crate::ProxyDecisionClient + 'static>(
    state: &crate::router::ProxyGatewayState<C>,
    session_id: &str,
    targets: &[String],
) -> Result<(), (&'static str, String)> {
    let (support, capture) = state.controls.lock().await.snapshot_capture_state();
    let session_id = session_id.to_owned();
    let targets = targets.to_vec();
    tokio::task::spawn_blocking(move || {
        enforce_cow_snapshot_with_capture(
            support,
            capture.as_deref(),
            &[ObligationKind::Snapshot],
            Verdict::Allow,
            &session_id,
            &targets,
        )
        .map(|_| ())
    })
    .await
    .map_err(|_| {
        (
            "policy.obligation-unmet",
            format!("{SNAPSHOT_UNMET_REASON} (capture worker failed)"),
        )
    })?
}

/// Checks whether a relay receipt demands a snapshot obligation and enforces it over any JSON
/// file targets extracted from `parsed_req`. Returns `Err(reason)` when the action must be denied.
pub(crate) async fn enforce_relay_snapshot_obligation<C: crate::ProxyDecisionClient + 'static>(
    state: &crate::router::ProxyGatewayState<C>,
    session_id: &str,
    receipt: &grdr_model::DecisionReceipt,
    parsed_req: Option<&grdr_mcp_proto::McpRequest>,
) -> Result<(), String> {
    if receipt.rule_id.as_deref() != Some("obligation.snapshot")
        && !receipt.reason.contains("obligation:snapshot")
    {
        return Ok(());
    }
    let extracted = parsed_req.map_or(Ok(Vec::new()), |r| {
        grdr_llm_proto::egress_controls::extract_file_targets_from_json(&r.arguments)
    });
    match extracted {
        Ok(snapshot_targets) => enforce_snapshot_for_state(state, session_id, &snapshot_targets)
            .await
            .map_err(|(rule_code, detail)| format!("{rule_code}: {detail}")),
        Err(reason) => Err(format!(
            "policy.obligation-unmet: GRDR-PROXY-0003: {reason}"
        )),
    }
}
