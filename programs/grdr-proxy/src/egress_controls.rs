// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Runtime egress controls: replica-loss fail-closed reset, sharded session kill,
//! session secret taint tracking, decoy honeytokens, production targets,
//! CoW snapshot obligation enforcement, and clipboard-write `ui.act` sensing.

use std::collections::{BTreeMap, BTreeSet};

use grdr_crypto::{constant_time_eq, domain_hmac_sha256, encode_lower_hex, fill_random};
use grdr_model::eval::ObligationKind;
use grdr_model::{ControlPointCaps, ObligationSupport, SessionLabel, Verdict};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ProxyError;

const DEFAULT_EGRESS_CONTROLS_MANIFEST: &str = include_str!("../manifests/egress_controls.json");
const MAX_RETAINED_FINDINGS: usize = 1_024;
const CLIPBOARD_HMAC_DOMAIN: &str = "grdr.clipboard.ui_act.v1";

#[derive(Clone)]
struct ZeroizedHmacKey(Zeroizing<[u8; 32]>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaSyncState {
    #[default]
    Synchronized,
    ResetFailClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClipboardCommandRule {
    pub id: String,
    pub binary: String,
    #[serde(default)]
    pub arg_patterns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClipboardExclusionRule {
    pub binary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EgressControlsManifest {
    pub schema_version: u32,
    pub clipboard_write_commands: Vec<ClipboardCommandRule>,
    #[serde(default)]
    pub clipboard_read_only_exclusions: Vec<ClipboardExclusionRule>,
    #[serde(default)]
    pub default_production_target_prefixes: Vec<String>,
    pub snapshot_obligation_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoneytokenDescriptor {
    pub token_id: String,
    pub hmac_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardUiActSignal {
    pub rule_id: String,
    pub binary: String,
    pub target: String,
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
    pub honeytokens: Vec<HoneytokenDescriptor>,
    pub honeytoken_hmac_domain: String,
    honeytoken_hmac_key: ZeroizedHmacKey,
    pub production_targets: BTreeSet<String>,
    pub manifest: EgressControlsManifest,
    pub control_point_caps: ControlPointCaps,
    pub findings: Vec<ThreatFindingEvent>,
}

impl std::fmt::Debug for ZeroizedHmacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED_HMAC_KEY]")
    }
}

impl EgressControlsManifest {
    pub fn default_embedded() -> Result<Self, ProxyError> {
        Self::from_json(DEFAULT_EGRESS_CONTROLS_MANIFEST)
    }

    pub fn from_json(raw: &str) -> Result<Self, ProxyError> {
        let parsed: Self = serde_json::from_str(raw)
            .map_err(|e| ProxyError::Transport(format!("invalid egress_controls manifest: {e}")))?;
        if parsed.schema_version != 1 {
            return Err(ProxyError::Transport(
                "unsupported egress_controls schema_version".to_string(),
            ));
        }
        Ok(parsed)
    }
}

impl ProxyRuntimeControls {
    pub fn try_new(control_point_caps: ControlPointCaps) -> Result<Self, ProxyError> {
        let manifest = EgressControlsManifest::default_embedded()?;
        let mut raw_key = Zeroizing::new([0u8; 32]);
        fill_random(raw_key.as_mut()).map_err(|e| {
            ProxyError::Transport(format!("CSPRNG honeytoken key init failed: {e}"))
        })?;
        Ok(Self {
            replica_state: ReplicaSyncState::Synchronized,
            sharded_kill_sessions: BTreeSet::new(),
            session_labels: BTreeMap::new(),
            honeytokens: Vec::new(),
            honeytoken_hmac_domain: "grdr.decoy.honeytoken.v1".to_string(),
            honeytoken_hmac_key: ZeroizedHmacKey(raw_key),
            production_targets: BTreeSet::new(),
            manifest,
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

    pub fn set_honeytoken_hmac_key(&mut self, key: [u8; 32]) {
        self.honeytoken_hmac_key = ZeroizedHmacKey(Zeroizing::new(key));
    }

    pub fn register_honeytoken_plaintext(&mut self, token_id: &str, token_value: &str) {
        let digest = domain_hmac_sha256(
            self.honeytoken_hmac_key.0.as_slice(),
            &self.honeytoken_hmac_domain,
            token_value.as_bytes(),
        );
        self.honeytokens.push(HoneytokenDescriptor {
            token_id: token_id.to_string(),
            hmac_digest: digest,
        });
    }

    pub fn register_honeytoken_digest(&mut self, token_id: &str, hmac_digest: [u8; 32]) {
        self.honeytokens.push(HoneytokenDescriptor {
            token_id: token_id.to_string(),
            hmac_digest,
        });
    }

    #[must_use]
    pub fn check_honeytokens(&self, text: &str) -> Option<&str> {
        if self.honeytokens.is_empty() || text.is_empty() {
            return None;
        }
        for candidate in extract_candidate_tokens(text) {
            let probe = domain_hmac_sha256(
                self.honeytoken_hmac_key.0.as_slice(),
                &self.honeytoken_hmac_domain,
                candidate.as_bytes(),
            );
            for decoy in &self.honeytokens {
                if constant_time_eq(&probe, &decoy.hmac_digest) {
                    return Some(&decoy.token_id);
                }
            }
        }
        None
    }

    pub fn add_production_target(&mut self, target: &str) {
        let norm = target.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            self.production_targets.insert(norm);
        }
    }

    #[must_use]
    pub fn is_production_target(&self, host_or_account: &str) -> bool {
        let lower = host_or_account.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return false;
        }
        let host_part = extract_host_from_target(&lower);
        if self
            .manifest
            .default_production_target_prefixes
            .iter()
            .any(|pfx| {
                let pfx_l = pfx.to_ascii_lowercase();
                lower.starts_with(&pfx_l) || host_part.starts_with(&pfx_l)
            })
        {
            return true;
        }
        self.production_targets.iter().any(|registered| {
            lower == *registered
                || host_part == *registered
                || host_part.ends_with(&format!(".{registered}"))
                || lower.ends_with(&format!(".{registered}"))
                || lower.contains(registered)
        })
    }

    #[must_use]
    pub fn detect_clipboard_write(&self, command_or_args: &str) -> Option<ClipboardUiActSignal> {
        let lower = command_or_args.to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        for seg in split_shell_segments(&lower) {
            let words: Vec<&str> = seg
                .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')'))
                .filter(|w| !w.is_empty())
                .collect();
            if words.is_empty() {
                continue;
            }
            for rule in &self.manifest.clipboard_write_commands {
                let bin_lower = rule.binary.to_ascii_lowercase();
                if !words.iter().any(|w| basename_eq(w, &bin_lower)) {
                    continue;
                }
                if bin_lower == "xclip" && words.iter().any(|w| *w == "-o" || *w == "-out") {
                    continue;
                }
                if self
                    .manifest
                    .clipboard_read_only_exclusions
                    .iter()
                    .any(|excl| excl.binary.eq_ignore_ascii_case(&bin_lower))
                {
                    continue;
                }
                if !rule.arg_patterns.is_empty()
                    && !rule
                        .arg_patterns
                        .iter()
                        .any(|pat| words.contains(&pat.to_ascii_lowercase().as_str()))
                {
                    continue;
                }
                let digest = domain_hmac_sha256(
                    self.honeytoken_hmac_key.0.as_slice(),
                    CLIPBOARD_HMAC_DOMAIN,
                    command_or_args.as_bytes(),
                );
                let hex = encode_lower_hex(&digest);
                let target = format!(
                    "clipboard-write:{}#{}",
                    rule.binary,
                    hex.get(..16).unwrap_or("hmac")
                );
                return Some(ClipboardUiActSignal {
                    rule_id: rule.id.clone(),
                    binary: rule.binary.clone(),
                    target,
                });
            }
        }
        None
    }

    pub fn set_snapshot_support(&mut self, support: ObligationSupport) {
        self.control_point_caps.snapshot = support;
    }

    pub fn enforce_cow_snapshot_obligation(
        &self,
        obligations: &[ObligationKind],
        verdict: Verdict,
    ) -> Result<Verdict, (&'static str, String)> {
        if obligations.contains(&ObligationKind::Snapshot)
            && self.control_point_caps.snapshot != ObligationSupport::Supported
        {
            return Err((
                "policy.obligation-unmet",
                "GRDR-PROXY-0003: policy requires CoW snapshot obligation that control point cannot enforce"
                    .to_string(),
            ));
        }
        Ok(verdict)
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

fn split_shell_segments(cmd: &str) -> impl Iterator<Item = &str> {
    cmd.split([';', '|', '&', '\n', '\r'])
}

fn extract_host_from_target(lower: &str) -> &str {
    let after_scheme = lower.split_once("://").map_or(lower, |(_, rest)| rest);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if host_port.matches(':').count() == 1 {
        host_port.split(':').next().unwrap_or(host_port)
    } else {
        host_port
    }
}

fn basename_eq(token: &str, expected: &str) -> bool {
    let base = token.rsplit(['/', '\\']).next().unwrap_or(token);
    base == expected
}

fn extract_candidate_tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\''
                    | ','
                    | ';'
                    | '='
                    | '{'
                    | '}'
                    | '['
                    | ']'
                    | '<'
                    | '>'
                    | '&'
                    | '('
                    | ')'
                    | ':'
                    | '/'
                    | '@'
                    | '?'
                    | '|'
            )
    })
    .filter(|s| s.len() >= 8)
}
