// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Runtime MCP controls for decoy honeytokens (`E1`), CoW snapshot obligation checks (`F2`),
//! production target identification (`A5`), and clipboard-write `ui.act` sensing (`G3`).

use std::collections::BTreeSet;
use std::sync::Arc;

use grdr_crypto::{domain_hmac_sha256, encode_lower_hex, fill_random};
use grdr_llm_proto::decoy_registry::{DecoyDigest, DecoyRegistry};
use grdr_model::eval::ObligationKind;
use grdr_model::{ControlPointCaps, ObligationSupport, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::McpBrokerError;

const DEFAULT_MCP_EGRESS_MANIFEST: &str = include_str!("../manifests/egress_controls.json");
const HONEYTOKEN_HMAC_DOMAIN: &str = "grdr.mcp.decoy.honeytoken.v1";
const CLIPBOARD_HMAC_DOMAIN: &str = "grdr.mcp.clipboard.ui_act.v1";

#[derive(Clone)]
struct ZeroizedHmacKey(Zeroizing<[u8; 32]>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardCommandRule {
    pub id: String,
    pub binary: String,
    #[serde(default)]
    pub arg_patterns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardReadExclusion {
    pub binary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpEgressControlsManifest {
    pub schema_version: u32,
    #[serde(default)]
    pub clipboard_write_commands: Vec<ClipboardCommandRule>,
    #[serde(default)]
    pub clipboard_read_only_exclusions: Vec<ClipboardReadExclusion>,
    #[serde(default)]
    pub default_production_target_prefixes: Vec<String>,
    #[serde(default)]
    pub snapshot_obligation_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardUiActSignal {
    pub rule_id: String,
    pub binary: String,
    pub target: String,
}

#[derive(Debug, Clone)]
pub struct McpRuntimeControls {
    honeytokens: DecoyRegistry,
    clipboard_hmac_key: ZeroizedHmacKey,
    production_targets: BTreeSet<String>,
    manifest: McpEgressControlsManifest,
    pub control_point_caps: ControlPointCaps,
}

impl std::fmt::Debug for ZeroizedHmacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED_HMAC_KEY]")
    }
}

impl McpEgressControlsManifest {
    pub fn default_embedded() -> Result<Self, McpBrokerError> {
        let parsed: Self = serde_json::from_str(DEFAULT_MCP_EGRESS_MANIFEST).map_err(|e| {
            McpBrokerError::Transport(format!("invalid MCP egress_controls manifest JSON: {e}"))
        })?;
        if parsed.schema_version != 1 {
            return Err(McpBrokerError::Transport(
                "unsupported MCP egress_controls schema_version".into(),
            ));
        }
        Ok(parsed)
    }
}

fn new_decoy_registry() -> Result<DecoyRegistry, McpBrokerError> {
    let mut key = Zeroizing::new([0u8; 32]);
    fill_random(key.as_mut())
        .map_err(|e| McpBrokerError::Transport(format!("CSPRNG MCP decoy key init failed: {e}")))?;
    let mut seed = [0u8; 8];
    fill_random(&mut seed).map_err(|e| {
        McpBrokerError::Transport(format!("CSPRNG MCP fingerprint init failed: {e}"))
    })?;
    let digest: DecoyDigest =
        Arc::new(move |value| domain_hmac_sha256(key.as_slice(), HONEYTOKEN_HMAC_DOMAIN, value));
    Ok(DecoyRegistry::new(u64::from_le_bytes(seed), digest))
}

impl McpRuntimeControls {
    pub fn try_new(control_point_caps: ControlPointCaps) -> Result<Self, McpBrokerError> {
        let manifest = McpEgressControlsManifest::default_embedded()?;
        let mut raw_key = Zeroizing::new([0u8; 32]);
        fill_random(raw_key.as_mut()).map_err(|e| {
            McpBrokerError::Transport(format!("CSPRNG MCP hmac key init failed: {e}"))
        })?;
        let honeytokens = new_decoy_registry()?;
        Ok(Self {
            honeytokens,
            clipboard_hmac_key: ZeroizedHmacKey(raw_key),
            production_targets: BTreeSet::new(),
            manifest,
            control_point_caps,
        })
    }

    pub fn register_honeytoken_plaintext(
        &mut self,
        token_id: &str,
        token_value: &str,
    ) -> Result<(), McpBrokerError> {
        self.honeytokens
            .register(token_id, token_value)
            .map_err(|err| {
                McpBrokerError::FailClosed(format!("decoy honeytoken `{token_id}`: {err}"))
            })
    }

    /// Finds a registered decoy anywhere in `text`, whatever characters surround it.
    #[must_use]
    pub fn check_honeytokens(&self, text: &str) -> Option<&str> {
        self.honeytokens.find_in_text(text)
    }

    /// Finds a registered decoy in a URL-like text, as written and percent-decoded.
    #[must_use]
    pub fn check_honeytokens_in_target(&self, target: &str) -> Option<&str> {
        self.honeytokens.find_in_uri(target)
    }

    /// Finds a registered decoy in tool arguments: in every JSON string with its escapes
    /// resolved, and in the serialised form.
    #[must_use]
    pub fn check_honeytokens_in_value(&self, value: &Value) -> Option<&str> {
        self.honeytokens.find_in_value(value)
    }

    pub fn add_production_target(&mut self, target: &str) {
        let norm = target.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            self.production_targets.insert(norm);
        }
    }

    #[must_use]
    pub fn is_production_target(&self, target: &str) -> bool {
        let lower = target.trim().to_ascii_lowercase();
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
        self.production_targets.iter().any(|reg| {
            lower == *reg
                || host_part == *reg
                || host_part.ends_with(&format!(".{reg}"))
                || lower.ends_with(&format!(".{reg}"))
                || lower.contains(reg)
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
                    self.clipboard_hmac_key.0.as_slice(),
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
                "GRDR-MCP-0007: policy requires CoW snapshot obligation that MCP broker cannot enforce"
                    .into(),
            ));
        }
        Ok(verdict)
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
