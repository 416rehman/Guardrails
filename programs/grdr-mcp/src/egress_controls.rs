// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Runtime MCP controls for decoy honeytokens (`E1`), CoW snapshot obligation checks (`F2`),
//! production target identification (`A5`), and clipboard-write `ui.act` sensing (`G3`).

use std::sync::Arc;

use grdr_crypto::{domain_hmac_sha256, fill_random};
use grdr_llm_proto::decoy_registry::{DecoyDigest, DecoyRegistry};
use grdr_llm_proto::egress_controls::{
    ClipboardUiActSignal, EgressControls, enforce_snapshot_obligation,
};
use grdr_model::eval::ObligationKind;
use grdr_model::{ControlPointCaps, ObligationSupport, Verdict};
use grdr_ports::WorkspaceCapturePort;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::McpBrokerError;

const HONEYTOKEN_HMAC_DOMAIN: &str = "grdr.mcp.decoy.honeytoken.v1";
const CLIPBOARD_HMAC_DOMAIN: &str = "grdr.mcp.clipboard.ui_act.v1";
const SNAPSHOT_UNMET_REASON: &str =
    "GRDR-MCP-0007: policy requires CoW snapshot obligation that MCP broker cannot enforce";

#[derive(Clone)]
struct ZeroizedHmacKey(Zeroizing<[u8; 32]>);

#[derive(Debug, Clone)]
pub struct McpRuntimeControls {
    honeytokens: DecoyRegistry,
    clipboard_hmac_key: ZeroizedHmacKey,
    egress: EgressControls,
    snapshot_capture: Option<Arc<dyn WorkspaceCapturePort>>,
    pub control_point_caps: ControlPointCaps,
}

impl std::fmt::Debug for ZeroizedHmacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED_HMAC_KEY]")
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
    pub fn try_new(mut control_point_caps: ControlPointCaps) -> Result<Self, McpBrokerError> {
        let egress = EgressControls::try_new()
            .map_err(|error| McpBrokerError::Transport(error.to_string()))?;
        let mut raw_key = Zeroizing::new([0u8; 32]);
        fill_random(raw_key.as_mut()).map_err(|e| {
            McpBrokerError::Transport(format!("CSPRNG MCP hmac key init failed: {e}"))
        })?;
        let honeytokens = new_decoy_registry()?;
        control_point_caps.snapshot = ObligationSupport::Unsupported;
        Ok(Self {
            honeytokens,
            clipboard_hmac_key: ZeroizedHmacKey(raw_key),
            egress,
            snapshot_capture: None,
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
        self.egress.add_production_target(target);
    }

    #[must_use]
    pub fn is_production_target(&self, target: &str) -> bool {
        self.egress.is_production_target(target)
    }

    #[must_use]
    pub fn detect_clipboard_write(&self, command_or_args: &str) -> Option<ClipboardUiActSignal> {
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

    pub fn enforce_cow_snapshot_obligation(
        &self,
        obligations: &[ObligationKind],
        verdict: Verdict,
        session_id: &str,
        targets: &[String],
    ) -> Result<Verdict, (&'static str, String)> {
        let verdict = enforce_snapshot_obligation(
            self.control_point_caps.snapshot,
            obligations,
            verdict,
            SNAPSHOT_UNMET_REASON,
        )?;
        if !obligations.contains(&ObligationKind::Snapshot) {
            return Ok(verdict);
        }
        let Some(capture) = &self.snapshot_capture else {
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
}
