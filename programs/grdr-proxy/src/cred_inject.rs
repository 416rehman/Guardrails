// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Inject-mode credential substitution powered by `grdr-identity::CredentialBroker`.
//! Real upstream credentials stay vaulted in memory (`Zeroizing`) and are never exposed
//! to child sessions or logs.

use std::collections::BTreeMap;

use axum::http::HeaderMap;
use axum::http::header::{HeaderName, HeaderValue};
use grdr_crypto::constant_time_eq;
use grdr_identity::{
    BrokerPolicy, BrokerRequest, Ceiling, CredentialBinding, CredentialBroker, CredentialClass,
    CredentialMode, SpiffeId,
};
use jiff::Timestamp;
use zeroize::Zeroizing;

use crate::ProxyError;
pub use crate::peer_provenance::{
    PeerProcess, PeerSocketProvenance, resolve_tcp_loopback_provenance,
    resolve_tcp_loopback_provenance_for_profile,
};
use crate::sr39::SessionRegistration;

#[derive(Clone)]
pub struct VaultedUpstreamSecret {
    pub binding: CredentialBinding,
    pub ceiling: Ceiling,
    pub header_name: String,
    pub header_prefix: String,
    pub secret_value: Zeroizing<String>,
}

pub struct ProxyCredentialManager {
    broker: CredentialBroker,
    vault: BTreeMap<String, VaultedUpstreamSecret>,
}

impl std::fmt::Debug for VaultedUpstreamSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultedUpstreamSecret")
            .field("credential_id", &self.binding.credential_id)
            .field("header_name", &self.header_name)
            .field("secret_value", &"[REDACTED]")
            .finish()
    }
}

impl std::fmt::Debug for ProxyCredentialManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyCredentialManager")
            .field("vaulted_count", &self.vault.len())
            .finish()
    }
}

impl Default for ProxyCredentialManager {
    fn default() -> Self {
        Self::new(BrokerPolicy::default())
    }
}

impl ProxyCredentialManager {
    #[must_use]
    pub fn new(policy: BrokerPolicy) -> Self {
        Self {
            broker: CredentialBroker::new(policy),
            vault: BTreeMap::new(),
        }
    }

    pub fn register_secret(&mut self, entry: VaultedUpstreamSecret) {
        self.vault
            .insert(entry.binding.credential_id.clone(), entry);
    }

    pub fn revoke_session(&mut self, session_id: &str) -> usize {
        self.broker.revoke_by_session(session_id)
    }

    /// Strips any inbound caller credential headers carrying phantom or guessed credentials,
    /// validates a `CredentialMode::Inject` lease through `CredentialBroker`, checks
    /// `allowed_hosts`, and injects the vaulted upstream secret.
    pub fn inject_for_route(
        &mut self,
        reg: &SessionRegistration,
        credential_id: &str,
        upstream_host: &str,
        inbound_headers: &HeaderMap,
        outbound_headers: &mut HeaderMap,
        now: Timestamp,
    ) -> Result<String, ProxyError> {
        let entry = self.vault.get(credential_id).ok_or_else(|| {
            ProxyError::CredentialDenied(format!("unknown credential_id `{credential_id}`"))
        })?;

        if !entry
            .binding
            .allowed_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(upstream_host))
        {
            return Err(ProxyError::CredentialDenied(format!(
                "upstream host `{upstream_host}` is not permitted for credential `{credential_id}`"
            )));
        }

        let expected_phantom = reg
            .expected_phantom_tokens
            .get(credential_id)
            .ok_or_else(|| {
                ProxyError::CredentialDenied(format!(
                    "session `{}` holds no issued phantom lease for credential `{credential_id}`",
                    reg.session_id
                ))
            })?;
        let presented_all = extract_all_presented_tokens(inbound_headers, &entry.header_name)?;
        let presented = match presented_all.as_slice() {
            [single] => *single,
            [] => {
                return Err(ProxyError::CredentialDenied(format!(
                    "missing caller phantom token in `{}` header",
                    entry.header_name
                )));
            }
            _ => {
                return Err(ProxyError::CredentialDenied(format!(
                    "duplicate `{}` credential headers rejected",
                    entry.header_name
                )));
            }
        };
        if !presented.starts_with(&entry.binding.phantom_prefix)
            || !constant_time_eq(presented.as_bytes(), expected_phantom.as_bytes())
        {
            return Err(ProxyError::CredentialDenied(
                "caller phantom token mismatch or wrong prefix".into(),
            ));
        }

        let spiffe_id = SpiffeId::parse(&reg.spiffe_id)
            .map_err(|e| ProxyError::CredentialDenied(e.to_string()))?;

        let broker_req = BrokerRequest {
            session_id: reg.session_id.clone(),
            instance_spiffe_id: spiffe_id,
            device_id: reg.device_id.clone(),
            caller_program: reg.caller_program.clone(),
            requested_class: entry.binding.class,
            requested_action: "invoke".into(),
            requested_resource: format!("https://{upstream_host}/"),
            requested_mode: CredentialMode::Inject,
            requested_ttl_secs: 300,
            session_remaining_secs: 3600,
            attribution_grade: reg.attribution_grade,
            has_session_container: reg.has_session_container,
            containment: reg.containment,
            lifecycle: reg.lifecycle,
            ceiling: Some(entry.ceiling.clone()),
            act_chain_depth: 0,
            dpop_jkt: None,
        };

        let brokered = self
            .broker
            .request_credential(&entry.binding, &broker_req, now)
            .map_err(|e| ProxyError::CredentialDenied(e.to_string()))?;

        let hdr_name = HeaderName::from_bytes(entry.header_name.as_bytes())
            .map_err(|e| ProxyError::Transport(format!("invalid auth header name: {e}")))?;
        let combined = Zeroizing::new(format!("{}{}", entry.header_prefix, *entry.secret_value));
        let hdr_val = HeaderValue::from_str(&combined)
            .map_err(|e| ProxyError::Transport(format!("invalid secret header format: {e}")))?;

        while outbound_headers.remove(&hdr_name).is_some() {}
        outbound_headers.insert(hdr_name, hdr_val);

        Ok(brokered.lease_id)
    }

    /// Scans EVERY header value per vaulted credential header name to detect a phantom token
    /// presented for a host or session/lineage not permitted, raising `cred.phantom.misuse`.
    #[must_use]
    pub fn detect_phantom_misuse(
        &self,
        reg: &SessionRegistration,
        upstream_host: &str,
        inbound_headers: &HeaderMap,
    ) -> Option<String> {
        for (cred_id, entry) in &self.vault {
            let Ok(presented_list) =
                extract_all_presented_tokens(inbound_headers, &entry.header_name)
            else {
                return Some(format!(
                    "cred.phantom.misuse: non-UTF8 credential header `{}` rejected",
                    entry.header_name
                ));
            };
            for presented in presented_list {
                if !presented.starts_with(&entry.binding.phantom_prefix) {
                    continue;
                }
                let host_allowed = entry
                    .binding
                    .allowed_hosts
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(upstream_host));
                let session_matches = reg
                    .expected_phantom_tokens
                    .get(cred_id)
                    .is_some_and(|exp| constant_time_eq(presented.as_bytes(), exp.as_bytes()));
                if !host_allowed {
                    return Some(format!(
                        "cred.phantom.misuse: phantom credential `{cred_id}` presented to non-approved host `{upstream_host}`"
                    ));
                }
                if !session_matches {
                    return Some(format!(
                        "cred.phantom.misuse: phantom credential `{cred_id}` presented by mismatched session `{}`",
                        reg.session_id
                    ));
                }
            }
        }
        None
    }

    /// Rewrites an authorized phantom token into its vaulted real credential inside a
    /// verified plaintext MITM flow (`E2`), refusing swap when `peer_verified` is false.
    pub fn swap_for_mitm_if_present(
        &mut self,
        reg: &SessionRegistration,
        upstream_host: &str,
        inbound_headers: &HeaderMap,
        outbound_headers: &mut HeaderMap,
        peer_verified: bool,
        now: Timestamp,
    ) -> Result<Option<String>, ProxyError> {
        if let Some(misuse) = self.detect_phantom_misuse(reg, upstream_host, inbound_headers) {
            return Err(ProxyError::CredentialDenied(misuse));
        }
        let candidate_ids: Vec<(String, String, String)> = self
            .vault
            .iter()
            .map(|(id, e)| {
                (
                    id.clone(),
                    e.header_name.clone(),
                    e.binding.phantom_prefix.clone(),
                )
            })
            .collect();
        for (cred_id, header_name, prefix) in candidate_ids {
            let presented_list = extract_all_presented_tokens(inbound_headers, &header_name)?;
            if presented_list.iter().any(|tok| tok.starts_with(&prefix)) {
                if !peer_verified {
                    return Err(ProxyError::CredentialDenied(
                        "GRDR-PROXY-0003: swap-credential refused because caller peer_verified=false"
                            .into(),
                    ));
                }
                let lease_id = self.inject_for_route(
                    reg,
                    &cred_id,
                    upstream_host,
                    inbound_headers,
                    outbound_headers,
                    now,
                )?;
                return Ok(Some(lease_id));
            }
        }
        Ok(None)
    }
}

fn extract_all_presented_tokens<'a>(
    headers: &'a HeaderMap,
    header_name: &str,
) -> Result<Vec<&'a str>, ProxyError> {
    let mut tokens = Vec::new();
    for hdr in headers.get_all(header_name) {
        let val = hdr
            .to_str()
            .map_err(|_| {
                ProxyError::CredentialDenied(format!("non-ASCII `{header_name}` header rejected"))
            })?
            .trim();
        if let Some(bearer) = val
            .strip_prefix("Bearer ")
            .or_else(|| val.strip_prefix("bearer "))
        {
            tokens.push(bearer.trim());
        } else {
            tokens.push(val);
        }
    }
    Ok(tokens)
}

#[must_use]
pub fn model_class_ceiling(account_id: &str, host: &str) -> Ceiling {
    let mut classes = std::collections::BTreeSet::new();
    classes.insert(CredentialClass::Model);
    let mut accounts = std::collections::BTreeSet::new();
    accounts.insert(account_id.to_owned());
    let mut actions = std::collections::BTreeSet::new();
    actions.insert("invoke".into());
    Ceiling {
        allowed_classes: classes,
        allowed_accounts: accounts,
        allowed_actions: actions,
        allowed_resource_prefixes: vec![format!("https://{host}/")],
        max_ttl_secs: 900,
        max_depth: 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sr39::EgressState;
    use grdr_identity::{AgentLifecycle, ContainmentStatus};
    use grdr_os_clock::{Clock, SystemClock};

    #[test]
    fn scans_all_multivalue_headers_for_phantom_misuse_and_rejects_duplicate_headers_on_inject() {
        let mut mgr = ProxyCredentialManager::default();
        let phantom = "grdr_ph_ant_expected_secret".to_owned();
        mgr.register_secret(VaultedUpstreamSecret {
            binding: CredentialBinding {
                credential_id: "cred-ant".into(),
                class: CredentialClass::Model,
                account_id: "acct-1".into(),
                allowed_programs: vec!["claude".into()],
                allowed_hosts: vec!["api.anthropic.com".into()],
                upstream_revocable: true,
                upstream_min_ttl_secs: 60,
                phantom_prefix: "grdr_ph_".into(),
            },
            ceiling: model_class_ceiling("acct-1", "api.anthropic.com"),
            header_name: "x-api-key".into(),
            header_prefix: String::new(),
            secret_value: Zeroizing::new("sk-ant-real-secret".into()),
        });
        let mut expected = BTreeMap::new();
        expected.insert("cred-ant".into(), phantom.clone());
        let reg = SessionRegistration {
            session_id: "sess-cred-multi".into(),
            spiffe_id: "spiffe://guardrails.local/agent/claude".into(),
            device_id: "dev-1".into(),
            agent_name: "claude".into(),
            caller_program: "claude".into(),
            instance_token: "tok-1".into(),
            egress: EgressState::Active,
            attribution_grade: 4,
            has_session_container: true,
            containment: ContainmentStatus::Contained,
            lifecycle: AgentLifecycle::Active,
            expected_phantom_tokens: expected,
            routes: BTreeMap::new(),
            session_owner: None,
        };

        // Smuggled phantom token in second x-api-key header sent to evil.example must trigger misuse.
        let mut multi_hdr = HeaderMap::new();
        multi_hdr.append("x-api-key", HeaderValue::from_static("decoy-ordinary"));
        multi_hdr.append("x-api-key", HeaderValue::from_str(&phantom).unwrap());
        let misuse = mgr.detect_phantom_misuse(&reg, "evil.example", &multi_hdr);
        assert!(
            misuse
                .as_deref()
                .is_some_and(|m| m.contains("cred.phantom.misuse")),
            "expected misuse on second header value, got {misuse:?}"
        );

        let now = SystemClock::new().now_wall().unwrap();
        let mut outbound = HeaderMap::new();
        let dup_err = mgr
            .inject_for_route(
                &reg,
                "cred-ant",
                "api.anthropic.com",
                &multi_hdr,
                &mut outbound,
                now,
            )
            .expect_err("duplicate credential header must be rejected fail-closed");
        assert!(
            dup_err.to_string().contains("duplicate")
                && dup_err.to_string().contains("credential headers rejected"),
            "unexpected dup error: {dup_err}"
        );
    }
}
