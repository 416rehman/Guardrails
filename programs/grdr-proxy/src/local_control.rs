// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Daemon `Local` IPC control updates populating `InstanceTokenRegistry`,
//! `ProxyCredentialManager`, D-30 session egress cuts, and global kill switch.

use std::collections::BTreeMap;
use std::path::Path;

use axum::http::header::{HeaderName, HeaderValue};
use grdr_os_clock::{Clock, SystemClock};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use grdr_identity::{AgentLifecycle, ContainmentStatus, CredentialBinding, CredentialClass};
use grdr_model::SessionLabel;

use crate::cred_inject::{VaultedUpstreamSecret, model_class_ceiling};
use crate::ipc_client::IpcProxyDecisionClient;
use crate::router::ProxyGatewayState;
use crate::sr39::{EgressState, RouteUpstream, SessionRegistration};
use crate::tls_bundle::{TrustBundle, export_trust_bundle};
use crate::tls_ca::TlsInterceptionMode;
use crate::{ProxyDecisionClient, ProxyError, SessionPrincipal, TenantHeaderPolicy};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlRouteSpec {
    pub route_id: String,
    pub provider: String,
    pub upstream_url: String,
    #[serde(default)]
    pub credential_id: Option<String>,
    #[serde(default)]
    pub tenant_headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlSessionSpec {
    pub session_id: String,
    pub spiffe_id: String,
    pub device_id: String,
    pub agent_name: String,
    pub caller_program: String,
    pub instance_token: String,
    #[serde(default = "default_attribution_grade")]
    pub attribution_grade: u8,
    #[serde(default = "default_true")]
    pub has_session_container: bool,
    #[serde(default)]
    pub expected_phantom_tokens: BTreeMap<String, String>,
    #[serde(default)]
    pub routes: Vec<ControlRouteSpec>,
    #[serde(default)]
    pub session_owner: Option<SessionPrincipal>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlCredentialSpec {
    pub credential_id: String,
    pub account_id: String,
    #[serde(default)]
    pub allowed_programs: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub phantom_prefix: String,
    pub header_name: String,
    #[serde(default)]
    pub header_prefix: String,
    pub secret_value: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProxyControlUpdate {
    RegisterSession(ControlSessionSpec),
    UpsertCredential(ControlCredentialSpec),
    RevokeCredential {
        session_id: String,
    },
    CutSessionEgress {
        session_id: String,
        reason: String,
    },
    SetGlobalKillSwitch {
        active: bool,
        reason: String,
    },
    KillSessionShard {
        session_id: String,
        reason: String,
    },
    SessionStateReset {
        active: bool,
        reason: String,
    },
    MarkSessionTaint {
        session_id: String,
        label: SessionLabel,
    },
    RegisterHoneytoken {
        token_id: String,
        token_value: String,
    },
    RegisterProductionTarget {
        target: String,
    },
    ConfigureTlsInterception {
        mode: TlsInterceptionMode,
        now_s: Option<i64>,
    },
    /// Writes the read-only CA bundle into `directory`; the typed reply is the bundle path
    /// and the trust variables for the launcher to merge into the session environment.
    ExportTrustBundle {
        directory: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ControlUpdateBatch {
    pub updates: Vec<ProxyControlUpdate>,
}

/// Data a control update hands back to the caller, beyond its one-line acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ControlReply {
    TrustBundle(TrustBundle),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlApplyReport {
    pub applied: usize,
    pub replies: Vec<ControlReply>,
}

impl std::fmt::Debug for ProxyControlUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RegisterSession(s) => f.debug_tuple("RegisterSession").field(s).finish(),
            Self::UpsertCredential(c) => f.debug_tuple("UpsertCredential").field(c).finish(),
            Self::RevokeCredential { session_id } => f
                .debug_struct("RevokeCredential")
                .field("session_id", session_id)
                .finish(),
            Self::CutSessionEgress { session_id, reason } => f
                .debug_struct("CutSessionEgress")
                .field("session_id", session_id)
                .field("reason", reason)
                .finish(),
            Self::SetGlobalKillSwitch { active, reason } => f
                .debug_struct("SetGlobalKillSwitch")
                .field("active", active)
                .field("reason", reason)
                .finish(),
            Self::KillSessionShard { session_id, reason } => f
                .debug_struct("KillSessionShard")
                .field("session_id", session_id)
                .field("reason", reason)
                .finish(),
            Self::SessionStateReset { active, reason } => f
                .debug_struct("SessionStateReset")
                .field("active", active)
                .field("reason", reason)
                .finish(),
            Self::MarkSessionTaint { session_id, label } => f
                .debug_struct("MarkSessionTaint")
                .field("session_id", session_id)
                .field("label", label)
                .finish(),
            Self::RegisterHoneytoken { token_id, .. } => f
                .debug_struct("RegisterHoneytoken")
                .field("token_id", token_id)
                .field("token_value", &"[REDACTED]")
                .finish(),
            Self::RegisterProductionTarget { target } => f
                .debug_struct("RegisterProductionTarget")
                .field("target", target)
                .finish(),
            Self::ConfigureTlsInterception { mode, now_s } => f
                .debug_struct("ConfigureTlsInterception")
                .field("mode", mode)
                .field("now_s", now_s)
                .finish(),
            Self::ExportTrustBundle { directory } => f
                .debug_struct("ExportTrustBundle")
                .field("directory", directory)
                .finish(),
        }
    }
}

impl std::fmt::Debug for ControlCredentialSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlCredentialSpec")
            .field("credential_id", &self.credential_id)
            .field("account_id", &self.account_id)
            .field("header_name", &self.header_name)
            .field("secret_value", &"[REDACTED]")
            .finish()
    }
}

const fn default_attribution_grade() -> u8 {
    4
}

const fn default_true() -> bool {
    true
}

pub async fn apply_local_control_update<C: ProxyDecisionClient>(
    state: &ProxyGatewayState<C>,
    update: ProxyControlUpdate,
) -> Result<String, ProxyError> {
    match update {
        ProxyControlUpdate::RegisterSession(spec) => {
            let mut routes = BTreeMap::new();
            for r in spec.routes {
                let mut tenant_headers = TenantHeaderPolicy::default();
                for (name, val) in r.tenant_headers {
                    tenant_headers.insert(name, val)?;
                }
                let parsed = RouteUpstream::parse(
                    r.route_id.clone(),
                    r.provider,
                    &r.upstream_url,
                    r.credential_id,
                    tenant_headers,
                )?;
                routes.insert(r.route_id, parsed);
            }
            let session_id = spec.session_id.clone();
            if let Some(ref owner) = spec.session_owner
                && let Some(ref sid) = owner.windows_sid
                && sid.trim().is_empty()
            {
                return Err(ProxyError::Sr39Rejected(
                    "session_owner.windows_sid cannot be blank".into(),
                ));
            }
            let reg = SessionRegistration {
                session_id: spec.session_id,
                spiffe_id: spec.spiffe_id,
                device_id: spec.device_id,
                agent_name: spec.agent_name,
                caller_program: spec.caller_program,
                instance_token: spec.instance_token,
                egress: EgressState::Active,
                attribution_grade: spec.attribution_grade,
                has_session_container: spec.has_session_container,
                containment: if spec.has_session_container {
                    ContainmentStatus::Contained
                } else {
                    ContainmentStatus::Uncontained
                },
                lifecycle: AgentLifecycle::Active,
                expected_phantom_tokens: spec.expected_phantom_tokens,
                routes,
                session_owner: spec.session_owner,
            };
            state.registry.lock().await.register_session(reg)?;
            Ok(format!("registered session `{session_id}`"))
        }
        ProxyControlUpdate::UpsertCredential(spec) => {
            let Some(first_host) = spec.allowed_hosts.first() else {
                return Err(ProxyError::CredentialDenied(
                    "credential update requires at least one allowed_host".to_string(),
                ));
            };
            let hdr_name =
                HeaderName::from_bytes(spec.header_name.trim().as_bytes()).map_err(|e| {
                    ProxyError::CredentialDenied(format!("invalid credential header_name: {e}"))
                })?;
            if matches!(
                hdr_name.as_str(),
                "host" | "content-length" | "transfer-encoding" | "grdr-session"
            ) {
                return Err(ProxyError::CredentialDenied(
                    "credential header_name cannot override protected proxy header".to_string(),
                ));
            }
            let combined_val = format!("{}{}", spec.header_prefix, spec.secret_value);
            if combined_val.bytes().any(|b| b < 0x20 || b == 0x7f)
                || HeaderValue::from_str(&combined_val).is_err()
            {
                return Err(ProxyError::CredentialDenied(
                    "credential header value invalid or contains control bytes".to_string(),
                ));
            }
            let cred_id = spec.credential_id.clone();
            let ceiling = model_class_ceiling(&spec.account_id, first_host);
            let binding = CredentialBinding {
                credential_id: spec.credential_id,
                class: CredentialClass::Model,
                account_id: spec.account_id,
                allowed_programs: spec.allowed_programs,
                allowed_hosts: spec.allowed_hosts,
                upstream_revocable: true,
                upstream_min_ttl_secs: 60,
                phantom_prefix: spec.phantom_prefix,
            };
            let vaulted = VaultedUpstreamSecret {
                binding,
                ceiling,
                header_name: hdr_name.as_str().to_string(),
                header_prefix: spec.header_prefix,
                secret_value: Zeroizing::new(spec.secret_value),
            };
            state.credentials.lock().await.register_secret(vaulted);
            Ok(format!("updated vaulted credential `{cred_id}`"))
        }
        ProxyControlUpdate::RevokeCredential { session_id } => {
            let revoked = state.credentials.lock().await.revoke_session(&session_id);
            Ok(format!(
                "revoked {revoked} leases for session `{session_id}`"
            ))
        }
        ProxyControlUpdate::CutSessionEgress { session_id, reason } => {
            let revoked = state.cut_session_egress(&session_id).await;
            let now_str = SystemClock::new()
                .now_wall()
                .map(|t| t.to_string())
                .unwrap_or_else(|_| "clock-unavailable".to_string());
            tracing::warn!(
                session_id = %session_id,
                revoked_leases = revoked,
                reason = %reason,
                decided_at = %now_str,
                "D-30 session egress cut applied via Local control plane"
            );
            Ok(format!(
                "cut egress for session `{session_id}` (revoked {revoked})"
            ))
        }
        ProxyControlUpdate::SetGlobalKillSwitch { active, reason } => {
            state.set_global_kill_switch(active);
            tracing::warn!(
                active,
                reason = %reason,
                "global proxy kill-switch updated via Local control plane"
            );
            Ok(format!("global kill switch active={active}"))
        }
        ProxyControlUpdate::KillSessionShard { session_id, reason } => {
            state.controls.lock().await.kill_session_shard(&session_id);
            let revoked = state.cut_session_egress(&session_id).await;
            tracing::warn!(
                session_id = %session_id,
                reason = %reason,
                revoked,
                "sharded session kill applied via Local control plane"
            );
            Ok(format!("killed session shard `{session_id}`"))
        }
        ProxyControlUpdate::SessionStateReset { active, reason } => {
            let mut ctrl = state.controls.lock().await;
            if active {
                ctrl.trigger_replica_state_reset();
            } else {
                ctrl.restore_synchronized_state();
            }
            tracing::warn!(active, reason = %reason, "gateway replica state sync updated");
            Ok(format!("session state reset active={active}"))
        }
        ProxyControlUpdate::MarkSessionTaint { session_id, label } => {
            state
                .controls
                .lock()
                .await
                .mark_session_label(&session_id, label);
            Ok(format!("marked taint {label:?} on `{session_id}`"))
        }
        ProxyControlUpdate::RegisterHoneytoken {
            token_id,
            token_value,
        } => {
            state
                .controls
                .lock()
                .await
                .register_honeytoken_plaintext(&token_id, &token_value)?;
            Ok(format!("registered decoy honeytoken `{token_id}`"))
        }
        ProxyControlUpdate::RegisterProductionTarget { target } => {
            state.controls.lock().await.add_production_target(&target);
            Ok(format!("registered production target `{target}`"))
        }
        ProxyControlUpdate::ConfigureTlsInterception { mode, now_s } => {
            let effective_now = match now_s {
                Some(ts) => ts,
                None => SystemClock::new()
                    .now_wall()
                    .map_err(|e| ProxyError::Transport(format!("clock unavailable: {e}")))?
                    .as_second(),
            };
            let _enabled = state
                .enable_selective_tls_interception(mode, effective_now)
                .await?;
            Ok(format!("configured selective TLS interception {mode:?}"))
        }
        ProxyControlUpdate::ExportTrustBundle { directory } => {
            let bundle = export_state_trust_bundle(state, &directory).await?;
            Ok(format!("exported trust bundle {}", bundle.path.display()))
        }
    }
}

async fn export_state_trust_bundle<C: ProxyDecisionClient>(
    state: &ProxyGatewayState<C>,
    directory: &str,
) -> Result<TrustBundle, ProxyError> {
    let ca = state.mitm_ca.lock().await.clone().ok_or_else(|| {
        ProxyError::PolicyDenied(
            "GRDR-PROXY-0003: selective TLS interception is off; there is no CA to export".into(),
        )
    })?;
    export_trust_bundle(
        &ca,
        &state.swg_manifest.trust_bundle_env_vars,
        Path::new(directory),
    )
}

/// Applies one update and returns its acknowledgement with any data it produced.
pub async fn apply_local_control_update_with_reply<C: ProxyDecisionClient>(
    state: &ProxyGatewayState<C>,
    update: ProxyControlUpdate,
) -> Result<(String, Option<ControlReply>), ProxyError> {
    match update {
        ProxyControlUpdate::ExportTrustBundle { directory } => {
            let bundle = export_state_trust_bundle(state, &directory).await?;
            Ok((
                format!("exported trust bundle {}", bundle.path.display()),
                Some(ControlReply::TrustBundle(bundle)),
            ))
        }
        other => Ok((apply_local_control_update(state, other).await?, None)),
    }
}

pub async fn apply_local_control_payload<C: ProxyDecisionClient>(
    state: &ProxyGatewayState<C>,
    raw: &[u8],
) -> Result<usize, ProxyError> {
    Ok(apply_local_control_payload_with_replies(state, raw)
        .await?
        .applied)
}

pub async fn apply_local_control_payload_with_replies<C: ProxyDecisionClient>(
    state: &ProxyGatewayState<C>,
    raw: &[u8],
) -> Result<ControlApplyReport, ProxyError> {
    if raw.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(ControlApplyReport {
            applied: 0,
            replies: Vec::new(),
        });
    }
    let updates: Vec<ProxyControlUpdate> =
        if let Ok(batch) = serde_json::from_slice::<ControlUpdateBatch>(raw) {
            batch.updates
        } else if let Ok(list) = serde_json::from_slice::<Vec<ProxyControlUpdate>>(raw) {
            list
        } else {
            let single = serde_json::from_slice::<ProxyControlUpdate>(raw).map_err(|e| {
                ProxyError::Sr39Rejected(format!("invalid local control payload JSON: {e}"))
            })?;
            vec![single]
        };

    let mut report = ControlApplyReport {
        applied: 0,
        replies: Vec::new(),
    };
    for update in updates {
        let (summary, reply) = apply_local_control_update_with_reply(state, update).await?;
        tracing::debug!(summary = %summary, "applied proxy control update");
        report.applied = report.applied.saturating_add(1);
        report.replies.extend(reply);
    }
    Ok(report)
}

pub async fn poll_daemon_local_once<C: ProxyDecisionClient>(
    client: &IpcProxyDecisionClient,
    state: &ProxyGatewayState<C>,
) -> Result<usize, ProxyError> {
    let payload = client.fetch_local_control_payload().await?;
    apply_local_control_payload(state, &payload).await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::{ProxyDecideFuture, ProxyDecisionClient, ProxyError};

    use super::*;

    struct DummyClient;
    impl ProxyDecisionClient for DummyClient {
        fn decide<'a>(&'a self, _attempt: &'a grdr_model::ActionAttempt) -> ProxyDecideFuture<'a> {
            Box::pin(async { Err(ProxyError::DaemonDegraded("dummy".into())) })
        }
    }

    #[tokio::test]
    async fn register_session_preserves_session_owner_and_rejects_blank_windows_sid() {
        let state = Arc::new(
            ProxyGatewayState::new(DummyClient, 0, crate::egress::EgressGuardConfig::default())
                .expect("proxy state"),
        );

        let valid_spec = ControlSessionSpec {
            session_id: "sess-attr".into(),
            spiffe_id: "spiffe://guardrails.local/agent/codex/s1".into(),
            device_id: "dev-1".into(),
            agent_name: "codex".into(),
            caller_program: "grdr-proxy".into(),
            instance_token: crate::sr39::InstanceTokenRegistry::issue_token()
                .expect("issue test token"),
            attribution_grade: 4,
            has_session_container: true,
            expected_phantom_tokens: BTreeMap::new(),
            routes: Vec::new(),
            session_owner: Some(SessionPrincipal {
                uid: Some(1000),
                windows_sid: None,
            }),
        };
        apply_local_control_update(
            &state,
            ProxyControlUpdate::RegisterSession(valid_spec.clone()),
        )
        .await
        .expect("valid session_owner must register");
        let reg_guard = state.registry.lock().await;
        assert_eq!(
            reg_guard.session_owner("sess-attr"),
            Some(&SessionPrincipal {
                uid: Some(1000),
                windows_sid: None,
            })
        );
        drop(reg_guard);

        let blank_sid = ControlSessionSpec {
            session_id: "sess-blank-sid".into(),
            instance_token: crate::sr39::InstanceTokenRegistry::issue_token()
                .expect("issue test token"),
            session_owner: Some(SessionPrincipal {
                uid: None,
                windows_sid: Some("   ".into()),
            }),
            ..valid_spec
        };
        let err =
            apply_local_control_update(&state, ProxyControlUpdate::RegisterSession(blank_sid))
                .await
                .expect_err("blank windows_sid must fail closed");
        assert!(matches!(err, ProxyError::Sr39Rejected(_)), "{err}");
    }
}
