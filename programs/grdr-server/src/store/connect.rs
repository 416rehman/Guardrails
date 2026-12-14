// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff::Timestamp;
use uuid::Uuid;
use zeroize::Zeroizing;

use grdr_model::{
    AuditEntry, CREDENTIAL_EXPIRY_WARNING_DAYS, CodedError, ConnectConfigResponse,
    CreateDeploymentKeyRequest, CreateDeploymentKeyResponse, DeploymentKey, DeploymentKeyStatus,
    IntegrationEntry, IntegrationHealthState, MdmRenderRequest, MdmRenderResponse,
};

use crate::auth::AuthContext;

use super::AppState;
use super::connect_mdm::{
    CODE_CONNECT_INVALID, DEMO_ORIGIN, default_installers, render_mdm_artifact,
};

pub(crate) const CODE_CONNECT_NOT_FOUND: &str = "GRDR-CONNECT-0002";
const SECONDS_PER_DAY: i64 = 86_400;

impl AppState {
    pub async fn connect_config(&self, org_id: &str) -> Result<ConnectConfigResponse, CodedError> {
        let deployment_keys = self.deployment_keys()?;
        let guard = self.inner.read().await;
        let integrations = guard
            .integrations_for(org_id)
            .iter()
            .cloned()
            .map(|mut item| {
                item.state = item.evaluate_health();
                item
            })
            .collect();

        Ok(ConnectConfigResponse {
            server_origin: DEMO_ORIGIN.into(),
            installers: default_installers(DEMO_ORIGIN),
            deployment_keys,
            otlp: {
                let mut otlp = guard.otlp_config.clone();
                otlp.enabled = guard.operator_ceiling().telemetry_export(otlp.enabled);
                otlp
            },
            integrations,
            deployment_key_profile_options: self
                .defaults
                .config
                .options
                .deployment_key_profiles
                .clone(),
            default_key_profile: self.defaults.config.deployment_key.default_profile.clone(),
            default_key_wave: self.defaults.config.deployment_key.default_wave.clone(),
            default_key_max_uses: self.defaults.config.deployment_key.default_max_uses,
            default_key_ttl_days: self.defaults.config.deployment_key.default_ttl_days,
        })
    }

    #[cfg(test)]
    pub async fn create_deployment_key(
        &self,
        req: CreateDeploymentKeyRequest,
    ) -> Result<CreateDeploymentKeyResponse, CodedError> {
        self.create_deployment_key_with_auth(None, req).await
    }

    pub(crate) async fn create_deployment_key_as(
        &self,
        auth: &AuthContext,
        req: CreateDeploymentKeyRequest,
    ) -> Result<CreateDeploymentKeyResponse, CodedError> {
        self.create_deployment_key_with_auth(Some(auth), req).await
    }

    async fn create_deployment_key_with_auth(
        &self,
        auth: Option<&AuthContext>,
        req: CreateDeploymentKeyRequest,
    ) -> Result<CreateDeploymentKeyResponse, CodedError> {
        let key_defaults = &self.defaults.config.deployment_key;
        let label = req.label.trim();
        if label.is_empty() {
            return Err(CodedError::new(
                CODE_CONNECT_INVALID,
                "Deployment key label cannot be empty.",
                "Provide a descriptive wave label such as `Finance Pilot`.",
            ));
        }
        if req.max_uses == 0 || req.max_uses > key_defaults.max_uses_limit {
            return Err(CodedError::new(
                CODE_CONNECT_INVALID,
                format!(
                    "Deployment key max_uses must be between 1 and {}.",
                    key_defaults.max_uses_limit
                ),
                "Choose a wave quota within the allowed range.",
            ));
        }
        if req.ttl_days == 0 || req.ttl_days > key_defaults.max_ttl_days_limit {
            return Err(CodedError::new(
                CODE_CONNECT_INVALID,
                format!(
                    "Deployment key ttl_days must be between 1 and {}.",
                    key_defaults.max_ttl_days_limit
                ),
                format!(
                    "Specify an expiration window between 1 and {} days.",
                    key_defaults.max_ttl_days_limit
                ),
            ));
        }

        let now = Timestamp::now();
        let ttl_secs = i64::from(req.ttl_days).saturating_mul(SECONDS_PER_DAY);
        let expires_at = Timestamp::from_second(now.as_second().saturating_add(ttl_secs))
            .unwrap_or(now)
            .to_string();
        let mut secret = Zeroizing::new([0_u8; 32]);
        grdr_crypto::fill_random(secret.as_mut()).map_err(|_| {
            CodedError::new(
                grdr_model::error::CODE_STORE_IO,
                "Deployment key generation failed.",
                "Retry key creation.",
            )
        })?;
        let suffix = URL_SAFE_NO_PAD.encode(secret.as_ref());
        let preview_part: String = suffix.chars().take(8).collect();
        let plaintext_token = format!("grdr_wk_{suffix}");
        let key_id = format!("key-{}", Uuid::now_v7().simple());

        let actor = auth
            .map(|a| a.principal_id.clone())
            .unwrap_or_else(|| "console-operator".into());
        let key = DeploymentKey {
            id: key_id,
            label: label.to_string(),
            token_preview: format!("grdr_wk_{preview_part}"),
            install_profile: if req.install_profile.trim().is_empty() {
                key_defaults.default_profile.clone()
            } else {
                req.install_profile.trim().to_string()
            },
            wave: if req.wave.trim().is_empty() {
                key_defaults.default_wave.clone()
            } else {
                req.wave.trim().to_string()
            },
            max_uses: req.max_uses,
            used_count: 0,
            status: DeploymentKeyStatus::Active,
            created_at: now.to_string(),
            expires_at,
            created_by: actor.clone(),
        };

        let base_summary = format!(
            "Issued deployment key `{}` (quota {})",
            key.label, key.max_uses
        );
        let summary = match auth {
            Some(ctx) => ctx.with_confirm_note(base_summary),
            None => base_summary,
        };
        let mut guard = self.inner.write().await;
        self.issue_deployment_credential(&key, &plaintext_token)?;
        let entry = AuditEntry {
            organisation: Some(self.org_id().to_string()),
            id: format!("aud-{}", Uuid::now_v7().simple()),
            kind: "connect.key.created".into(),
            actor,
            summary,
            target: key.id.clone(),
            timestamp: now,
            policy_change: None,
        };
        if let Err(err) = self.append_endpoint_audit(&mut guard, &[entry]) {
            if let Err(revert_err) = self.remove_deployment_credential(&key.id) {
                tracing::warn!(code = %revert_err.code, key_id = %key.id, "Could not revert deployment credential");
            }
            return Err(err);
        }
        if let Some(ctx) = auth {
            ctx.mark_confirm_audit_recorded();
        }

        Ok(CreateDeploymentKeyResponse {
            key,
            plaintext_token,
        })
    }

    pub(crate) async fn revoke_deployment_key_as(
        &self,
        auth: &AuthContext,
        id: &str,
    ) -> Result<DeploymentKey, CodedError> {
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        let (updated, previous_status) = self.revoke_deployment_credential(id)?;

        let entry = AuditEntry {
            organisation: Some(self.org_id().to_string()),
            id: format!("aud-{}", Uuid::now_v7().simple()),
            kind: "connect.key.revoked".into(),
            actor: auth.principal_id.clone(),
            summary: auth.with_confirm_note(format!("Revoked deployment key `{}`", updated.label)),
            target: updated.id.clone(),
            timestamp: now,
            policy_change: None,
        };
        if let Err(err) = self.append_endpoint_audit(&mut guard, &[entry]) {
            if let Err(revert_err) = self.restore_deployment_status(&updated.id, previous_status) {
                tracing::warn!(code = %revert_err.code, key_id = %updated.id, "Could not restore deployment status");
            }
            return Err(err);
        }
        auth.mark_confirm_audit_recorded();
        Ok(updated)
    }

    pub async fn render_mdm_config(
        &self,
        req: MdmRenderRequest,
    ) -> Result<MdmRenderResponse, CodedError> {
        let deployment_keys = self.deployment_keys()?;
        let selected_key = match req.deployment_key_id.as_deref() {
            Some(kid) if !kid.trim().is_empty() => Some(
                deployment_keys
                    .iter()
                    .find(|k| k.id == kid)
                    .ok_or_else(|| {
                        CodedError::new(
                            CODE_CONNECT_NOT_FOUND,
                            format!("Deployment key `{kid}` was not found."),
                            "Select an active wave deployment key.",
                        )
                    })?,
            ),
            _ => None,
        };
        render_mdm_artifact(&req, DEMO_ORIGIN, selected_key)
    }

    pub async fn list_integrations(&self, org_id: &str) -> Vec<IntegrationEntry> {
        let guard = self.inner.read().await;
        guard
            .integrations_for(org_id)
            .iter()
            .cloned()
            .map(|mut item| {
                item.state = item.evaluate_health();
                item
            })
            .collect()
    }

    pub async fn check_integration_readiness(
        &self,
        org_id: &str,
        id: &str,
    ) -> Result<IntegrationEntry, CodedError> {
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        let idx = guard
            .integrations_for(org_id)
            .iter()
            .position(|item| item.id == id)
            .ok_or_else(|| {
                CodedError::new(
                    CODE_CONNECT_NOT_FOUND,
                    format!("Integration `{id}` was not found."),
                    "Return to Connect & Integrations to pick a configured provider.",
                )
            })?;

        let updated = {
            let entries = guard.org_integrations_mut(org_id);
            let entry = entries
                .get_mut(idx)
                .ok_or_else(|| CodedError::new(CODE_CONNECT_NOT_FOUND, "Missing entry", "Retry"))?;
            if entry.state != IntegrationHealthState::NotConfigured {
                entry.last_sync_at = Some(now.to_string());
                if let Some(days) = entry.credential_expires_in_days
                    && days <= CREDENTIAL_EXPIRY_WARNING_DAYS
                    && let Some(check) = entry.readiness_checks.first_mut()
                {
                    check.passed = true;
                    check.detail = format!(
                        "Secret expires in {days} days (below {CREDENTIAL_EXPIRY_WARNING_DAYS}d threshold)"
                    );
                }
            }
            entry.state = entry.evaluate_health();
            entry.clone()
        };

        guard.audit.insert(
            0,
            AuditEntry {
                organisation: Some(org_id.to_owned()),
                policy_change: None,
                id: format!("aud-{}", Uuid::now_v7().simple()),
                kind: "integration.readiness.checked".into(),
                actor: "console-operator".into(),
                summary: format!("Checked readiness for `{}`", updated.name),
                target: updated.id.clone(),
                timestamp: now,
            },
        );
        self.persist_store(&mut guard)?;
        Ok(updated)
    }
}
