// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff::Timestamp;
use uuid::Uuid;
use zeroize::Zeroizing;

use grdr_model::{
    AuditEntry, CREDENTIAL_EXPIRY_WARNING_DAYS, CodedError, ConnectConfigResponse,
    CreateDeploymentKeyRequest, CreateDeploymentKeyResponse, DeploymentKey, DeploymentKeyStatus,
    InstallProfile, IntegrationEntry, IntegrationHealthState, MdmRenderRequest, MdmRenderResponse,
};
use grdr_model::{KeyPurpose, SigningKeypairExt as _};
use grdr_wire::enrolment_file::{ENROLMENT_FILE_VERSION, EnrolmentFile, ServerIdentity};

use crate::auth::AuthContext;

use super::AppState;
use super::connect_mdm::{CODE_CONNECT_INVALID, JoinMaterial, render_mdm_artifact};

pub(crate) const CODE_CONNECT_NOT_FOUND: &str = "GRDR-CONNECT-0002";
const SECONDS_PER_DAY: i64 = 86_400;

pub(super) fn require_non_empty_actor(actor: &str, action: &str) -> Result<String, CodedError> {
    let trimmed = actor.trim();
    if trimmed.is_empty() {
        return Err(CodedError::new(
            grdr_model::error::CODE_INVALID_INPUT,
            format!("{action} requires a non-empty actor identity."),
            "Run the action as an authenticated principal.",
        ));
    }
    Ok(trimmed.to_owned())
}

/// The readers a key names, trimmed and deduplicated, within the bounds an enrolment record
/// accepts, so every machine that joins with the key can record them.
fn normalized_readers(readers: &[String]) -> Result<Vec<String>, CodedError> {
    let mut out: Vec<String> = readers
        .iter()
        .map(|reader| reader.trim().to_owned())
        .filter(|reader| !reader.is_empty())
        .collect();
    out.sort();
    out.dedup();
    grdr_model::enrolment::validate_server_fields(crate::auth::DEFAULT_TENANT, &out, &[]).map_err(
        |_| {
            CodedError::new(
                CODE_CONNECT_INVALID,
                "Deployment key readers must be short names without control characters.",
                "Name each reader in plain text, at most 256 readers of 256 characters.",
            )
        },
    )?;
    Ok(out)
}

impl AppState {
    /// The profile a new key takes when its request names none.
    pub(super) fn default_install_profile(&self) -> Result<InstallProfile, CodedError> {
        let name = &self.defaults.config.deployment_key.default_profile;
        name.parse().map_err(|_| {
            CodedError::new(
                CODE_CONNECT_INVALID,
                format!("The default deployment key profile `{name}` is not an install profile."),
                "Set deployment_key.default_profile to user or protected.",
            )
        })
    }

    pub async fn connect_config(&self, org_id: &str) -> Result<ConnectConfigResponse, CodedError> {
        let deployment_keys = self.deployment_keys(org_id)?;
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

        let installers = match self.device_endpoint.origin.as_deref() {
            Some(origin) => self.device_endpoint.installers.installers(origin)?,
            None => Vec::new(),
        };
        Ok(ConnectConfigResponse {
            installers,
            server_origin: self.device_endpoint.origin.clone().unwrap_or_default(),
            deployment_keys,
            otlp: {
                let mut otlp = guard.otlp_config.clone();
                otlp.enabled = guard.operator_ceiling().telemetry_export(otlp.enabled);
                otlp
            },
            integrations,
            deployment_key_profile_options: self.defaults.config.options.install_profiles.clone(),
            default_key_profile: self.defaults.config.deployment_key.default_profile.clone(),
            default_key_wave: self.defaults.config.deployment_key.default_wave.clone(),
            default_key_max_uses: self.defaults.config.deployment_key.default_max_uses,
            default_key_ttl_days: self.defaults.config.deployment_key.default_ttl_days,
        })
    }

    #[cfg(test)]
    pub async fn create_deployment_key(
        &self,
        org_id: &str,
        req: CreateDeploymentKeyRequest,
    ) -> Result<CreateDeploymentKeyResponse, CodedError> {
        self.create_deployment_key_as(&test_administrator(org_id), req)
            .await
    }

    pub(crate) async fn create_deployment_key_as(
        &self,
        auth: &AuthContext,
        req: CreateDeploymentKeyRequest,
    ) -> Result<CreateDeploymentKeyResponse, CodedError> {
        let org_id = auth.tenant_id.as_str();
        super::device_credentials::ensure_tenant_realm(org_id)?;
        let actor = require_non_empty_actor(&auth.principal_id, "Deployment key creation")?;
        let key_defaults = &self.defaults.config.deployment_key;
        let label = req.label.trim();
        let readers = normalized_readers(&req.readers)?;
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
        let suffix = Zeroizing::new(URL_SAFE_NO_PAD.encode(secret.as_ref()));
        let preview_part: String = suffix.chars().take(8).collect();
        let mut plaintext_token = Zeroizing::new(format!("grdr_wk_{}", suffix.as_str()));
        let key_id = format!("key-{}", Uuid::now_v7().simple());

        let install_profile = match req.install_profile {
            Some(profile) => profile,
            None => self.default_install_profile()?,
        };
        let key = DeploymentKey {
            id: key_id,
            label: label.to_string(),
            token_preview: format!("grdr_wk_{preview_part}"),
            install_profile,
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
            requires_approval: req.requires_approval,
            readers,
        };

        let base_summary = format!(
            "Issued deployment key `{}` (quota {})",
            key.label, key.max_uses
        );
        let summary = auth.with_confirm_note(base_summary);
        let mut guard = self.inner.write().await;
        self.issue_deployment_credential(org_id, &key, &plaintext_token)?;
        let entry = AuditEntry {
            id: format!("aud-{}", Uuid::now_v7().simple()),
            kind: "connect.key.created".into(),
            actor,
            summary,
            target: key.id.clone(),
            timestamp: now,
            org_id: Some(org_id.to_owned()),
            policy_change: None,
        };
        if let Err(err) = self.append_endpoint_audit(&mut guard, &[entry]) {
            if let Err(undo) = self.remove_deployment_credential(org_id, &key.id) {
                return Err(super::device_admission::unaudited_change(&err, &undo));
            }
            return Err(err);
        }
        auth.mark_confirm_audit_recorded();

        Ok(CreateDeploymentKeyResponse {
            key,
            plaintext_token: std::mem::take(&mut *plaintext_token),
        })
    }

    #[cfg(test)]
    pub async fn revoke_deployment_key(
        &self,
        org_id: &str,
        id: &str,
    ) -> Result<DeploymentKey, CodedError> {
        self.revoke_deployment_key_as(&test_administrator(org_id), id)
            .await
    }

    pub(crate) async fn revoke_deployment_key_as(
        &self,
        auth: &AuthContext,
        id: &str,
    ) -> Result<DeploymentKey, CodedError> {
        let org_id = auth.tenant_id.as_str();
        super::device_credentials::ensure_tenant_realm(org_id)?;
        let actor = require_non_empty_actor(&auth.principal_id, "Deployment key revocation")?;
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        let (updated, previous_status) = self.revoke_deployment_credential(org_id, id)?;

        let base_summary = format!("Revoked deployment key `{}`", updated.label);
        let summary = auth.with_confirm_note(base_summary);
        let entry = AuditEntry {
            id: format!("aud-{}", Uuid::now_v7().simple()),
            kind: "connect.key.revoked".into(),
            actor,
            summary,
            target: updated.id.clone(),
            timestamp: now,
            org_id: Some(org_id.to_owned()),
            policy_change: None,
        };
        if let Err(err) = self.append_endpoint_audit(&mut guard, &[entry]) {
            if let Err(undo) = self.restore_deployment_status(org_id, &updated.id, previous_status)
            {
                return Err(super::device_admission::unaudited_change(&err, &undo));
            }
            return Err(err);
        }
        auth.mark_confirm_audit_recorded();
        Ok(updated)
    }

    pub async fn render_mdm_config(
        &self,
        org_id: &str,
        req: MdmRenderRequest,
    ) -> Result<MdmRenderResponse, CodedError> {
        let origin = self.device_endpoint.origin.clone().ok_or_else(|| {
            CodedError::new(
                CODE_CONNECT_INVALID,
                "The server has no public URL for machines to join.",
                "Set server.public_url in the server configuration.",
            )
        })?;
        let keys = self.deployment_keys(org_id)?;
        let key_id = req
            .deployment_key_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty());
        if let Some(id) = key_id
            && !keys.iter().any(|key| key.id == id)
        {
            return Err(CodedError::new(
                CODE_CONNECT_NOT_FOUND,
                format!("Deployment key `{id}` was not found."),
                "Select an active wave deployment key.",
            ));
        }
        let token = match (req.enrolment_key.as_deref(), key_id) {
            (None, _) => Zeroizing::new(String::new()),
            (Some(token), Some(id)) => {
                self.require_enrolment_key_of(org_id, id, token)?;
                Zeroizing::new(token.to_owned())
            }
            (Some(_), None) => {
                return Err(CodedError::new(
                    CODE_CONNECT_INVALID,
                    "An enrolment key needs the deployment key it belongs to.",
                    "Select the deployment key that issued the enrolment key.",
                ));
            }
        };
        let enrol_file = self.render_enrolment_file(&origin, &token)?;
        render_mdm_artifact(
            &req,
            &JoinMaterial {
                origin: &origin,
                enrol_file: &enrol_file,
                key_in_file: !token.is_empty(),
            },
        )
    }

    /// Refuses an enrolment key that is not the active key `id` issued in `org_id`.
    fn require_enrolment_key_of(
        &self,
        org_id: &str,
        id: &str,
        token: &str,
    ) -> Result<(), CodedError> {
        super::device_credentials::ensure_tenant_realm(org_id)?;
        let entry = self.active_deployment_key(token, Timestamp::now())?;
        if entry.key.id != id || entry.org_id != org_id {
            return Err(CodedError::new(
                CODE_CONNECT_INVALID,
                "The enrolment key does not belong to the selected deployment key.",
                "Paste the enrolment key shown when the selected deployment key was created.",
            ));
        }
        Ok(())
    }

    /// `enrol.toml` for this server: its origin, roots and fleet key, signed by the fleet key,
    /// with `token` as the enrolment key (empty when the deployment tool supplies it).
    pub(crate) fn render_enrolment_file(
        &self,
        origin: &str,
        token: &str,
    ) -> Result<Zeroizing<String>, CodedError> {
        let failed = || {
            CodedError::new(
                CODE_CONNECT_INVALID,
                "The enrolment file could not be rendered.",
                "Check the server signing key and public URL.",
            )
        };
        let fleet_signer = self.fleet_signer()?;
        let server = ServerIdentity {
            server_origin: origin.to_owned(),
            deployment_id: self.fleet_replies.deployment_id().to_owned(),
            fleet_key: fleet_signer.public_info_for(&KeyPurpose::fleet_delegable()),
            server_tls_anchors: self.device_endpoint.tls_anchors.clone(),
            server_spki_pins: Vec::new(),
            project_root_fingerprint: None,
            deployment_root_fingerprint: None,
        };
        let file = EnrolmentFile {
            version: ENROLMENT_FILE_VERSION,
            token: token.to_owned(),
            signature: server.sign(fleet_signer).map_err(|_| failed())?,
            server,
        };
        toml::to_string(&file)
            .map(Zeroizing::new)
            .map_err(|_| failed())
    }

    pub async fn list_integrations(&self, org_id: &str) -> Vec<IntegrationEntry> {
        let mut entries: Vec<IntegrationEntry> = {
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
        };
        entries.extend(self.plugin_integration_entries(org_id));
        entries
    }

    pub async fn check_integration_readiness(
        &self,
        org_id: &str,
        id: &str,
        actor: &str,
    ) -> Result<IntegrationEntry, CodedError> {
        super::device_credentials::ensure_tenant_realm(org_id)?;
        let actor = require_non_empty_actor(actor, "Integration readiness check")?;
        let now = Timestamp::now();
        {
            let mut guard = self.inner.write().await;
            if let Some(idx) = guard
                .integrations_for(org_id)
                .iter()
                .position(|item| item.id == id)
            {
                let updated = {
                    let entries = guard.org_integrations_mut(org_id);
                    let entry = entries.get_mut(idx).ok_or_else(|| {
                        CodedError::new(CODE_CONNECT_NOT_FOUND, "Missing entry", "Retry")
                    })?;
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
                        policy_change: None,
                        id: format!("aud-{}", Uuid::now_v7().simple()),
                        kind: "integration.readiness.checked".into(),
                        actor,
                        summary: format!("Checked readiness for `{}`", updated.name),
                        target: updated.id.clone(),
                        timestamp: now,
                        org_id: Some(org_id.to_owned()),
                    },
                );
                self.persist_store(&guard)?;
                return Ok(updated);
            }
        }

        if let Some(checked) = self.check_plugin_readiness(org_id, id, &actor, now).await {
            return checked;
        }

        Err(CodedError::new(
            CODE_CONNECT_NOT_FOUND,
            format!("Integration `{id}` was not found."),
            "Return to Connect & Integrations to pick a configured provider.",
        ))
    }
}

#[cfg(test)]
fn test_administrator(org_id: &str) -> AuthContext {
    AuthContext {
        principal_id: "acc_test_administrator".into(),
        tenant_id: org_id.into(),
        plane: crate::auth::AuthPlane::Console,
        kind: crate::auth::PrincipalKind::Person,
        roles: Vec::new(),
        token_scopes: None,
        sponsor: None,
        confirmation: crate::auth::ConfirmAssertion::None,
    }
}
