// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff::Timestamp;
use uuid::Uuid;
use zeroize::Zeroizing;

use grdr_integrations::manifest::ConnectorHealth;
use grdr_model::{
    AuditEntry, CREDENTIAL_EXPIRY_WARNING_DAYS, CodedError, ConnectConfigResponse,
    CreateDeploymentKeyRequest, CreateDeploymentKeyResponse, DeploymentKey, DeploymentKeyStatus,
    IntegrationCategory, IntegrationEntry, IntegrationHealthState, MdmRenderRequest,
    MdmRenderResponse, ReadinessCheck,
};
use grdr_model::{KeyPurpose, SigningKeypairExt as _};
use grdr_ports::OrgId;
use grdr_wire::enrolment_file::{ENROLMENT_FILE_VERSION, EnrolmentFile, ServerIdentity};

use crate::auth::AuthContext;

use super::AppState;
use super::connect_mdm::{CODE_CONNECT_INVALID, default_installers, render_mdm_artifact};
use super::connect_mdm_scripts::ScriptMaterial;

pub(crate) const CODE_CONNECT_NOT_FOUND: &str = "GRDR-CONNECT-0002";
const SECONDS_PER_DAY: i64 = 86_400;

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

        let origin = self.device_endpoint.origin.clone().unwrap_or_default();
        Ok(ConnectConfigResponse {
            installers: default_installers(&origin),
            server_origin: origin,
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
        org_id: &str,
        req: CreateDeploymentKeyRequest,
    ) -> Result<CreateDeploymentKeyResponse, CodedError> {
        self.create_deployment_key_with_auth(org_id, None, req)
            .await
    }

    pub(crate) async fn create_deployment_key_as(
        &self,
        auth: &AuthContext,
        req: CreateDeploymentKeyRequest,
    ) -> Result<CreateDeploymentKeyResponse, CodedError> {
        self.create_deployment_key_with_auth(&auth.tenant_id, Some(auth), req)
            .await
    }

    async fn create_deployment_key_with_auth(
        &self,
        org_id: &str,
        auth: Option<&AuthContext>,
        req: CreateDeploymentKeyRequest,
    ) -> Result<CreateDeploymentKeyResponse, CodedError> {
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
            requires_approval: req.requires_approval,
            readers,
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
            let _ = self.remove_deployment_credential(&key.id);
            return Err(err);
        }
        if let Some(ctx) = auth {
            ctx.mark_confirm_audit_recorded();
        }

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
        self.revoke_deployment_key_with_auth(org_id, None, id).await
    }

    pub(crate) async fn revoke_deployment_key_as(
        &self,
        auth: &AuthContext,
        id: &str,
    ) -> Result<DeploymentKey, CodedError> {
        self.revoke_deployment_key_with_auth(&auth.tenant_id, Some(auth), id)
            .await
    }

    async fn revoke_deployment_key_with_auth(
        &self,
        org_id: &str,
        auth: Option<&AuthContext>,
        id: &str,
    ) -> Result<DeploymentKey, CodedError> {
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        let (updated, previous_status) = self.revoke_deployment_credential(org_id, id)?;

        let actor = auth
            .map(|ctx| ctx.principal_id.clone())
            .unwrap_or_else(|| "console-operator".into());
        let base_summary = format!("Revoked deployment key `{}`", updated.label);
        let summary = match auth {
            Some(ctx) => ctx.with_confirm_note(base_summary),
            None => base_summary,
        };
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
            let _ = self.restore_deployment_status(&updated.id, previous_status);
            return Err(err);
        }
        if let Some(ctx) = auth {
            ctx.mark_confirm_audit_recorded();
        }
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
            &ScriptMaterial {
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
        let server = ServerIdentity {
            server_origin: origin.to_owned(),
            deployment_id: self.fleet_replies.deployment_id().to_owned(),
            fleet_key: self
                .signing_key
                .public_info_for(&KeyPurpose::fleet_delegable()),
            server_tls_anchors: self.device_endpoint.tls_anchors.clone(),
            server_spki_pins: Vec::new(),
            project_root_fingerprint: None,
            deployment_root_fingerprint: None,
        };
        let file = EnrolmentFile {
            version: ENROLMENT_FILE_VERSION,
            token: token.to_owned(),
            signature: server.sign(&self.signing_key).map_err(|_| failed())?,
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
        if let Some(worker) = crate::store::outbox::OutboxWorker::existing_for_state(self)
            && let Ok(parsed_org) = OrgId::new(org_id)
        {
            let _ = worker.sync_shared_destinations();
            for (dest_id, plugin_id, health) in worker
                .plugin_hosts
                .integration_snapshots_for_org(&parsed_org)
            {
                entries.push(plugin_integration_entry(&dest_id, &plugin_id, health));
            }
        }
        entries
    }

    pub async fn check_integration_readiness(
        &self,
        org_id: &str,
        id: &str,
    ) -> Result<IntegrationEntry, CodedError> {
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
                        actor: "console-operator".into(),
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

        if let Some(worker) = crate::store::outbox::OutboxWorker::existing_for_state(self)
            && let Ok(parsed_org) = OrgId::new(org_id)
            && {
                let _ = worker.sync_shared_destinations();
                true
            }
            && let Some(plugin_id) = worker
                .plugin_hosts
                .integration_snapshots_for_org(&parsed_org)
                .into_iter()
                .find(|(dest_id, _, _)| dest_id == id)
                .map(|(_, pid, _)| pid)
        {
            let health = worker
                .probe_plugin_health(&parsed_org, id)
                .await
                .ok_or_else(|| {
                    CodedError::new(CODE_CONNECT_NOT_FOUND, "Plugin host missing", "Retry")
                })?;
            let entry = plugin_integration_entry(id, &plugin_id, health);
            let mut guard = self.inner.write().await;
            guard.audit.insert(
                0,
                AuditEntry {
                    policy_change: None,
                    id: format!("aud-{}", Uuid::now_v7().simple()),
                    kind: "integration.readiness.checked".into(),
                    actor: "console-operator".into(),
                    summary: format!("Checked readiness for `{}`", entry.name),
                    target: entry.id.clone(),
                    timestamp: now,
                    org_id: Some(org_id.to_owned()),
                },
            );
            self.persist_store(&guard)?;
            return Ok(entry);
        }

        Err(CodedError::new(
            CODE_CONNECT_NOT_FOUND,
            format!("Integration `{id}` was not found."),
            "Return to Connect & Integrations to pick a configured provider.",
        ))
    }
}

fn plugin_integration_entry(
    dest_id: &str,
    plugin_id: &str,
    health: grdr_integrations::adapter::AdapterHealthStatus,
) -> IntegrationEntry {
    let state = match health.state {
        ConnectorHealth::Healthy => IntegrationHealthState::Connected,
        ConnectorHealth::AtRisk => IntegrationHealthState::AtRisk,
        ConnectorHealth::Paused => IntegrationHealthState::NotConfigured,
        ConnectorHealth::Degraded
        | ConnectorHealth::Lagging
        | ConnectorHealth::Failing
        | ConnectorHealth::Misconfigured => IntegrationHealthState::Degraded,
    };
    let ok = health.state == ConnectorHealth::Healthy;
    IntegrationEntry {
        id: dest_id.to_owned(),
        name: format!("gRPC Plugin ({plugin_id})"),
        provider: plugin_id.to_owned(),
        category: IntegrationCategory::ExportSink,
        state,
        synced_users: u32::try_from(health.delivered_total).unwrap_or(u32::MAX),
        last_sync_at: None,
        credential_expires_in_days: None,
        detail: health.detail.clone(),
        readiness_checks: vec![ReadinessCheck {
            name: "Out-of-process gRPC plugin".into(),
            passed: ok,
            detail: health.detail,
        }],
    }
}
