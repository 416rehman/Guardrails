// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use uuid::Uuid;

use grdr_model::{
    AuditEntry, BrowserAppPolicy, BrowserEvaluateRequest, BrowserEvaluateResponse,
    CODE_BROWSER_NOT_FOUND, CodedError, UpdateBrowserAppPolicyInput, Verdict,
    evaluate_browser_action,
};

use super::AppState;
use super::policy_ops::PolicyWriter;

impl AppState {
    pub async fn list_browser_policies(&self, org_id: &str) -> Vec<BrowserAppPolicy> {
        let guard = self.inner.read().await;
        guard.browser_policies_for(org_id).to_vec()
    }

    pub(crate) async fn update_browser_policy(
        &self,
        writer: PolicyWriter<'_>,
        id: &str,
        input: UpdateBrowserAppPolicyInput,
    ) -> Result<BrowserAppPolicy, CodedError> {
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        let idx = guard
            .browser_policies_for(writer.tenant_id)
            .iter()
            .position(|p| p.id == id)
            .ok_or_else(|| {
                CodedError::new(
                    CODE_BROWSER_NOT_FOUND,
                    format!("Browser policy `{id}` was not found."),
                    "Refresh Browser AI policies and retry.",
                )
            })?;

        let updated = {
            let policies = guard.org_browser_policies_mut(writer.tenant_id);
            let policy = policies.get_mut(idx).ok_or_else(|| {
                CodedError::new(CODE_BROWSER_NOT_FOUND, "Missing policy", "Retry")
            })?;
            if let Some(mode) = input.mode {
                policy.mode = mode;
            }
            if let Some(v) = input.block_file_uploads {
                policy.block_file_uploads = v;
            }
            if let Some(v) = input.block_secret_paste {
                policy.block_secret_paste = v;
            }
            if let Some(v) = input.managed_extension_only {
                policy.managed_extension_only = v;
            }
            policy.clone()
        };

        guard.audit.insert(
            0,
            AuditEntry {
                organisation: Some(writer.tenant_id.to_owned()),
                policy_change: None,
                id: format!("aud_{}", Uuid::now_v7().simple()),
                kind: "browser.policy.updated".into(),
                actor: writer.principal.to_owned(),
                summary: writer.with_confirm_note(format!(
                    "Updated browser policy `{}` to mode {:?}",
                    updated.name, updated.mode
                )),
                target: updated.id.clone(),
                timestamp: now,
            },
        );
        self.persist_store(&mut guard)?;
        writer.mark_confirm_audit_recorded();
        Ok(updated)
    }

    pub async fn evaluate_browser(
        &self,
        org_id: &str,
        req: BrowserEvaluateRequest,
    ) -> Result<BrowserEvaluateResponse, CodedError> {
        let mut guard = self.inner.write().await;
        let idx = guard
            .browser_policies_for(org_id)
            .iter()
            .position(|p| p.id == req.app_id)
            .ok_or_else(|| {
                CodedError::new(
                    CODE_BROWSER_NOT_FOUND,
                    format!("Browser policy `{}` was not found.", req.app_id),
                    "Pick a configured browser AI app from Protect -> Browser AI.",
                )
            })?;

        let response = {
            let policies = guard.org_browser_policies_mut(org_id);
            let policy = policies.get_mut(idx).ok_or_else(|| {
                CodedError::new(CODE_BROWSER_NOT_FOUND, "Missing policy", "Retry")
            })?;
            let res = evaluate_browser_action(policy, &req);
            policy.events_24h = policy.events_24h.saturating_add(1);
            if res.verdict == Verdict::Deny {
                policy.blocked_24h = policy.blocked_24h.saturating_add(1);
            }
            res
        };

        self.persist_store(&mut guard)?;
        Ok(response)
    }
}
