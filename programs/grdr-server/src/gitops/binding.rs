// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::validate_public_key_b64;
use grdr_model::PolicyAuditSource;
use grdr_model::error::CODE_POLICY_DENIED;
use grdr_proto::common::ErrorClass;
use jiff::Timestamp;

use crate::auth::{AuthContext, AuthPlane};
use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};
use crate::store::AppState;
use crate::store::kv::{Expect, etag_mismatch};

use super::binding_verify::{
    BUNDLE_SIGNING_DOMAIN, bundle_signing_payload, verify_bundle_envelope, verify_reconcile_packs,
};
pub(crate) use super::binding_verify::{
    PackChange, append_operator_audit_entry, apply_packs_to_store, failed_precondition,
    invalid_arg, not_found_change,
};
use super::diff::compute_effective_hash;
use super::store::{BINDING_KEY, GitopsStore, NS_BINDING};
use super::types::{
    DriftStatus, GitopsBinding, GitopsBundle, GitopsSourceKind, ReconcileBundleRequest,
    UpsertGitopsBindingRequest,
};

const BUNDLE_SCHEMA: &str = "grdr.gitops-bundle.v1alpha1";

pub(crate) fn require_operator_plane(auth: &AuthContext) -> Result<(), ApiError> {
    if auth.plane == AuthPlane::Operator {
        return Ok(());
    }
    Err(ApiError::new(ApiErrorInner {
        code: ConnectCode::PermissionDenied,
        grdr_code: CODE_POLICY_DENIED.into(),
        reason: "OPERATOR_PLANE_REQUIRED".into(),
        class: ErrorClass::Permission,
        message: "The GitOps lock guards server-wide policy; only an operator-plane principal may change it."
            .into(),
        fix: "Send this request to the operator listener with the operator credential.".into(),
        metadata: BTreeMap::new(),
    }))
}

impl GitopsStore {
    pub async fn get_binding(&self, app_state: &AppState) -> Result<GitopsBinding, ApiError> {
        let actual = Self::current_effective_hash(app_state).await?;
        let (version, mut value) = self
            .load_binding()?
            .map(|v| (v.version, v.value))
            .unwrap_or_default();
        value.version = version;
        value.actual_effective_hash = actual;
        Ok(value)
    }

    /// Binds the policy store for the first time. Once a lock is active it can only be replaced
    /// or removed through the two-operator flow in `lock_ops`.
    pub async fn upsert_binding(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        req: UpsertGitopsBindingRequest,
        expected_binding_version: Option<u64>,
    ) -> Result<GitopsBinding, ApiError> {
        require_operator_plane(auth)?;
        if Self::is_agent_lineage(auth) {
            return Err(failed_precondition(
                "AGENT_SESSION_PROPOSE_ONLY",
                "AgentSession cannot modify GitOps bindings.",
            ));
        }
        let _policy = self.lock_policy_writes().await;
        let _gate = self.op_kv.lock().await;
        let existing = self.load_binding()?;
        let current_version = existing.as_ref().map_or(0, |b| b.version);
        if let Some(expected) = expected_binding_version
            && expected != current_version
        {
            return Err(etag_mismatch(
                "If-Match does not match the GitOps binding's current etag.",
            ));
        }
        if existing
            .as_ref()
            .is_some_and(|b| b.value.source != GitopsSourceKind::None)
        {
            return Err(failed_precondition(
                "GITOPS_LOCKED",
                "The lock is active; replace or remove it through the two-operator change flow.",
            ));
        }
        let (expect, bundle_version) = match &existing {
            Some(prev) => (Expect::Version(prev.version), prev.value.bundle_version),
            None => (Expect::Absent, 0),
        };
        let mut next = self
            .binding_from_request(app_state, &req, &auth.principal_id, bundle_version)
            .await?;
        let summary = auth.with_confirm_note(format!("GitOps binding set to {:?}", next.source));
        let intent = append_operator_audit_entry(
            app_state,
            &auth.principal_id,
            "policy.gitops.binding.created",
            &summary,
        )
        .await?;
        match self.op_kv.put(NS_BINDING, BINDING_KEY, expect, &next) {
            Ok(version) => {
                next.version = version;
                auth.mark_confirm_audit_recorded();
                Ok(next)
            }
            Err(err) => {
                app_state.record_operator_abort(&intent).await;
                Err(err.into())
            }
        }
    }

    pub(crate) async fn binding_from_request(
        &self,
        app_state: &AppState,
        req: &UpsertGitopsBindingRequest,
        actor: &str,
        bundle_version: u64,
    ) -> Result<GitopsBinding, ApiError> {
        if req.source != GitopsSourceKind::None {
            validate_binding_request(req)?;
        }
        let actual = Self::current_effective_hash(app_state).await?;
        let now = Timestamp::now().to_string();
        let expected = if req.expected_effective_hash.trim().is_empty() {
            actual.clone()
        } else {
            req.expected_effective_hash.clone()
        };
        let drift = if req.source != GitopsSourceKind::None && expected != actual {
            DriftStatus::Drifted
        } else {
            DriftStatus::InSync
        };
        Ok(GitopsBinding {
            version: 0,
            source: req.source,
            repo_url: req.repo_url.clone(),
            branch: req.branch.clone(),
            path: req.path.clone(),
            commit: req.commit.clone(),
            signers: req.signers.clone(),
            bundle_version,
            drift_status: drift,
            expected_effective_hash: expected,
            actual_effective_hash: actual,
            locked_by: actor.to_owned(),
            last_reconciled_at: Some(now.clone()),
            updated_at: now,
            edit_anyway_approvers: Vec::new(),
        })
    }

    /// The signed policy bundle for Git or Terraform. A console (tenant) export of the tenant's
    /// own enforced policy; the operator plane has no route to it. The repository, commit and
    /// branch are operator configuration (`D-70`), so they stay empty: the pipeline that signs
    /// the bundle for reconcile fills them in.
    pub async fn export_bundle(
        &self,
        app_state: &AppState,
        tenant_id: &str,
    ) -> Result<GitopsBundle, ApiError> {
        let packs = app_state.inner.read().await.packs_for(tenant_id).to_vec();
        let bundle_version = self.load_binding()?.map_or(0, |v| v.value.bundle_version);
        let mut bundle = GitopsBundle {
            schema: BUNDLE_SCHEMA.into(),
            version: bundle_version.saturating_add(1),
            repo_url: String::new(),
            commit: String::new(),
            effective_hash: compute_effective_hash(&packs)?,
            source_ref: String::new(),
            key_id: app_state.signing_key.key_id().to_owned(),
            signature_b64: String::new(),
            packs,
        };
        bundle.signature_b64 = app_state
            .signing_key
            .sign_bytes(BUNDLE_SIGNING_DOMAIN, &bundle_signing_payload(&bundle));
        Ok(bundle)
    }

    /// Reconciles a bundle signed by one of the binding's own configured signers. The server's
    /// signing key is not trusted unless an operator listed it on the binding.
    pub async fn reconcile_bundle(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        req: ReconcileBundleRequest,
        expected_binding_version: Option<u64>,
    ) -> Result<GitopsBinding, ApiError> {
        require_operator_plane(auth)?;
        if Self::is_agent_lineage(auth) {
            return Err(failed_precondition(
                "AGENT_SESSION_PROPOSE_ONLY",
                "AgentSession cannot reconcile GitOps bundles.",
            ));
        }
        if !auth.confirmation.is_server_confirmed() {
            return Err(failed_precondition(
                "CONFIRMATION_REQUIRED",
                "Explicit confirmation is required to reconcile a GitOps bundle.",
            ));
        }
        let bundle = req.bundle;
        if bundle.packs.is_empty() {
            return Err(invalid_arg(
                "EMPTY_BUNDLE",
                "GitopsBundle must include at least one policy pack.",
            ));
        }
        let computed = compute_effective_hash(&bundle.packs)?;
        if bundle.effective_hash.trim().is_empty() || bundle.effective_hash != computed {
            return Err(invalid_arg(
                "BUNDLE_HASH_MISMATCH",
                "Supplied GitopsBundle effectiveHash is missing or mismatches canonical pack hash.",
            ));
        }

        let _policy = self.lock_policy_writes().await;
        let _gate = self.op_kv.lock().await;
        let existing = self.load_binding()?.ok_or_else(not_bound)?;
        let loaded_version = existing.version;
        if let Some(expected) = expected_binding_version
            && expected != loaded_version
        {
            return Err(etag_mismatch(
                "If-Match does not match the GitOps binding's current etag.",
            ));
        }
        let mut binding = existing.value;
        if binding.source == GitopsSourceKind::None {
            return Err(not_bound());
        }
        verify_bundle_envelope(&binding, &binding.signers, &bundle)?;
        let current_packs = app_state.inner.read().await.packs.clone();
        verify_reconcile_packs(&current_packs, &bundle.packs, &binding.signers)?;
        let before = compute_effective_hash(&current_packs)?;

        let source = match binding.source {
            GitopsSourceKind::Git => PolicyAuditSource::Git,
            GitopsSourceKind::Terraform => PolicyAuditSource::Terraform,
            GitopsSourceKind::None => return Err(not_bound()),
        };
        let operator_summary = auth.with_confirm_note(format!(
            "Reconciled GitOps bundle {}@{}",
            bundle.repo_url, bundle.commit
        ));
        apply_packs_to_store(
            app_state,
            bundle.packs,
            Some(&before),
            PackChange::Operator {
                operators: &auth.principal_id,
                source,
                source_ref: Some(&bundle.commit),
                change_id: &bundle.commit,
                operator_summary: &operator_summary,
                tenant_summary: &format!(
                    "Policy packs reconciled from GitOps bundle version {}",
                    bundle.version
                ),
                bypass: false,
            },
        )
        .await?;
        auth.mark_confirm_audit_recorded();

        let now = Timestamp::now().to_string();
        binding.bundle_version = bundle.version;
        binding.commit = bundle.commit;
        binding.expected_effective_hash = computed.clone();
        binding.actual_effective_hash = computed;
        binding.drift_status = DriftStatus::InSync;
        binding.last_reconciled_at = Some(now.clone());
        binding.updated_at = now;
        match self.op_kv.put(
            NS_BINDING,
            BINDING_KEY,
            Expect::Version(loaded_version),
            &binding,
        ) {
            Ok(version) => {
                binding.version = version;
                Ok(binding)
            }
            Err(err) => {
                tracing::error!(error = ?err, "GitOps binding update failed after reconciled packs were applied");
                self.mark_binding_drifted(app_state).await;
                Err(err.into())
            }
        }
    }

    /// Records that the live packs no longer match what the binding says it last reconciled.
    /// Used when the packs changed but the binding update that should follow did not land.
    pub(crate) async fn mark_binding_drifted(&self, app_state: &AppState) {
        let actual = match Self::current_effective_hash(app_state).await {
            Ok(hash) => hash,
            Err(err) => {
                tracing::error!(reason = %err.reason(), "GitOps drift marking could not hash packs");
                return;
            }
        };
        let loaded = match self.load_binding() {
            Ok(Some(loaded)) => loaded,
            Ok(None) => return,
            Err(err) => {
                tracing::error!(reason = %err.reason(), "GitOps drift marking could not load the binding");
                return;
            }
        };
        let mut binding = loaded.value;
        binding.drift_status = DriftStatus::Drifted;
        binding.actual_effective_hash = actual;
        binding.updated_at = Timestamp::now().to_string();
        if let Err(err) = self.op_kv.put(
            NS_BINDING,
            BINDING_KEY,
            Expect::Version(loaded.version),
            &binding,
        ) {
            tracing::error!(error = ?err, "GitOps binding could not be marked drifted");
        }
    }
}

fn not_bound() -> ApiError {
    failed_precondition(
        "GITOPS_NOT_BOUND",
        "Bind the policy store to a repository before reconciling a bundle.",
    )
}

pub(crate) fn validate_binding_request(req: &UpsertGitopsBindingRequest) -> Result<(), ApiError> {
    if req.source == GitopsSourceKind::None {
        return Ok(());
    }
    if req.repo_url.trim().is_empty() {
        return Err(invalid_arg(
            "MISSING_REPO_URL",
            "A GitOps binding needs the repository URL it is bound to.",
        ));
    }
    if req.signers.is_empty() {
        return Err(invalid_arg(
            "MISSING_SIGNERS",
            "A GitOps binding needs at least one trusted bundle signer.",
        ));
    }
    for signer in &req.signers {
        if signer.key_id.trim().is_empty()
            || validate_public_key_b64(&signer.public_key_b64).is_err()
        {
            return Err(invalid_arg(
                "INVALID_SIGNER",
                "Each signer needs a key id and a valid Ed25519 public key.",
            ));
        }
    }
    Ok(())
}
