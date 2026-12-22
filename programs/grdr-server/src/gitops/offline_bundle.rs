// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Offline organisation policy bundles: a signed copy of the organisation's policy written for
//! another server, and its import through the reviewed PolicyChange path (design 12 section 10,
//! design 23 section 7).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use grdr_core::policy::{
    OrgBundleError, OrgBundleSource, PolicyTree, VerifiedOrgBundle, export_org_bundle,
    verify_org_bundle,
};
use grdr_crypto::validate_public_key_b64;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_POLICY_DENIED};
use grdr_model::{AuditEntry, CodedError, KeyPurpose, SigningKeypairExt as _, TrustedKeyInfo};
use grdr_proto::common::ErrorClass;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::AuthContext;
use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};
use crate::routes::rest::authz::{AssuranceRule, RestPolicy, authorize_rest};
use crate::store::AppState;
use crate::store::kv::Expect;

use super::api_error_json_response;
use super::binding::{failed_precondition, invalid_arg};
use super::diff::{compute_effective_hash, is_reserved_base_pack};
use super::operations::agent_propose_only_err;
use super::store::{GitopsStore, tenant_key};
use super::types::{
    CreatePolicyChangeRequest, PolicyChangeOp, PolicyChangeRecord, PolicyChangeState, ProposerKind,
};

const NS_EXPORTED_REVISIONS: &str = "gitops.bundle_exports";
const NS_IMPORTED_REVISIONS: &str = "gitops.bundle_imports";
pub(super) const NS_PENDING_IMPORTS: &str = "gitops.bundle_pending";
const FIRST_REVISION: u64 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct ExportedRevision {
    revision: u64,
    effective_hash: String,
}

/// An imported bundle whose change has not reached the policy yet.
#[derive(Debug, Serialize, Deserialize)]
struct PendingImport {
    organisation_id: String,
    revision: u64,
}

/// A policy repository as JSON: each file's repository path and its text.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedPolicyBundle {
    pub organisation_id: String,
    pub revision: u64,
    pub effective_hash: String,
    /// The key that signed the bundle, as the `--trusted-org-signer` value for the importing server.
    pub signer_pin: String,
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportPolicyBundleRequest {
    pub files: BTreeMap<String, String>,
    #[serde(default)]
    pub title: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedPolicyBundle {
    pub change: PolicyChangeRecord,
    pub organisation_id: String,
    pub revision: u64,
    pub effective_hash: String,
    pub signer_key_id: String,
}

pub(crate) fn parse_org_policy_signers(
    specs: &[String],
) -> Result<Arc<[TrustedKeyInfo]>, CodedError> {
    let invalid = |message: String| {
        CodedError::new(
            CODE_INVALID_INPUT,
            message,
            "Use policy-bundle:<key id>=<base64 public key>, the value the exporting server prints.",
        )
    };
    let mut signers = Vec::with_capacity(specs.len());
    for spec in specs {
        let key = TrustedKeyInfo::parse_pinned(spec).map_err(|e| invalid(e.to_string()))?;
        if !key.allows(KeyPurpose::PolicyBundle) {
            return Err(invalid(format!(
                "key `{}` is not pinned for the policy-bundle purpose",
                key.key_id
            )));
        }
        validate_public_key_b64(&key.public_key_b64)
            .map_err(|e| invalid(format!("key `{}`: {e}", key.key_id)))?;
        signers.push(key);
    }
    Ok(signers.into())
}

impl GitopsStore {
    /// Writes the tenant's policy, without the reserved base pack, as a signed repository. The
    /// revision rises only when the policy changed since the last export.
    pub async fn export_policy_bundle(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
    ) -> Result<ExportedPolicyBundle, ApiError> {
        refuse_agent(auth, "export")?;
        let packs: Vec<_> = app_state
            .inner
            .read()
            .await
            .packs_for(&auth.tenant_id)
            .iter()
            .filter(|pack| !is_reserved_base_pack(&pack.id))
            .cloned()
            .collect();
        let effective_hash = compute_effective_hash(&packs)?;
        let revision = self
            .revision_to_export(&auth.tenant_id, &effective_hash)
            .await?;
        let tree = export_org_bundle(
            &OrgBundleSource {
                organisation_id: &auth.tenant_id,
                revision,
                packs: &packs,
            },
            &app_state.signing_key,
        )
        .map_err(bundle_error)?;
        let files = tree
            .into_iter()
            .map(|(path, bytes)| {
                String::from_utf8(bytes)
                    .map(|text| (path.clone(), text))
                    .map_err(|_| invalid_arg("BUNDLE_NOT_TEXT", &format!("`{path}` is not text")))
            })
            .collect::<Result<_, _>>()?;
        record_bundle_audit(
            app_state,
            auth,
            "policy.bundle.exported",
            format!("Exported organisation policy bundle revision {revision}"),
        )
        .await?;
        Ok(ExportedPolicyBundle {
            organisation_id: auth.tenant_id.clone(),
            revision,
            effective_hash,
            signer_pin: app_state
                .signing_key
                .public_info_for(&[KeyPurpose::PolicyBundle])
                .pinned_spec(),
            files,
        })
    }

    /// Verifies a bundle against the organisation keys this server trusts and proposes it as a
    /// PolicyChange. A narrowing bundle is applied; a widening one waits for approval.
    pub async fn import_policy_bundle(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        req: ImportPolicyBundleRequest,
    ) -> Result<ImportedPolicyBundle, ApiError> {
        refuse_agent(auth, "import")?;
        self.ensure_unlocked().await?;
        if app_state.org_policy_signers.is_empty() {
            return Err(failed_precondition(
                "NO_TRUSTED_ORG_SIGNER",
                "No organisation key is trusted for policy bundles on this server; start it with --trusted-org-signer.",
            ));
        }
        let tree: PolicyTree = req
            .files
            .into_iter()
            .map(|(path, text)| (path, text.into_bytes()))
            .collect();
        let verified =
            verify_org_bundle(&tree, &app_state.org_policy_signers).map_err(bundle_error)?;
        if verified.manifest.organisation_id != auth.tenant_id {
            return Err(bundle_org_mismatch(
                &verified.manifest.organisation_id,
                &auth.tenant_id,
            ));
        }
        self.ensure_revision_fresh(
            &auth.tenant_id,
            &verified.manifest.organisation_id,
            verified.manifest.revision,
        )?;
        let source_ref = format!(
            "offline-bundle:{}@{}:{}",
            verified.manifest.organisation_id,
            verified.manifest.revision,
            verified.manifest.effective_hash
        );
        let created = self
            .create_change(
                auth,
                CreatePolicyChangeRequest {
                    title: req
                        .title
                        .filter(|t| !t.trim().is_empty())
                        .unwrap_or_else(|| {
                            format!(
                                "Import policy bundle {} revision {}",
                                verified.manifest.organisation_id, verified.manifest.revision
                            )
                        }),
                    description: format!(
                        "Signed by {}, effective hash {}.",
                        verified.signer_key_id, verified.manifest.effective_hash
                    ),
                    proposer_kind: Some(ProposerKind::Human),
                    source_ref,
                    operations: vec![PolicyChangeOp::ReplaceAllPacks {
                        packs: verified.packs.clone(),
                    }],
                },
                false,
            )
            .await?;
        self.note_pending_import(&created, &verified)?;
        let checked = self.check_change(app_state, auth, &created.id).await?;
        if checked.state == PolicyChangeState::Failed {
            self.kv.delete(
                NS_PENDING_IMPORTS,
                &tenant_key(&created.tenant_id, &created.id),
            )?;
            return Err(invalid_arg(
                "BUNDLE_REJECTED_BY_CHECK",
                &format!(
                    "The policy change {} failed its check: {}",
                    checked.id,
                    checked.check_errors.join("; ")
                ),
            ));
        }
        let change = self.apply_change(app_state, auth, &created.id).await?;
        let (audit_kind, audit_verb) = if matches!(
            change.state,
            PolicyChangeState::Applied | PolicyChangeState::RollingOut
        ) {
            ("policy.bundle.imported", "Imported")
        } else {
            ("policy.bundle.import_proposed", "Proposed")
        };
        let summary = format!(
            "{audit_verb} organisation policy bundle {} revision {} as change {}",
            verified.manifest.organisation_id, verified.manifest.revision, change.id
        );
        record_bundle_audit(app_state, auth, audit_kind, summary).await?;
        Ok(ImportedPolicyBundle {
            change,
            organisation_id: verified.manifest.organisation_id,
            revision: verified.manifest.revision,
            effective_hash: verified.manifest.effective_hash,
            signer_key_id: verified.signer_key_id,
        })
    }

    async fn revision_to_export(
        &self,
        tenant_id: &str,
        effective_hash: &str,
    ) -> Result<u64, ApiError> {
        let _gate = self.kv.lock().await;
        let previous = self
            .kv
            .get::<ExportedRevision>(NS_EXPORTED_REVISIONS, tenant_id)?;
        let (expect, revision) = match &previous {
            Some(prev) if prev.value.effective_hash == effective_hash => {
                return Ok(prev.value.revision);
            }
            Some(prev) => (
                Expect::Version(prev.version),
                prev.value.revision.saturating_add(1),
            ),
            None => (Expect::Absent, FIRST_REVISION),
        };
        let record = ExportedRevision {
            revision,
            effective_hash: effective_hash.to_owned(),
        };
        self.kv
            .put(NS_EXPORTED_REVISIONS, tenant_id, expect, &record)?;
        Ok(revision)
    }

    fn ensure_revision_fresh(
        &self,
        tenant_id: &str,
        organisation_id: &str,
        revision: u64,
    ) -> Result<(), ApiError> {
        let key = import_key(tenant_id, organisation_id);
        let last = self
            .kv
            .get::<u64>(NS_IMPORTED_REVISIONS, &key)?
            .map_or(0, |v| v.value);
        if revision <= last {
            return Err(failed_precondition(
                "BUNDLE_REVISION_STALE",
                &format!(
                    "Revision {revision} of this organisation's bundle is not newer than the last import, revision {last}."
                ),
            ));
        }
        Ok(())
    }

    /// Re-checks a pending bundle change's organisation and revision watermark before commit.
    pub(crate) fn ensure_pending_bundle_fresh(
        &self,
        change: &PolicyChangeRecord,
    ) -> Result<(), ApiError> {
        let key = tenant_key(&change.tenant_id, &change.id);
        let Some(pending) = self.kv.get::<PendingImport>(NS_PENDING_IMPORTS, &key)? else {
            return Ok(());
        };
        if pending.value.organisation_id != change.tenant_id {
            return Err(bundle_org_mismatch(
                &pending.value.organisation_id,
                &change.tenant_id,
            ));
        }
        self.ensure_revision_fresh(
            &change.tenant_id,
            &pending.value.organisation_id,
            pending.value.revision,
        )
    }

    fn note_pending_import(
        &self,
        change: &PolicyChangeRecord,
        bundle: &VerifiedOrgBundle,
    ) -> Result<(), ApiError> {
        let pending = PendingImport {
            organisation_id: bundle.manifest.organisation_id.clone(),
            revision: bundle.manifest.revision,
        };
        self.kv.put(
            NS_PENDING_IMPORTS,
            &tenant_key(&change.tenant_id, &change.id),
            Expect::Any,
            &pending,
        )?;
        Ok(())
    }

    /// Called when a change reaches the policy: if it carried an imported bundle, that
    /// revision becomes the one later imports must beat.
    pub(crate) fn record_applied_bundle(
        &self,
        change: &PolicyChangeRecord,
    ) -> Result<(), ApiError> {
        let key = tenant_key(&change.tenant_id, &change.id);
        let Some(pending) = self.kv.get::<PendingImport>(NS_PENDING_IMPORTS, &key)? else {
            return Ok(());
        };
        let applied = import_key(&change.tenant_id, &pending.value.organisation_id);
        let last = self
            .kv
            .get::<u64>(NS_IMPORTED_REVISIONS, &applied)?
            .map_or(0, |v| v.value);
        self.kv.put(
            NS_IMPORTED_REVISIONS,
            &applied,
            Expect::Any,
            &last.max(pending.value.revision),
        )?;
        self.kv.delete(NS_PENDING_IMPORTS, &key)?;
        Ok(())
    }
}

pub(super) fn import_key(tenant_id: &str, organisation_id: &str) -> String {
    format!("{}:{}:{organisation_id}", tenant_id.len(), tenant_id)
}

fn bundle_org_mismatch(bundle_org: &str, tenant_id: &str) -> ApiError {
    bundle_denied(
        "BUNDLE_ORG_MISMATCH",
        format!(
            "Bundle is for organisation `{bundle_org}` and cannot be imported into `{tenant_id}`."
        ),
        "Import a bundle exported for this organisation.",
    )
}

fn bundle_denied(reason: &str, message: String, fix: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::PermissionDenied,
        grdr_code: CODE_POLICY_DENIED.into(),
        reason: reason.into(),
        class: ErrorClass::Permission,
        message,
        fix: fix.into(),
        metadata: BTreeMap::new(),
    })
}

fn refuse_agent(auth: &AuthContext, verb: &str) -> Result<(), ApiError> {
    if GitopsStore::is_agent_lineage(auth) {
        return Err(agent_propose_only_err(
            &format!("AgentSession identities cannot {verb} organisation policy bundles."),
            "Run it as a human administrator.",
        ));
    }
    Ok(())
}

async fn record_bundle_audit(
    app_state: &AppState,
    auth: &AuthContext,
    kind: &str,
    summary: String,
) -> Result<(), ApiError> {
    app_state
        .record_audit(AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: Timestamp::now(),
            kind: kind.into(),
            actor: auth.principal_id.clone(),
            summary: auth.with_confirm_note(summary),
            target: "policy-bundle".into(),
            organisation: Some(auth.tenant_id.clone()),
            policy_change: None,
        })
        .await
        .map_err(ApiError::from_coded)
}

fn bundle_error(err: OrgBundleError) -> ApiError {
    match err {
        OrgBundleError::UntrustedSigner { .. } => bundle_denied(
            "UNTRUSTED_BUNDLE_SIGNATURE",
            err.to_string(),
            "Pin the exporting server's key with --trusted-org-signer and import again.",
        ),
        OrgBundleError::Integrity { .. } => {
            invalid_arg("BUNDLE_INTEGRITY_FAILED", &err.to_string())
        }
        OrgBundleError::TooLarge { .. } => invalid_arg("BUNDLE_TOO_LARGE", &err.to_string()),
        _ => invalid_arg("BUNDLE_INVALID", &err.to_string()),
    }
}

pub(crate) async fn export_policy_bundle(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, RestPolicy::READ) {
        return api_error_json_response(&err);
    }
    match gitops.export_policy_bundle(&state, &auth).await {
        Ok(bundle) => (StatusCode::OK, Json(bundle)).into_response(),
        Err(err) => api_error_json_response(&err),
    }
}

pub(crate) async fn import_policy_bundle(
    State(state): State<AppState>,
    Extension(gitops): Extension<GitopsStore>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<ImportPolicyBundleRequest>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, RestPolicy::human_write(AssuranceRule::Confirmed)) {
        return api_error_json_response(&err);
    }
    match gitops.import_policy_bundle(&state, &auth, req).await {
        Ok(imported) => (StatusCode::OK, Json(imported)).into_response(),
        Err(err) => api_error_json_response(&err),
    }
}
