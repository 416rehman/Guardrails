// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The console's view of enrolment rules: list them with their recent joins, write one, delete one.

use axum::Json;
use axum::extract::{Extension, State};
use grdr_model::IdentityMode;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::AuthContext;
use crate::routes::gitops::GitopsStore;
use crate::store::AuditActor;

use super::attestation::{self, HardwareTrustRoot};
use super::enrol_commit::{audit_entry, audit_text};
use super::enrol_rules::{
    CreateEnrolmentRuleRequest, EnrolmentRule, RuleBounds, rules_by_recency, validate_rule,
};
use super::runtime::{
    api_denied, api_internal, api_not_found, audit_actor, console_caller, update_tenant_persisted,
};
use super::scim_wire::WireView;
use super::types::{FedError, FederationRuntime, FederationState};

const AUDIT_CREATED: &str = "connect.enrol.rule.created";
const AUDIT_DELETED: &str = "connect.enrol.rule.deleted";

#[derive(Debug, Serialize)]
pub struct ListEnrolmentRulesResponse {
    rules: Vec<EnrolmentRule>,
    trusted_issuers: Vec<String>,
    hardware_roots: Vec<VendorRoots>,
    hardware_vendors: Vec<VendorSummary>,
}

#[derive(Debug, Serialize)]
struct VendorRoots {
    hardware_vendor: String,
    roots: Vec<RootSummary>,
}

#[derive(Debug, Serialize)]
struct RootSummary {
    id: String,
    subject: String,
}

#[derive(Debug, Serialize)]
struct VendorSummary {
    id: &'static str,
    reports_model: bool,
}

#[derive(Debug, Serialize)]
pub struct EnrolmentRuleResponse {
    rule: EnrolmentRule,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteEnrolmentRuleRequest {
    id: String,
}

#[derive(Debug, Serialize)]
pub struct DeleteEnrolmentRuleResponse {
    deleted_id: String,
}

impl RuleBounds {
    fn from_runtime(rt: &FederationRuntime) -> Self {
        let federation = &rt.limits.federation;
        Self {
            max_rules: federation.max_enrolment_rules,
            max_matchers: federation.max_rule_matchers,
            max_text_chars: federation.max_rule_text_chars,
        }
    }
}

pub(super) fn require_human_console(ctx: &AuthContext) -> Result<(), FedError> {
    if GitopsStore::is_agent_lineage(ctx) {
        return Err(api_denied("Agent sessions cannot manage enrolment rules."));
    }
    Ok(())
}

pub async fn list_enrolment_rules(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<ListEnrolmentRulesResponse>, FedError> {
    st.ensure_healthy()?;
    let ctx = console_caller(auth.as_deref())?;
    let mode = st
        .app
        .inner
        .read()
        .await
        .effective_privacy_for(&ctx.tenant_id)
        .identity_mode;
    let rt = st.runtime.read().await;
    let view = WireView::new(mode, &rt);
    let tenant = rt.tenant(&ctx.tenant_id);
    let rules = tenant
        .map(|tenant| rules_by_recency(&tenant.enrolment_rules))
        .unwrap_or_default()
        .into_iter()
        .cloned()
        .map(|mut rule| {
            if mode == IdentityMode::Pseudonymous {
                for join in &mut rule.last_joins {
                    join.identity_summary = view.pseudonymize(&join.identity_summary);
                    if let Some(subject) = &mut join.subject {
                        *subject = view.pseudonymize(subject);
                    }
                    join.hostname = view.pseudonymize(&join.hostname);
                }
            }
            rule
        })
        .collect();
    Ok(Json(ListEnrolmentRulesResponse {
        rules,
        trusted_issuers: tenant
            .map(|tenant| tenant.workload_trust_anchors.keys().cloned().collect())
            .unwrap_or_default(),
        hardware_roots: tenant
            .map(|tenant| {
                tenant
                    .trusted_hardware_roots
                    .iter()
                    .map(|(vendor, roots)| VendorRoots {
                        hardware_vendor: vendor.clone(),
                        roots: roots.iter().map(root_summary).collect(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        hardware_vendors: attestation::VENDORS
            .iter()
            .map(|vendor| VendorSummary {
                id: vendor.id,
                reports_model: vendor.reports_model,
            })
            .collect(),
    }))
}

fn root_summary(root: &HardwareTrustRoot) -> RootSummary {
    RootSummary {
        id: root.id.clone(),
        subject: root.subject.clone(),
    }
}

pub async fn create_enrolment_rule(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<CreateEnrolmentRuleRequest>,
) -> Result<Json<EnrolmentRuleResponse>, FedError> {
    st.ensure_healthy()?;
    let ctx = console_caller(auth.as_deref())?;
    require_human_console(ctx)?;
    let now = Timestamp::now();
    let actor = audit_actor(auth.as_deref())?;
    let mut store = st.app.inner.write().await;
    let mut rt = st.runtime.write().await;
    let tenant_existed = rt.tenants.contains_key(&ctx.tenant_id);
    let bounds = RuleBounds::from_runtime(&rt);
    let rule = EnrolmentRule::from_request(
        req,
        format!("enr_{}", Uuid::now_v7().simple()),
        &actor.id,
        now,
    );
    update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
        validate_rule(tenant, &rule, &bounds)?;
        tenant.enrolment_rules.insert(rule.id.clone(), rule.clone());
        Ok(())
    })?;
    if let Err(err) = append_rule_audit(
        &st,
        &mut store,
        AUDIT_CREATED,
        &ctx.tenant_id,
        &actor,
        &rule,
        now,
    ) {
        if tenant_existed {
            rt.tenant_mut(&ctx.tenant_id)
                .enrolment_rules
                .remove(&rule.id);
        } else {
            rt.tenants.remove(&ctx.tenant_id);
        }
        return Err(match st.persist_runtime(&rt) {
            Ok(()) => err,
            Err(rb_err) => api_internal(&format!(
                "{}; rollback failed: {}",
                err.0.message(),
                rb_err.0.message()
            )),
        });
    }
    Ok(Json(EnrolmentRuleResponse { rule }))
}

pub async fn delete_enrolment_rule(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<DeleteEnrolmentRuleRequest>,
) -> Result<Json<DeleteEnrolmentRuleResponse>, FedError> {
    st.ensure_healthy()?;
    let ctx = console_caller(auth.as_deref())?;
    require_human_console(ctx)?;
    let actor = audit_actor(auth.as_deref())?;
    let now = Timestamp::now();
    let mut store = st.app.inner.write().await;
    let mut rt = st.runtime.write().await;
    let removed = update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
        tenant
            .enrolment_rules
            .remove(&req.id)
            .ok_or_else(|| api_not_found("enrolment rule not found"))
    })?;
    if let Err(err) = append_rule_audit(
        &st,
        &mut store,
        AUDIT_DELETED,
        &ctx.tenant_id,
        &actor,
        &removed,
        now,
    ) {
        rt.tenant_mut(&ctx.tenant_id)
            .enrolment_rules
            .insert(removed.id.clone(), removed);
        return Err(match st.persist_runtime(&rt) {
            Ok(()) => err,
            Err(rb_err) => api_internal(&format!(
                "{}; rollback failed: {}",
                err.0.message(),
                rb_err.0.message()
            )),
        });
    }
    Ok(Json(DeleteEnrolmentRuleResponse {
        deleted_id: removed.id,
    }))
}

fn append_rule_audit(
    st: &FederationState,
    store: &mut crate::store::StoreData,
    kind: &str,
    tenant_id: &str,
    actor: &AuditActor,
    rule: &EnrolmentRule,
    now: Timestamp,
) -> Result<(), FedError> {
    let entry = audit_entry(
        kind,
        actor,
        &rule.id,
        format!("Enrolment rule `{}`", audit_text(&rule.name)),
        tenant_id,
        now,
    );
    st.app
        .append_endpoint_audit(store, &[entry])
        .map_err(|err| api_internal(&err.message))
}
