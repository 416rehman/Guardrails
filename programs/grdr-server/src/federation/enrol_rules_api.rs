// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The console's view of enrolment rules: list them with their recent joins, write one, delete one.

use axum::Json;
use axum::extract::{Extension, State};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::AuthContext;

use super::attestation::{self, HardwareTrustRoot};
use super::enrol_commit::{audit_entry, audit_text};
use super::enrol_rules::{
    CreateEnrolmentRuleRequest, EnrolmentRule, RuleBounds, rules_by_recency, validate_rule,
};
use super::runtime::{
    api_internal, api_not_found, auth_actor, console_caller, update_tenant_persisted,
};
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

pub async fn list_enrolment_rules(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
) -> Result<Json<ListEnrolmentRulesResponse>, FedError> {
    st.ensure_healthy()?;
    let ctx = console_caller(auth.as_deref())?;
    let rt = st.runtime.read().await;
    let tenant = rt.tenant(&ctx.tenant_id);
    Ok(Json(ListEnrolmentRulesResponse {
        rules: tenant
            .map(|tenant| rules_by_recency(&tenant.enrolment_rules))
            .unwrap_or_default()
            .into_iter()
            .cloned()
            .collect(),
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
    let now = Timestamp::now();
    let rule = {
        let mut rt = st.runtime.write().await;
        let bounds = RuleBounds::from_runtime(&rt);
        let rule = EnrolmentRule::from_request(
            req,
            format!("enr_{}", Uuid::now_v7().simple()),
            auth_actor(auth.as_deref()),
            now,
        );
        update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
            validate_rule(tenant, &rule, &bounds)?;
            tenant.enrolment_rules.insert(rule.id.clone(), rule.clone());
            Ok(())
        })?;
        rule
    };
    audit_rule_change(
        &st,
        AUDIT_CREATED,
        &ctx.tenant_id,
        auth_actor(auth.as_deref()),
        &rule,
        now,
    )
    .await?;
    Ok(Json(EnrolmentRuleResponse { rule }))
}

pub async fn delete_enrolment_rule(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<DeleteEnrolmentRuleRequest>,
) -> Result<Json<DeleteEnrolmentRuleResponse>, FedError> {
    st.ensure_healthy()?;
    let ctx = console_caller(auth.as_deref())?;
    let removed = {
        let mut rt = st.runtime.write().await;
        update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
            tenant
                .enrolment_rules
                .remove(&req.id)
                .ok_or_else(|| api_not_found("enrolment rule not found"))
        })?
    };
    audit_rule_change(
        &st,
        AUDIT_DELETED,
        &ctx.tenant_id,
        auth_actor(auth.as_deref()),
        &removed,
        Timestamp::now(),
    )
    .await?;
    Ok(Json(DeleteEnrolmentRuleResponse {
        deleted_id: removed.id,
    }))
}

async fn audit_rule_change(
    st: &FederationState,
    kind: &str,
    tenant_id: &str,
    actor: &str,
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
    let mut store = st.app.inner.write().await;
    st.app
        .append_endpoint_audit(&mut store, &[entry])
        .map_err(|err| api_internal(&err.message))
}
