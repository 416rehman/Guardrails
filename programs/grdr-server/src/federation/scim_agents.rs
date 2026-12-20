// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use axum::Extension;
use axum::extract::{Query, State};
use grdr_identity::attest::{AgentInstanceRecord, SponsorState};
use grdr_identity::spiffe::AgentLifecycle;
use grdr_identity::standards_adapters::{ScimAgentExtension, ScimAgentResource, ScimResourceMeta};
use grdr_model::{IdentityMode, InstallProfile};

use crate::auth::AuthContext;

use super::scim_filter::{matches_scim_filter, parse_scim_filter};
use super::scim_protocol::{ScimError, ScimJson, ScimListResponse, scim_caller, scim_contract};
use super::scim_wire::{ScimListQuery, WireView, identity_mode, paginate_cursor};
use super::types::{FederationState, ServerEnrolmentState, TenantFederationState};

pub async fn list_scim_agents(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Query(q): Query<ScimListQuery>,
) -> Result<ScimJson<ScimListResponse<ScimAgentResource>>, ScimError> {
    st.ensure_healthy()?;
    let ctx = scim_caller(auth.as_deref())?;
    let contract = scim_contract()?;
    let filter_expr = q
        .filter
        .as_deref()
        .map(|raw| parse_scim_filter("Agent", raw))
        .transpose()?;
    let hook_states = {
        let store = st.app.inner.read().await;
        st.app
            .measured_hook_states(&store, &ctx.tenant_id)
            .map_err(|err| ScimError::internal(err.message))?
    };
    let mode = identity_mode(&st, &ctx.tenant_id).await;
    let rt = st.runtime.read().await;
    let view = WireView::new(mode, &rt);
    let base_path = contract.protocol.base_path.as_str();
    let mut all: Vec<ScimAgentResource> = rt
        .tenant(&ctx.tenant_id)
        .map(|tenant| {
            tenant
                .instances
                .values()
                .map(|inst| {
                    let sponsor_id = match inst.sponsor.as_ref() {
                        None => "unassigned".to_string(),
                        Some(s) if view.mode() == IdentityMode::Pseudonymous => {
                            view.pseudonymize(&s.sponsor_id)
                        }
                        Some(s) => s.sponsor_id.clone(),
                    };
                    ScimAgentResource {
                        schemas: vec![
                            contract.protocol.schemas.core_user.clone(),
                            contract.protocol.schemas.agent_extension.clone(),
                        ],
                        id: inst.agi_id.clone(),
                        external_id: inst.aid_id.clone(),
                        user_name: inst.spiffe_id.as_str().to_owned(),
                        active: inst.lifecycle == AgentLifecycle::Active,
                        agent: ScimAgentExtension {
                            agi_id: inst.agi_id.clone(),
                            aid_id: inst.aid_id.clone(),
                            spiffe_id: inst.spiffe_id.as_str().to_owned(),
                            sponsor_id,
                            sponsor_active: inst
                                .sponsor
                                .as_ref()
                                .is_some_and(|s| s.state == SponsorState::Active),
                            device_id: inst.device_id.clone(),
                            lifecycle: inst.lifecycle,
                            assurance_level: compute_assurance_level(inst, tenant, &hook_states)
                                .to_string(),
                            trust_domain: inst.spiffe_id.trust_domain().to_owned(),
                        },
                        meta: Some(ScimResourceMeta {
                            resource_type: "Agent".to_owned(),
                            created: None,
                            last_modified: None,
                            location: format!("{base_path}/Agents/{}", inst.agi_id),
                        }),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    if let Some(expr) = filter_expr.as_ref() {
        all.retain(|agent| matches_scim_filter(expr, agent));
    }
    Ok(ScimJson::ok(paginate_cursor(all, &q)?))
}

/// An agent instance is only as assured as the device it is bound to: the device must be
/// enrolled in this tenant and not rejected, with its hook measured effective. Only a protected
/// install admitted with its boot key reaches AL3.
pub(crate) fn compute_assurance_level(
    inst: &AgentInstanceRecord,
    tenant: &TenantFederationState,
    hook_states: &BTreeMap<String, bool>,
) -> &'static str {
    let sponsor_active = inst
        .sponsor
        .as_ref()
        .is_some_and(|s| s.state == SponsorState::Active);
    match inst.lifecycle {
        AgentLifecycle::Orphaned | AgentLifecycle::Retired => "AL0",
        AgentLifecycle::Discovered | AgentLifecycle::Suspended => "AL1",
        AgentLifecycle::Active if !sponsor_active => "AL1",
        AgentLifecycle::Active => {
            let Some(device_id) = inst.device_id.as_deref() else {
                return "AL1";
            };
            let hook_effective = hook_states.get(device_id).copied().unwrap_or(false);
            let Some(device) = tenant.enrolled_devices.get(device_id) else {
                return "AL1";
            };
            match (device.state, device.profile, hook_effective) {
                (ServerEnrolmentState::Rejected, _, _) | (_, _, false) => "AL1",
                (ServerEnrolmentState::Admitted, InstallProfile::Protected, true) => "AL3",
                _ => "AL2",
            }
        }
    }
}
