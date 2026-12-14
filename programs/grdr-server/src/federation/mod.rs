// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod authzen_resources;
mod enrol;
mod enrol_json;
mod enrol_validate;
mod id_jag;
mod instances;
mod instances_ops;
mod issuance;
mod ledger;
#[cfg(test)]
mod ledger_ha_tests;
#[cfg(test)]
mod ledger_race_tests;
mod ledger_revocation;
#[cfg(test)]
mod ledger_tests;
mod mcp_access;
mod oauth_token;
mod oidc;
mod oidc_authzen;
mod persist;
mod route_permissions;
mod runtime;
mod scim;
mod scim_resources;
mod ssf;
#[cfg(test)]
mod tests;
mod token_exchange;
mod trust_anchors;
mod types;
mod workload_enrol;

use axum::Router;
use axum::routing::{get, post};

#[cfg(test)]
pub(crate) use mcp_access::TEST_SPONSOR;
pub(crate) use oidc::{device_code_deployment_id, has_live_device_code};
pub use persist::load_limits;
pub use types::FederationState;

const OIDC_DISCOVERY_ROUTE: &str = "/.well-known/openid-configuration";
const JWKS_ROUTE: &str = "/.well-known/jwks.json";
const PROTECTED_RESOURCE_ROUTE: &str = "/.well-known/oauth-protected-resource";
const SSF_CONFIGURATION_ROUTE: &str = "/.well-known/ssf-configuration";
const MCP_BROKER_CLIENT_ROUTE: &str = "/clients/mcp-broker";
pub(crate) const DEVICE_AUTHORIZATION_ROUTE: &str = "/oauth2/device_authorization";
pub(crate) const TOKEN_ROUTE: &str = "/oauth2/token";
const STATUS_LIST_ROUTE: &str = "/oauth2/status-list";
const DEVICE_AUTHORIZE_ROUTE: &str = "/oauth2/device_authorize";
const TRANSACTION_TOKEN_ROUTE: &str = "/oauth2/transaction-token";
const EVALUATION_ROUTE: &str = "/access/v1/evaluation";
const SCIM_USERS_ROUTE: &str = "/scim/v2/Users";
const SCIM_USER_ROUTE: &str = "/scim/v2/Users/{id}";
const SCIM_GROUPS_ROUTE: &str = "/scim/v2/Groups";
const SCIM_AGENTS_ROUTE: &str = "/scim/v2/Agents";
const SSF_STREAMS_ROUTE: &str = "/ssf/streams";
const SSF_POLL_ROUTE: &str = "/ssf/poll";
const SSF_EVENTS_ROUTE: &str = "/ssf/events";
/// The routes an organisation hint, rather than a credential, routes to an organisation.
pub(crate) const HINTED_ROUTES: &[&str] = &[
    OIDC_DISCOVERY_ROUTE,
    JWKS_ROUTE,
    PROTECTED_RESOURCE_ROUTE,
    SSF_CONFIGURATION_ROUTE,
    MCP_BROKER_CLIENT_ROUTE,
    DEVICE_AUTHORIZATION_ROUTE,
    TOKEN_ROUTE,
    STATUS_LIST_ROUTE,
    DEVICE_AUTHORIZE_ROUTE,
    TRANSACTION_TOKEN_ROUTE,
    EVALUATION_ROUTE,
    SCIM_USERS_ROUTE,
    SCIM_USER_ROUTE,
    SCIM_GROUPS_ROUTE,
    SCIM_AGENTS_ROUTE,
    SSF_STREAMS_ROUTE,
    SSF_POLL_ROUTE,
    SSF_EVENTS_ROUTE,
];

pub fn public_routes(state: FederationState) -> Router<()> {
    Router::new()
        .route(OIDC_DISCOVERY_ROUTE, get(oidc::get_oidc_discovery))
        .route(JWKS_ROUTE, get(oidc::get_jwks))
        .route(PROTECTED_RESOURCE_ROUTE, get(oidc::get_protected_resource))
        .route(SSF_CONFIGURATION_ROUTE, get(ssf::get_ssf_configuration))
        .route(MCP_BROKER_CLIENT_ROUTE, get(oidc::get_cimd_document))
        .route(
            DEVICE_AUTHORIZATION_ROUTE,
            post(oidc::post_device_authorization),
        )
        .route(TOKEN_ROUTE, post(oauth_token::post_oauth_token))
        .with_state(state)
}

pub fn protected_routes(state: FederationState) -> Router<()> {
    Router::new()
        .route(STATUS_LIST_ROUTE, get(oidc::get_status_list))
        .route(DEVICE_AUTHORIZE_ROUTE, post(oidc::post_device_authorize))
        .route(
            TRANSACTION_TOKEN_ROUTE,
            post(oidc_authzen::post_transaction_token),
        )
        .route(EVALUATION_ROUTE, post(oidc_authzen::post_authzen_evaluate))
        .route(
            SCIM_USERS_ROUTE,
            get(scim::list_scim_users).post(scim::create_scim_user),
        )
        .route(
            SCIM_USER_ROUTE,
            get(scim::get_scim_user)
                .patch(scim::patch_scim_user)
                .delete(scim::delete_scim_user),
        )
        .route(
            SCIM_GROUPS_ROUTE,
            get(scim_resources::list_scim_groups).post(scim_resources::create_scim_group),
        )
        .route(SCIM_AGENTS_ROUTE, get(scim_resources::list_scim_agents))
        .route(
            SSF_STREAMS_ROUTE,
            get(ssf::get_ssf_streams).post(ssf::post_ssf_streams),
        )
        .route(SSF_POLL_ROUTE, post(ssf::post_ssf_poll))
        .route(SSF_EVENTS_ROUTE, post(ssf::post_ssf_event))
        .route(
            "/grdr.api.identity.v1alpha1.IdentityService/ListInstances",
            get(instances::list_instances).post(instances::list_instances),
        )
        .route(
            "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
            post(instances::register_instance),
        )
        .route(
            "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
            post(trust_anchors::register_trust_anchor),
        )
        .route(
            "/grdr.api.identity.v1alpha1.IdentityService/ListTrustAnchors",
            post(trust_anchors::list_trust_anchors),
        )
        .route(
            "/grdr.api.identity.v1alpha1.IdentityService/RemoveTrustAnchor",
            post(trust_anchors::remove_trust_anchor),
        )
        .route(
            "/grdr.api.identity.v1alpha1.IdentityService/TransferSponsor",
            post(instances::transfer_sponsor),
        )
        .route(
            "/grdr.api.identity.v1alpha1.IdentityService/RetireInstance",
            post(instances::retire_instance),
        )
        .route(
            "/grdr.api.identity.v1alpha1.IdentityService/ReportRetiredSeen",
            post(instances::report_retired_seen),
        )
        .route(
            "/grdr.api.identity.v1alpha1.IdentityService/CorrelateRegistries",
            post(instances_ops::correlate_registries),
        )
        .route(
            "/grdr.api.identity.v1alpha1.IdentityService/AdoptCredential",
            post(instances_ops::adopt_credential),
        )
        .route(
            "/grdr.api.identity.v1alpha1.IdentityService/RevokeLease",
            post(instances_ops::revoke_lease),
        )
        .route(
            "/grdr.api.identity.v1alpha1.IdentityService/RecordOutwardReceipt",
            post(instances_ops::record_outward_receipt),
        )
        .route(
            "/grdr.api.identity.v1alpha1.IdentityService/LookupOutwardReceipts",
            get(instances_ops::lookup_outward_receipts)
                .post(instances_ops::lookup_outward_receipts),
        )
        .route(
            "/grdr.api.connect.v1alpha1.ConnectService/AdmitDeploymentKey",
            post(enrol::admit_deployment_key),
        )
        .route(
            "/grdr.api.connect.v1alpha1.ConnectService/EnrolWorkloadOidc",
            post(workload_enrol::enrol_workload_oidc),
        )
        .route(
            "/grdr.api.connect.v1alpha1.ConnectService/EnrolAttestedHardware",
            post(enrol::enrol_attested_hardware),
        )
        .route(
            "/grdr.api.connect.v1alpha1.ConnectService/ValidateMdmArtifact",
            post(enrol_validate::validate_mdm_artifact),
        )
        .route(
            "/grdr.api.connect.v1alpha1.ConnectService/CheckGoldenImagePrepare",
            post(enrol_validate::check_golden_image_prepare),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            route_permissions::require_route_permission,
        ))
        .with_state(state)
}
