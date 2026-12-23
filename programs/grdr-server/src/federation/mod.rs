// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod attestation;
mod authzen_resources;
#[cfg(test)]
mod deployment_key_tests;
mod enrol;
mod enrol_claims;
mod enrol_commit;
mod enrol_gate;
mod enrol_hardware;
mod enrol_json;
mod enrol_rules;
mod enrol_rules_api;
#[cfg(test)]
mod enrol_rules_tests;
mod enrol_validate;
mod id_jag;
pub(crate) mod idp_connection;
pub(crate) mod idp_credential;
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
mod provisioning_auth;
mod route_permissions;
mod runtime;
mod scim;
mod scim_agents;
mod scim_deprovision;
mod scim_filter;
mod scim_groups;
mod scim_patch_common;
mod scim_patch_group;
mod scim_patch_user;
mod scim_protocol;
#[cfg(test)]
mod scim_tests;
mod scim_wire;
mod ssf;
#[cfg(test)]
mod tests;
mod token_exchange;
mod trust_anchors;
mod types;
mod workload_enrol;

use axum::Router;
use axum::routing::{get, post};

use crate::http_routes::{
    ListenerKind, OwnerModule, RouteAuth, RouteBinding, RouteHandlerTable, RoutePlane,
    RouteTableError, binding_from_table, ids_from_table, mount_owner_routes,
};

#[cfg(test)]
pub(crate) use mcp_access::TEST_SPONSOR;
pub use persist::load_limits;
pub use provisioning_auth::require_provisioning_auth;
pub use scim_protocol::scim_error_envelope_middleware;
pub use types::FederationState;

const HANDLERS: RouteHandlerTable<FederationState> = &[
    ("oidc_discovery", || {
        RouteBinding::get(oidc::get_oidc_discovery)
    }),
    ("jwks", || RouteBinding::get(oidc::get_jwks)),
    ("protected_resource", || {
        RouteBinding::get(oidc::get_protected_resource)
    }),
    ("ssf_configuration", || {
        RouteBinding::get(ssf::get_ssf_configuration)
    }),
    ("cimd_mcp_broker", || {
        RouteBinding::get(oidc::get_cimd_document)
    }),
    ("oauth_device_authorization", || {
        RouteBinding::post(oidc::post_device_authorization)
    }),
    ("oauth_token", || {
        RouteBinding::post(oauth_token::post_oauth_token)
    }),
    ("oauth_status_list", || {
        RouteBinding::get(oidc::get_status_list)
    }),
    ("oauth_device_authorize", || {
        RouteBinding::post(oidc::post_device_authorize)
    }),
    ("oauth_transaction_token", || {
        RouteBinding::post(oidc_authzen::post_transaction_token)
    }),
    ("authzen_evaluation", || {
        RouteBinding::post(oidc_authzen::post_authzen_evaluate)
    }),
    ("scim_service_provider_config", || {
        RouteBinding::get(scim_protocol::get_service_provider_config)
    }),
    ("scim_resource_types_collection", || {
        RouteBinding::get(scim_protocol::list_resource_types)
    }),
    ("scim_resource_types_item", || {
        RouteBinding::get(scim_protocol::get_resource_type)
    }),
    ("scim_schemas_collection", || {
        RouteBinding::get(scim_protocol::list_schemas)
    }),
    ("scim_schemas_item", || {
        RouteBinding::get(scim_protocol::get_schema)
    }),
    ("scim_users_collection", || {
        RouteBinding::get(scim::list_scim_users).and_post(scim::create_scim_user)
    }),
    ("scim_users_item", || {
        RouteBinding::get(scim::get_scim_user)
            .and_put(scim::put_scim_user)
            .and_patch(scim::patch_scim_user)
            .and_delete(scim::delete_scim_user)
    }),
    ("scim_groups_collection", || {
        RouteBinding::get(scim_groups::list_scim_groups).and_post(scim_groups::create_scim_group)
    }),
    ("scim_groups_item", || {
        RouteBinding::get(scim_groups::get_scim_group)
            .and_put(scim_groups::put_scim_group)
            .and_patch(scim_groups::patch_scim_group)
            .and_delete(scim_groups::delete_scim_group)
    }),
    ("scim_agents_collection", || {
        RouteBinding::get(scim_agents::list_scim_agents)
    }),
    ("ssf_streams", || {
        RouteBinding::get(ssf::get_ssf_streams).and_post(ssf::post_ssf_streams)
    }),
    ("ssf_poll", || RouteBinding::post(ssf::post_ssf_poll)),
    ("ssf_events", || RouteBinding::post(ssf::post_ssf_event)),
];

pub(crate) fn handler_ids() -> impl Iterator<Item = &'static str> {
    ids_from_table(HANDLERS)
}

pub(crate) fn binding_for(id: &str) -> Option<RouteBinding<FederationState>> {
    binding_from_table(HANDLERS, id)
}

pub fn try_public_routes(state: FederationState) -> Result<Router<()>, RouteTableError> {
    Ok(mount_owner_routes(
        OwnerModule::Federation,
        ListenerKind::Api,
        RoutePlane::Console,
        |spec| matches!(spec.auth, RouteAuth::Public | RouteAuth::ClientAuth),
        binding_for,
    )?
    .with_state(state))
}

/// The routes a workload or machine calls with the proof it already holds and no console
/// credential: each verifies that proof against the organisation's trust anchors itself.
pub fn device_enrolment_routes(state: FederationState) -> Router<()> {
    Router::new()
        .route(
            "/grdr.api.connect.v1alpha1.ConnectService/EnrolWorkloadOidc",
            post(workload_enrol::enrol_workload_oidc),
        )
        .route(
            "/grdr.api.connect.v1alpha1.ConnectService/IssueEnrolmentChallenge",
            post(enrol_gate::issue_enrolment_challenge),
        )
        .route(
            "/grdr.api.connect.v1alpha1.ConnectService/EnrolAttestedHardware",
            post(enrol_hardware::enrol_attested_hardware),
        )
        .with_state(state)
}

/// The SCIM routes: reached only with the provisioning credential of an identity provider
/// connection, and only for the permission its scope names.
pub fn try_provisioning_routes(state: FederationState) -> Result<Router<()>, RouteTableError> {
    grdr_schema::scim::scim_contract().map_err(|err| RouteTableError::new(err.to_string()))?;
    Ok(mount_owner_routes(
        OwnerModule::Federation,
        ListenerKind::Api,
        RoutePlane::Console,
        |spec| spec.auth == RouteAuth::Provisioning,
        binding_for,
    )?
    .route_layer(axum::middleware::from_fn(
        route_permissions::require_route_scope,
    ))
    .with_state(state))
}

pub fn try_protected_routes(state: FederationState) -> Result<Router<()>, RouteTableError> {
    let router = mount_owner_routes(
        OwnerModule::Federation,
        ListenerKind::Api,
        RoutePlane::Console,
        |spec| spec.auth == RouteAuth::Bearer,
        binding_for,
    )?;
    Ok(router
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
            "/grdr.api.connect.v1alpha1.ConnectService/ListEnrolmentRules",
            get(enrol_rules_api::list_enrolment_rules).post(enrol_rules_api::list_enrolment_rules),
        )
        .route(
            "/grdr.api.connect.v1alpha1.ConnectService/CreateEnrolmentRule",
            post(enrol_rules_api::create_enrolment_rule),
        )
        .route(
            "/grdr.api.connect.v1alpha1.ConnectService/DeleteEnrolmentRule",
            post(enrol_rules_api::delete_enrolment_rule),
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
        .with_state(state))
}
