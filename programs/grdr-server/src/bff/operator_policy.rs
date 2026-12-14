// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::LazyLock;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, PolicySet,
    Request,
};
use grdr_proto::common::{AuditClass, MethodDescriptor, SUPPORT_ACCESS_METHODS, all_methods};
use grdr_schema::cedar::{CedarPlane, validate_policy_source};
use serde_json::json;

use crate::auth::{AuthContext, AuthPlane};

use super::Error;

const OPERATOR_SERVICE: &str = "grdr.operator.v1alpha1.OperatorService";
const PASSKEY_POLICY: &str = r#"
permit(principal is Grdr::Operator::OperatorUser,
       action == Grdr::Operator::Action::"setting.write",
       resource is Grdr::Operator::DeploymentSetting);

forbid(principal,
       action == Grdr::Operator::Action::"setting.write",
       resource)
unless { context.person_proof_age_s >= 0 && context.person_proof_age_s <= 300 };
"#;
static POLICY: LazyLock<Option<PolicySet>> =
    LazyLock::new(|| validate_policy_source(CedarPlane::Operator, PASSKEY_POLICY).ok());

/// Deployment methods the Operator web app offers; the rest stay with bearer tokens.
const DEPLOYMENT_BROWSER_METHODS: &[&str] = &[
    "GetDeploymentHealth",
    "ListDeploymentKeys",
    "GetOperatorState",
    "StageConfigRevision",
    "ApplyConfigRevision",
    "RollbackConfigRevision",
];

/// The Operator Plane method a browser session asks for, from the method table: every support
/// access method, every organisation lifecycle method, and the deployment methods the web app
/// offers.
fn operator_method(path: &str) -> Option<&'static MethodDescriptor> {
    SUPPORT_ACCESS_METHODS
        .iter()
        .find(|method| method.service == OPERATOR_SERVICE && method.path == path)
        .or_else(|| {
            grdr_proto::api::operator_organisation::METHODS
                .iter()
                .find(|method| method.path == path)
        })
        .or_else(|| {
            all_methods().find(|method| {
                method.service == OPERATOR_SERVICE
                    && method.path == path
                    && DEPLOYMENT_BROWSER_METHODS.contains(&method.method)
            })
        })
}

/// A critical change to deployment settings, which a browser session makes only with a fresh
/// passkey. Support access methods have their own base policy (`store::support_policy`).
fn is_setting_write(method: &MethodDescriptor) -> bool {
    method.scope == "operator:write" && method.audit == AuditClass::CriticalMutation
}

pub(crate) fn requires_passkey(path: &str) -> bool {
    operator_method(path).is_some_and(is_setting_write)
}

pub(super) fn allows_browser_route(path: &str) -> bool {
    operator_method(path).is_some()
}

/// Applies the operator base forbids to a passkey-protected RPC: only a person who proved their
/// passkey in the last five minutes may change a setting. Support access, break-glass included,
/// is decided by the support base policy on every route (`store::support_policy`).
pub(super) fn authorize_passkey_action(
    auth: &AuthContext,
    path: &str,
    proof_age_secs: Option<i64>,
) -> Result<(), Error> {
    if auth.plane != AuthPlane::Operator {
        return Err(Error::Forbidden);
    }
    let Some(method) = operator_method(path).filter(|m| is_setting_write(m)) else {
        return Err(Error::Forbidden);
    };
    let person_proof_age_s = match (auth.confirmation.is_step_up(), proof_age_secs) {
        (true, Some(age)) if age >= 0 => age,
        _ => -1,
    };
    match allowed(
        &auth.principal_id,
        "OperatorUser",
        &auth.scopes,
        person_proof_age_s,
        method.method,
    )? {
        true => Ok(()),
        false => Err(Error::Forbidden),
    }
}

fn allowed(
    principal: &str,
    kind: &str,
    scopes: &[String],
    proof_age: i64,
    setting: &str,
) -> Result<bool, Error> {
    let policy = POLICY.as_ref().ok_or(Error::Unavailable)?;
    let context = Context::from_json_value(
        json!({
            "roles": [],
            "token_scopes": scopes,
            "person_proof_age_s": proof_age,
        }),
        None,
    )
    .map_err(|_| Error::Unavailable)?;
    let request = Request::new(
        uid(&format!("Grdr::Operator::{kind}"), principal)?,
        uid("Grdr::Operator::Action", "setting.write")?,
        uid("Grdr::Operator::DeploymentSetting", setting)?,
        context,
        None,
    )
    .map_err(|_| Error::Unavailable)?;
    Ok(Authorizer::new()
        .is_authorized(&request, policy, &Entities::empty())
        .decision()
        == Decision::Allow)
}

fn uid(ty: &str, id: &str) -> Result<EntityUid, Error> {
    let ty = ty
        .parse::<EntityTypeName>()
        .map_err(|_| Error::Unavailable)?;
    Ok(EntityUid::from_type_name_and_id(ty, EntityId::new(id)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(method: &str) -> String {
        format!("/{OPERATOR_SERVICE}/{method}")
    }

    #[test]
    fn an_operator_permit_cannot_override_the_passkey_forbid() {
        for method in ["ApplyConfigRevision", "RollbackConfigRevision"] {
            assert!(requires_passkey(&path(method)), "{method}");
            let scopes = ["operator:*".to_owned()];
            assert!(!allowed("opr_owner", "OperatorUser", &scopes, -1, method).unwrap());
            assert!(!allowed("opr_owner", "OperatorUser", &scopes, 301, method).unwrap());
            assert!(
                !allowed(
                    "opr_automation",
                    "OperatorServiceAccount",
                    &scopes,
                    0,
                    method
                )
                .unwrap()
            );
            assert!(allowed("opr_owner", "OperatorUser", &scopes, 300, method).unwrap());
        }
    }

    #[test]
    fn browser_routes_come_from_the_method_table() {
        let support: Vec<_> = SUPPORT_ACCESS_METHODS
            .iter()
            .filter(|m| m.service == OPERATOR_SERVICE)
            .collect();
        assert!(
            support
                .iter()
                .any(|m| m.method == "ListOrganisationAuditEvents")
        );
        for method in support {
            assert!(allows_browser_route(method.path), "{}", method.method);
            assert!(!requires_passkey(method.path), "{}", method.method);
        }
        for method in all_methods().filter(|m| m.service == OPERATOR_SERVICE) {
            assert_eq!(
                requires_passkey(method.path),
                allows_browser_route(method.path) && is_setting_write(method),
                "{}",
                method.method
            );
        }
        for method in grdr_proto::api::operator_organisation::METHODS {
            assert!(allows_browser_route(method.path), "{}", method.method);
            assert_eq!(
                requires_passkey(method.path),
                is_setting_write(method),
                "{}",
                method.method
            );
        }
        for stale in ["Create", "Get", "List", "Suspend", "Delete"] {
            assert!(
                !allows_browser_route(&format!(
                    "/grdr.operator.v1alpha1.OrganisationService/{stale}"
                )),
                "{stale}"
            );
        }
        assert!(!allows_browser_route(&path("RunBackupDrill")));
        assert!(!allows_browser_route(&path("NoSuchMethod")));
        assert!(!allows_browser_route(
            "/grdr.api.overview.v1alpha1.OverviewService/GetOverview"
        ));
    }
}
