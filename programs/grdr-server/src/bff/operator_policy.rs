// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_proto::common::{AuditClass, MethodDescriptor, SUPPORT_ACCESS_METHODS, served_methods};

use crate::access::{RoleSource, Target};
use crate::auth::{AuthContext, AuthPlane};

use super::Error;

const OPERATOR_SERVICE: &str = "grdr.operator.v1alpha1.OperatorService";
/// The resource a revision change is decided on; `contracts/access/operator.cedar` requires a
/// recent passkey proof for `setting.write` on it.
const REVISION: &str = "revision";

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
            served_methods().find(|method| {
                method.service == OPERATOR_SERVICE
                    && method.path == path
                    && DEPLOYMENT_BROWSER_METHODS.contains(&method.method)
            })
        })
}

/// A critical change to deployment settings, which a browser session makes only with a fresh
/// passkey. Support access methods have their own base policy (`store::support_policy`).
fn is_setting_write(method: &MethodDescriptor) -> bool {
    method.permission == crate::access::perm::SETTING_WRITE
        && method.audit == AuditClass::CriticalMutation
}

pub(crate) fn requires_passkey(path: &str) -> bool {
    operator_method(path).is_some_and(is_setting_write)
}

pub(super) fn allows_browser_route(path: &str) -> bool {
    operator_method(path).is_some()
}

/// Applies the operator base forbids to a passkey-protected RPC: only a person whose Operator
/// roles grant `setting.write` and who proved their passkey in the last five minutes may apply or
/// roll back a configuration revision. Support access is decided by `store::support_policy`.
pub(super) fn authorize_passkey_action(
    roles: &dyn RoleSource,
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
    crate::access::decide_with_proof_age(
        roles,
        auth,
        method.permission,
        Target::Named { id: REVISION },
        person_proof_age_s,
    )
    .map_err(|_| Error::Forbidden)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{ConfirmAssertion, PrincipalKind};
    use crate::store::{AppState, StorageBackend};

    fn operator(kind: PrincipalKind, roles: &[&str], step_up: bool) -> AuthContext {
        AuthContext {
            principal_id: "opr_owner".into(),
            tenant_id: super::super::OPERATOR_TENANT.into(),
            plane: AuthPlane::Operator,
            kind,
            roles: roles.iter().map(ToString::to_string).collect(),
            token_scopes: None,
            sponsor: None,
            confirmation: if step_up {
                ConfirmAssertion::StepUpVerified
            } else {
                ConfirmAssertion::None
            },
        }
    }

    fn path(method: &str) -> String {
        format!("/{OPERATOR_SERVICE}/{method}")
    }

    #[test]
    fn a_revision_needs_the_role_and_a_recent_passkey_proof() {
        let app = AppState::init(StorageBackend::Memory, false).unwrap();
        let person = operator(PrincipalKind::Person, &["platform-operator"], true);
        for method in ["ApplyConfigRevision", "RollbackConfigRevision"] {
            assert!(authorize_passkey_action(&app, &person, &path(method), Some(300)).is_ok());
            assert!(authorize_passkey_action(&app, &person, &path(method), Some(301)).is_err());
            assert!(authorize_passkey_action(&app, &person, &path(method), None).is_err());
            let no_proof = operator(PrincipalKind::Person, &["platform-operator"], false);
            assert!(authorize_passkey_action(&app, &no_proof, &path(method), Some(0)).is_err());
            let observer = operator(PrincipalKind::Person, &["platform-observer"], true);
            assert!(authorize_passkey_action(&app, &observer, &path(method), Some(0)).is_err());
            let automation = operator(PrincipalKind::ServiceAccount, &["platform-operator"], true);
            assert!(authorize_passkey_action(&app, &automation, &path(method), Some(0)).is_err());
        }
    }

    #[test]
    fn other_setting_writes_are_not_held_to_the_revision_proof() {
        let app = AppState::init(StorageBackend::Memory, false).unwrap();
        let token = operator(PrincipalKind::ServiceAccount, &["platform-operator"], false);
        assert!(crate::access::require(&app, &token, crate::access::perm::SETTING_WRITE).is_ok());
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
        for method in served_methods().filter(|m| m.service == OPERATOR_SERVICE) {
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
