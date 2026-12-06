// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::access::{RoleSource, Target};
use crate::auth::{AuthContext, AuthPlane};

use super::Error;

const OPERATOR_SERVICE: &str = "/grdr.operator.v1alpha1.OperatorService/";
/// The resource a revision change is decided on; `contracts/access/operator.cedar` requires a
/// recent passkey proof for `setting.write` on it.
const REVISION: &str = "revision";

pub(crate) fn requires_passkey(path: &str) -> bool {
    matches!(
        path.strip_prefix(OPERATOR_SERVICE),
        Some("ApplyConfigRevision" | "RollbackConfigRevision")
    )
}

pub(super) fn allows_browser_route(path: &str) -> bool {
    requires_passkey(path)
        || matches!(
            path.strip_prefix(OPERATOR_SERVICE),
            Some(
                "GetDeploymentHealth"
                    | "ListDeploymentKeys"
                    | "GetOperatorState"
                    | "StageConfigRevision"
            )
        )
}

/// Decides an Apply or Rollback of a configuration revision from a browser session: the caller's
/// Operator roles must grant `setting.write`, and the Operator base policy needs a passkey proof
/// from the last five minutes.
pub(super) fn authorize_revision(
    roles: &dyn RoleSource,
    auth: &AuthContext,
    proof_age_secs: Option<i64>,
) -> Result<(), Error> {
    if auth.plane != AuthPlane::Operator {
        return Err(Error::Forbidden);
    }
    let person_proof_age_s = match (auth.confirmation.is_step_up(), proof_age_secs) {
        (true, Some(age)) if age >= 0 => age,
        _ => -1,
    };
    crate::access::decide_with_proof_age(
        roles,
        auth,
        crate::access::perm::SETTING_WRITE,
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

    #[test]
    fn a_revision_needs_the_role_and_a_recent_passkey_proof() {
        let app = AppState::init(StorageBackend::Memory, false).unwrap();
        let person = operator(PrincipalKind::Person, &["platform-operator"], true);
        assert!(authorize_revision(&app, &person, Some(300)).is_ok());
        assert!(authorize_revision(&app, &person, Some(301)).is_err());
        assert!(authorize_revision(&app, &person, None).is_err());
        let no_proof = operator(PrincipalKind::Person, &["platform-operator"], false);
        assert!(authorize_revision(&app, &no_proof, Some(0)).is_err());
        let observer = operator(PrincipalKind::Person, &["platform-observer"], true);
        assert!(authorize_revision(&app, &observer, Some(0)).is_err());
        let automation = operator(PrincipalKind::ServiceAccount, &["platform-operator"], true);
        assert!(authorize_revision(&app, &automation, Some(0)).is_err());
    }

    #[test]
    fn other_setting_writes_are_not_held_to_the_revision_proof() {
        let app = AppState::init(StorageBackend::Memory, false).unwrap();
        let token = operator(PrincipalKind::ServiceAccount, &["platform-operator"], false);
        assert!(crate::access::require(&app, &token, crate::access::perm::SETTING_WRITE).is_ok());
    }
}
