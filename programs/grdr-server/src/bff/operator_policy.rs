// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::LazyLock;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, PolicySet,
    Request,
};
use grdr_schema::cedar::{CedarPlane, validate_policy_source};
use serde_json::json;

use crate::auth::{AuthContext, AuthPlane};

use super::Error;

const OPERATOR_SERVICE: &str = "/grdr.operator.v1alpha1.OperatorService/";
const REVISION_POLICY: &str = r#"
permit(principal is Grdr::Operator::OperatorUser,
       action == Grdr::Operator::Action::"setting.write",
       resource is Grdr::Operator::DeploymentSetting);

forbid(principal, action == Grdr::Operator::Action::"setting.write", resource)
unless { context.person_proof_age_s >= 0 && context.person_proof_age_s <= 300 };
"#;
static POLICY: LazyLock<Option<PolicySet>> =
    LazyLock::new(|| validate_policy_source(CedarPlane::Operator, REVISION_POLICY).ok());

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
        || matches!(
            path.strip_prefix("/grdr.operator.v1alpha1.OrganisationService/"),
            Some("Create" | "Get" | "List" | "Suspend" | "Delete")
        )
}

pub(super) fn authorize_revision(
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
    match allowed(
        &auth.principal_id,
        "OperatorUser",
        &auth.scopes,
        person_proof_age_s,
    )? {
        true => Ok(()),
        false => Err(Error::Forbidden),
    }
}

fn allowed(principal: &str, kind: &str, scopes: &[String], proof_age: i64) -> Result<bool, Error> {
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
        uid("Grdr::Operator::DeploymentSetting", "revision")?,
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

    #[test]
    fn an_operator_permit_cannot_override_the_revision_forbid() {
        assert!(!allowed("opr_owner", "OperatorUser", &["operator:*".into()], -1).unwrap());
        assert!(!allowed("opr_owner", "OperatorUser", &["operator:*".into()], 301).unwrap());
        assert!(
            !allowed(
                "opr_automation",
                "OperatorServiceAccount",
                &["operator:*".into()],
                0
            )
            .unwrap()
        );
        assert!(allowed("opr_owner", "OperatorUser", &["operator:*".into()], 300).unwrap());
    }
}
