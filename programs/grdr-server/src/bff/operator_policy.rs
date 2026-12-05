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
const PASSKEY_POLICY: &str = r#"
permit(principal is Grdr::Operator::OperatorUser,
       action == Grdr::Operator::Action::"setting.write",
       resource is Grdr::Operator::DeploymentSetting);

permit(principal is Grdr::Operator::OperatorUser,
       action == Grdr::Operator::Action::"support.break_glass.approve",
       resource is Grdr::Operator::Organisation);

forbid(principal,
       action in [Grdr::Operator::Action::"setting.write",
                  Grdr::Operator::Action::"support.break_glass.approve"],
       resource)
unless { context.person_proof_age_s >= 0 && context.person_proof_age_s <= 300 };
"#;
static POLICY: LazyLock<Option<PolicySet>> =
    LazyLock::new(|| validate_policy_source(CedarPlane::Operator, PASSKEY_POLICY).ok());

/// An operator RPC that needs a passkey step-up, and the Cedar action and resource it is.
struct PasskeyAction {
    method: &'static str,
    action: &'static str,
    resource_type: &'static str,
    resource_id: &'static str,
}

const PASSKEY_ACTIONS: &[PasskeyAction] = &[
    PasskeyAction {
        method: "ApplyConfigRevision",
        action: "setting.write",
        resource_type: "DeploymentSetting",
        resource_id: "revision",
    },
    PasskeyAction {
        method: "RollbackConfigRevision",
        action: "setting.write",
        resource_type: "DeploymentSetting",
        resource_id: "revision",
    },
    PasskeyAction {
        method: "ApproveBreakGlass",
        action: "support.break_glass.approve",
        resource_type: "Organisation",
        resource_id: "break-glass",
    },
];

const BROWSER_METHODS: &[&str] = &[
    "GetDeploymentHealth",
    "ListDeploymentKeys",
    "GetOperatorState",
    "StageConfigRevision",
    "RequestSupportAccess",
    "EndSupportAccess",
    "ListSupportGrants",
    "GetOrganisationOverview",
    "ListOrganisationAuditEvents",
];

fn passkey_action(path: &str) -> Option<&'static PasskeyAction> {
    let method = path.strip_prefix(OPERATOR_SERVICE)?;
    PASSKEY_ACTIONS.iter().find(|entry| entry.method == method)
}

pub(crate) fn requires_passkey(path: &str) -> bool {
    passkey_action(path).is_some()
}

pub(super) fn allows_browser_route(path: &str) -> bool {
    requires_passkey(path)
        || path
            .strip_prefix(OPERATOR_SERVICE)
            .is_some_and(|method| BROWSER_METHODS.contains(&method))
}

/// Applies the operator base forbids to a passkey-protected RPC: only a person who proved their
/// passkey in the last five minutes may change a setting or open break-glass.
pub(super) fn authorize_passkey_action(
    auth: &AuthContext,
    path: &str,
    proof_age_secs: Option<i64>,
) -> Result<(), Error> {
    if auth.plane != AuthPlane::Operator {
        return Err(Error::Forbidden);
    }
    let Some(entry) = passkey_action(path) else {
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
        entry,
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
    entry: &PasskeyAction,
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
        uid("Grdr::Operator::Action", entry.action)?,
        uid(
            &format!("Grdr::Operator::{}", entry.resource_type),
            entry.resource_id,
        )?,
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

    fn entry(method: &str) -> &'static PasskeyAction {
        passkey_action(&format!("{OPERATOR_SERVICE}{method}")).unwrap()
    }

    #[test]
    fn an_operator_permit_cannot_override_the_passkey_forbid() {
        for method in ["ApplyConfigRevision", "ApproveBreakGlass"] {
            let entry = entry(method);
            let scopes = ["operator:*".to_owned()];
            assert!(!allowed("opr_owner", "OperatorUser", &scopes, -1, entry).unwrap());
            assert!(!allowed("opr_owner", "OperatorUser", &scopes, 301, entry).unwrap());
            assert!(
                !allowed(
                    "opr_automation",
                    "OperatorServiceAccount",
                    &scopes,
                    0,
                    entry
                )
                .unwrap()
            );
            assert!(allowed("opr_owner", "OperatorUser", &scopes, 300, entry).unwrap());
        }
    }

    #[test]
    fn browser_sessions_reach_only_listed_operator_methods() {
        assert!(allows_browser_route(&format!(
            "{OPERATOR_SERVICE}ListSupportGrants"
        )));
        assert!(allows_browser_route(&format!(
            "{OPERATOR_SERVICE}ApproveBreakGlass"
        )));
        assert!(!allows_browser_route(&format!(
            "{OPERATOR_SERVICE}RunBackupDrill"
        )));
        assert!(!allows_browser_route(
            "/grdr.api.overview.v1alpha1.OverviewService/GetOverview"
        ));
    }
}
