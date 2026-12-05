// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::OnceLock;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityUid, PolicySet, Request,
    RestrictedExpression, Schema,
};

use super::{CedarPlane, parse_schema, validate_policy_source};

const BOUNDARY: &str = include_str!("../../../contracts/cedar/tenant_boundary.cedar");
const ACCOUNT: &str = "Grdr::Console::ServiceAccount";
static BOUNDARY_POLICY: OnceLock<Option<(Schema, PolicySet)>> = OnceLock::new();

#[derive(Debug, Clone, Copy)]
pub enum TenantCaller {
    Account,
    AgentSession,
}

#[derive(Debug, Clone, Copy)]
pub enum TenantAction<'a> {
    Read,
    Propose,
    Change,
    Approve { actor: &'a str, initiator: &'a str },
}

pub fn tenant_allows(
    caller: TenantCaller,
    action: TenantAction<'_>,
    credential_org: &str,
    requested_org: &str,
) -> bool {
    let Some((schema, policies)) = BOUNDARY_POLICY.get_or_init(|| {
        let schema = parse_schema(CedarPlane::Console).ok()?;
        let policies = validate_policy_source(CedarPlane::Console, BOUNDARY).ok()?;
        Some((schema, policies))
    }) else {
        return false;
    };
    authorize(
        schema,
        policies,
        caller,
        action,
        credential_org,
        requested_org,
    )
    .unwrap_or_default()
}

fn authorize(
    schema: &Schema,
    policies: &PolicySet,
    caller: TenantCaller,
    action: TenantAction<'_>,
    credential_org: &str,
    requested_org: &str,
) -> Option<bool> {
    if credential_org.is_empty() || requested_org.is_empty() {
        return Some(false);
    }
    let principal_type = match caller {
        TenantCaller::Account => ACCOUNT,
        TenantCaller::AgentSession => "Grdr::Console::AgentSession",
    };
    let mut attributes = vec![(
        "organisation".to_owned(),
        RestrictedExpression::new_entity_uid(entity(
            "Grdr::Console::Organisation",
            credential_org,
        )?),
    )];
    let (action, principal_id) = match action {
        TenantAction::Read => ("tenant.read", credential_org),
        TenantAction::Propose => ("tenant.propose", credential_org),
        TenantAction::Change => ("tenant.change", credential_org),
        TenantAction::Approve { actor, initiator } => {
            if actor.is_empty() || initiator.is_empty() {
                return Some(false);
            }
            attributes.push((
                "initiator".to_owned(),
                RestrictedExpression::new_entity_uid(entity(ACCOUNT, initiator)?),
            ));
            ("tenant.approve", actor)
        }
    };
    let context = Context::from_pairs(attributes).ok()?;
    let request = Request::new(
        entity(principal_type, principal_id)?,
        entity("Grdr::Console::Action", action)?,
        entity("Grdr::Console::Organisation", requested_org)?,
        context,
        Some(schema),
    )
    .ok()?;
    let decision = Authorizer::new().is_authorized(&request, policies, &Entities::empty());
    Some(decision.decision() == Decision::Allow && decision.diagnostics().errors().next().is_none())
}

fn entity(name: &str, id: &str) -> Option<EntityUid> {
    Some(EntityUid::from_type_name_and_id(
        name.parse().ok()?,
        EntityId::new(id),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_boundary_forbids_override_permits() {
        let schema = parse_schema(CedarPlane::Console).unwrap();
        let policies = format!("{BOUNDARY}\npermit(principal, action, resource);")
            .parse()
            .unwrap();
        assert_eq!(
            authorize(
                &schema,
                &policies,
                TenantCaller::Account,
                TenantAction::Read,
                "org_a",
                "org_b"
            ),
            Some(false)
        );
        assert_eq!(
            authorize(
                &schema,
                &policies,
                TenantCaller::Account,
                TenantAction::Approve {
                    actor: "acc_a",
                    initiator: "acc_a",
                },
                "org_a",
                "org_a",
            ),
            Some(false)
        );
        assert!(tenant_allows(
            TenantCaller::Account,
            TenantAction::Approve {
                actor: "acc_b",
                initiator: "acc_a",
            },
            "org_a",
            "org_a",
        ));
        assert_eq!(
            authorize(
                &schema,
                &policies,
                TenantCaller::AgentSession,
                TenantAction::Change,
                "org_a",
                "org_a"
            ),
            Some(false)
        );
        assert!(tenant_allows(
            TenantCaller::Account,
            TenantAction::Change,
            "org_a",
            "org_a"
        ));
        assert!(!tenant_allows(
            TenantCaller::Account,
            TenantAction::Read,
            "",
            "org_a"
        ));
    }
}
