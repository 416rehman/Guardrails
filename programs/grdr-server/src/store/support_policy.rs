// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Support access decisions in Cedar. The operator base policy
//! (`contracts/cedar/operator_support_base_v1alpha1.cedar`) holds design/21 section 7
//! invariants 5 and 6 and the section 17 forbids; every operator support RPC is checked against
//! it, on the browser route and the bearer route alike, with the grant's own organisation as the
//! resource. The console base policy (`console_support_base_v1alpha1.cedar`) decides who in the
//! organisation approves.

use std::sync::LazyLock;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, PolicySet,
    Request,
};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_schema::cedar::{
    CONSOLE_SUPPORT_BASE_V1ALPHA1, CedarPlane, OPERATOR_SUPPORT_BASE_V1ALPHA1,
    validate_policy_source,
};
use jiff::Timestamp;
use serde_json::json;

use crate::auth::AuthContext;
use crate::bff::BOOTSTRAP_PRINCIPAL_ID;
use crate::connect_error::ApiError;

use super::support_access::{SupportGrantRecord, denied};

static POLICY: LazyLock<Option<PolicySet>> = LazyLock::new(|| {
    validate_policy_source(CedarPlane::Operator, OPERATOR_SUPPORT_BASE_V1ALPHA1).ok()
});
static CONSOLE_POLICY: LazyLock<Option<PolicySet>> = LazyLock::new(|| {
    validate_policy_source(CedarPlane::Console, CONSOLE_SUPPORT_BASE_V1ALPHA1).ok()
});

/// A support RPC, as a Cedar action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SupportAction {
    Request,
    Read,
    End,
    ApproveBreakGlass,
}

/// How the caller proved who they are in this request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecondFactor {
    /// A browser session that spent a passkey proof this old, in seconds.
    Passkey {
        age_s: i64,
    },
    /// A bearer token whose request carried a valid approval-key signature.
    ApprovalKey,
    None,
}

/// Who is calling: a person in a browser session, or a configured token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallerKind {
    Person,
    Service,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Caller {
    pub kind: CallerKind,
    pub factor: SecondFactor,
}

impl SupportAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Request => "support.request",
            Self::Read => "support.read",
            Self::End => "support.end",
            Self::ApproveBreakGlass => "support.break_glass.approve",
        }
    }

    fn refusal(self) -> ApiError {
        match self {
            Self::Request => denied(
                "Operator policy does not let you ask for support access.",
                "Ask an operator owner to give you the support staff role.",
            ),
            Self::Read => denied(
                "This support grant does not give you access to this organisation now.",
                "Ask the organisation to approve a new support request.",
            ),
            Self::End => denied(
                "Only the grant holder ends support access; break-glass may also be ended by its approver or security on-call.",
                "Ask the operator who holds the grant, or the organisation, to end it.",
            ),
            Self::ApproveBreakGlass => denied(
                "Break-glass needs a second operator, signed in with their own account, who confirmed with a passkey in the last five minutes.",
                "Ask another operator on the security on-call rota to confirm with their passkey and approve it.",
            ),
        }
    }
}

impl Caller {
    fn principal_type(self) -> &'static str {
        match self.kind {
            CallerKind::Person => "Grdr::Operator::OperatorUser",
            CallerKind::Service => "Grdr::Operator::OperatorServiceAccount",
        }
    }

    fn console_principal_type(self) -> &'static str {
        match self.kind {
            CallerKind::Person => "Grdr::Console::User",
            CallerKind::Service => "Grdr::Console::ServiceAccount",
        }
    }

    fn factor(self) -> (&'static str, i64) {
        match self.factor {
            SecondFactor::Passkey { age_s } => ("passkey", age_s),
            SecondFactor::ApprovalKey => ("approval_key", 0),
            SecondFactor::None => ("none", -1),
        }
    }
}

/// Decides one support action. `target_org` is the organisation whose records the request
/// reaches; `grant` is the grant it acts on, if any.
pub(crate) fn authorize(
    auth: &AuthContext,
    caller: Caller,
    action: SupportAction,
    target_org: &str,
    grant: Option<&SupportGrantRecord>,
    break_glass_allowed: bool,
    now: Timestamp,
) -> Result<(), ApiError> {
    let policy = POLICY.as_ref().ok_or_else(unavailable)?;
    let (second_factor, proof_age) = caller.factor();
    let grant_org = grant.map_or(target_org, |g| g.org_id.as_str());
    let context = Context::from_json_value(
        json!({
            "token_scopes": auth.scopes,
            "person_proof_age_s": proof_age,
            "second_factor": second_factor,
            "bootstrap": auth.principal_id.eq_ignore_ascii_case(BOOTSTRAP_PRINCIPAL_ID),
            "caller": auth.principal_id,
            "grant_kind": grant.map_or("", |g| g.kind.as_str()),
            "grant_org": grant_org,
            "grant_active": grant.is_some_and(|g| g.live_approval(now).is_some()),
            "grant_holder": grant.map_or("", |g| g.requested_by.as_str()),
            "grant_approver": grant.and_then(SupportGrantRecord::approver).unwrap_or_default(),
            "break_glass_allowed": break_glass_allowed,
            "target_org": target_org,
            "requester": grant.map_or(String::new(), |g| g.requested_by.to_ascii_lowercase()),
            "approver": auth.principal_id.to_ascii_lowercase(),
        }),
        None,
    )
    .map_err(|_| unavailable())?;
    let request = Request::new(
        uid(caller.principal_type(), &auth.principal_id)?,
        uid("Grdr::Operator::Action", action.as_str())?,
        uid("Grdr::Operator::Organisation", grant_org)?,
        context,
        None,
    )
    .map_err(|_| unavailable())?;
    match Authorizer::new()
        .is_authorized(&request, policy, &Entities::empty())
        .decision()
    {
        Decision::Allow => Ok(()),
        Decision::Deny
            if caller.kind == CallerKind::Service
                && matches!(action, SupportAction::Request | SupportAction::Read) =>
        {
            Err(denied(
                "Support access is held by a person: a service token cannot ask for or use it.",
                "Sign in to the Operator Plane with your own account.",
            ))
        }
        Decision::Deny => Err(action.refusal()),
    }
}

/// The organisation roles a console account holds. Until role bindings (D-55) land, the owner
/// is the account that holds every console permission.
fn console_roles(auth: &AuthContext) -> Vec<&'static str> {
    if auth.scopes.iter().any(|scope| scope == "*") {
        vec!["owner"]
    } else {
        Vec::new()
    }
}

/// Decides whether the caller may approve support access to, or allow operator break-glass for,
/// their own organisation.
pub(crate) fn authorize_owner_approval(auth: &AuthContext, caller: Caller) -> Result<(), ApiError> {
    let policy = CONSOLE_POLICY.as_ref().ok_or_else(unavailable)?;
    let context = Context::from_json_value(
        json!({
            "roles": console_roles(auth),
            "token_scopes": auth.scopes,
            "person_proof_age_s": caller.factor().1,
            "lineage": [],
        }),
        None,
    )
    .map_err(|_| unavailable())?;
    let request = Request::new(
        uid(caller.console_principal_type(), &auth.principal_id)?,
        uid("Grdr::Console::Action", "support.approve")?,
        uid("Grdr::Console::Organisation", &auth.tenant_id)?,
        context,
        None,
    )
    .map_err(|_| unavailable())?;
    match Authorizer::new()
        .is_authorized(&request, policy, &Entities::empty())
        .decision()
    {
        Decision::Allow => Ok(()),
        Decision::Deny => Err(denied(
            "Only an organisation owner, signed in to the Console and confirmed with a passkey in the last five minutes, approves operator support access.",
            "Ask an owner to sign in to the Console, confirm with their passkey and approve it.",
        )),
    }
}

fn uid(ty: &str, id: &str) -> Result<EntityUid, ApiError> {
    let ty = ty.parse::<EntityTypeName>().map_err(|_| unavailable())?;
    Ok(EntityUid::from_type_name_and_id(ty, EntityId::new(id)))
}

fn unavailable() -> ApiError {
    ApiError::from_coded(CodedError::new(
        CODE_STORE_IO,
        "The support access policy could not be evaluated.",
        "Restore the support base policies in contracts/cedar and restart the server.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthPlane, ConfirmAssertion};
    use crate::store::support_access::{Approval, GrantKind, GrantLifecycle};

    fn auth(id: &str, scopes: &[&str]) -> AuthContext {
        AuthContext {
            principal_id: id.into(),
            tenant_id: crate::bff::OPERATOR_TENANT.into(),
            plane: AuthPlane::Operator,
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            confirmation: ConfirmAssertion::None,
        }
    }

    fn grant(kind: GrantKind, org: &str, active: bool) -> SupportGrantRecord {
        let now = Timestamp::now();
        SupportGrantRecord {
            id: "sgr_1".into(),
            org_id: org.into(),
            kind,
            ticket_ref: "SUP-1".into(),
            reason: "r".into(),
            requested_by: "opr_alice".into(),
            requested_at: now,
            duration_hours: 4,
            lifecycle: if active {
                GrantLifecycle::Active(Approval {
                    by: "opr_bob".into(),
                    at: now,
                    expires_at: now
                        .checked_add(jiff::SignedDuration::from_hours(1))
                        .unwrap(),
                })
            } else {
                GrantLifecycle::Pending {
                    until: now
                        .checked_add(jiff::SignedDuration::from_hours(1))
                        .unwrap(),
                }
            },
            reads: Default::default(),
        }
    }

    const PERSON: Caller = Caller {
        kind: CallerKind::Person,
        factor: SecondFactor::Passkey { age_s: 30 },
    };

    #[test]
    fn reads_need_an_active_grant_for_that_organisation_held_by_the_caller() {
        let now = Timestamp::now();
        let alice = auth("opr_alice", &["operator:support"]);
        let read = |who: &AuthContext, g: &SupportGrantRecord| {
            authorize(
                who,
                PERSON,
                SupportAction::Read,
                "org-default",
                Some(g),
                true,
                now,
            )
        };
        assert!(read(&alice, &grant(GrantKind::Support, "org-default", true)).is_ok());
        assert!(read(&alice, &grant(GrantKind::Support, "org-default", false)).is_err());
        assert!(read(&alice, &grant(GrantKind::Support, "org-other", true)).is_err());
        assert!(
            read(
                &auth("opr_Alice", &[]),
                &grant(GrantKind::Support, "org-default", true)
            )
            .is_err()
        );
    }

    #[test]
    fn break_glass_needs_a_distinct_person_with_a_fresh_passkey() {
        let now = Timestamp::now();
        let pending = grant(GrantKind::BreakGlass, "org-default", false);
        let approve = |who: &AuthContext, caller: Caller| {
            authorize(
                who,
                caller,
                SupportAction::ApproveBreakGlass,
                "org-default",
                Some(&pending),
                true,
                now,
            )
        };
        let bob = auth("opr_bob", &["operator:break_glass"]);
        assert!(approve(&bob, PERSON).is_ok());
        assert!(
            approve(&auth("OPR_ALICE", &[]), PERSON).is_err(),
            "requester, any case"
        );
        assert!(approve(&auth(BOOTSTRAP_PRINCIPAL_ID, &[]), PERSON).is_err());
        let stale = Caller {
            factor: SecondFactor::Passkey { age_s: 301 },
            ..PERSON
        };
        assert!(approve(&bob, stale).is_err());
        let token = Caller {
            kind: CallerKind::Service,
            factor: SecondFactor::ApprovalKey,
        };
        assert!(
            approve(&bob, token).is_err(),
            "a service token never opens break-glass"
        );
        let unproved = Caller {
            factor: SecondFactor::None,
            ..PERSON
        };
        assert!(approve(&bob, unproved).is_err());
    }

    #[test]
    fn only_an_owner_person_with_a_fresh_passkey_approves_for_the_organisation() {
        let console = |id: &str, scopes: &[&str]| AuthContext {
            principal_id: id.into(),
            tenant_id: "org-default".into(),
            plane: AuthPlane::Console,
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            confirmation: ConfirmAssertion::StepUpVerified,
        };
        let owner = console("acc_owner", &["*"]);
        assert!(authorize_owner_approval(&owner, PERSON).is_ok());
        assert!(
            authorize_owner_approval(&console("acc_admin", &["support:approve"]), PERSON).is_err(),
            "the approve scope alone is not the owner role"
        );
        let service = Caller {
            kind: CallerKind::Service,
            factor: SecondFactor::ApprovalKey,
        };
        assert!(
            authorize_owner_approval(&owner, service).is_err(),
            "a bearer token never approves, signed or not"
        );
        for factor in [SecondFactor::Passkey { age_s: 301 }, SecondFactor::None] {
            assert!(authorize_owner_approval(&owner, Caller { factor, ..PERSON }).is_err());
        }
    }

    #[test]
    fn break_glass_can_be_ended_by_its_approver_or_on_call() {
        let now = Timestamp::now();
        let open = grant(GrantKind::BreakGlass, "org-default", true);
        let end = |who: &AuthContext| {
            authorize(
                who,
                PERSON,
                SupportAction::End,
                "org-default",
                Some(&open),
                true,
                now,
            )
        };
        assert!(end(&auth("opr_alice", &["operator:support"])).is_ok());
        assert!(end(&auth("opr_bob", &["operator:support"])).is_ok());
        assert!(end(&auth("opr_carol", &["operator:break_glass"])).is_ok());
        assert!(end(&auth("opr_carol", &["operator:support"])).is_err());
        let support = grant(GrantKind::Support, "org-default", true);
        assert!(
            authorize(
                &auth("opr_carol", &["operator:break_glass"]),
                PERSON,
                SupportAction::End,
                "org-default",
                Some(&support),
                true,
                now
            )
            .is_err()
        );
    }

    #[test]
    fn turning_break_glass_off_forbids_break_glass_reads_and_approvals_in_cedar() {
        let now = Timestamp::now();
        let alice = auth("opr_alice", &["operator:support"]);
        let bob = auth("opr_bob", &["operator:break_glass"]);
        let open_glass = grant(GrantKind::BreakGlass, "org-default", true);
        let pending_glass = grant(GrantKind::BreakGlass, "org-default", false);
        let open_support = grant(GrantKind::Support, "org-default", true);

        assert!(
            authorize(
                &alice,
                PERSON,
                SupportAction::Read,
                "org-default",
                Some(&open_glass),
                false,
                now,
            )
            .is_err()
        );
        assert!(
            authorize(
                &bob,
                PERSON,
                SupportAction::ApproveBreakGlass,
                "org-default",
                Some(&pending_glass),
                false,
                now,
            )
            .is_err()
        );
        assert!(
            authorize(
                &alice,
                PERSON,
                SupportAction::Read,
                "org-default",
                Some(&open_support),
                false,
                now,
            )
            .is_ok()
        );
        assert!(
            authorize(
                &alice,
                PERSON,
                SupportAction::End,
                "org-default",
                Some(&open_glass),
                false,
                now,
            )
            .is_ok()
        );
    }
}
