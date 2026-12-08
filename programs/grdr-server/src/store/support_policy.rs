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

use crate::access::{RoleSource, held_permissions};
use crate::auth::{AuthContext, PrincipalKind};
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

/// The organisation and optional support grant targeted by an operator action.
#[derive(Clone, Copy)]
pub(crate) struct SupportTarget<'a> {
    pub org_id: &'a str,
    pub grant: Option<&'a SupportGrantRecord>,
    pub break_glass_allowed: bool,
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

    fn console_principal_type(self, auth_kind: PrincipalKind) -> &'static str {
        match (self.kind, auth_kind) {
            (CallerKind::Person, PrincipalKind::Person) => "Grdr::Console::Account",
            (_, PrincipalKind::AgentSession) => "Grdr::Console::AgentSession",
            _ => "Grdr::Console::ServiceAccount",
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

/// Decides one support action for `target`.
pub(crate) fn authorize(
    roles: &dyn RoleSource,
    auth: &AuthContext,
    caller: Caller,
    action: SupportAction,
    target: SupportTarget<'_>,
    now: Timestamp,
) -> Result<(), ApiError> {
    let policy = POLICY.as_ref().ok_or_else(unavailable)?;
    let (second_factor, proof_age) = caller.factor();
    let target_org = target.org_id;
    let grant = target.grant;
    let grant_org = grant.map_or(target_org, |g| g.org_id.as_str());
    let permissions: Vec<_> = held_permissions(roles, auth).into_iter().collect();
    let context = Context::from_json_value(
        json!({
            "person_proof_age_s": proof_age,
            "second_factor": second_factor,
            "bootstrap": auth.principal_id.eq_ignore_ascii_case(BOOTSTRAP_PRINCIPAL_ID),
            "caller": auth.principal_id,
            "grant_kind": grant.map_or("", |g| g.kind.as_str()),
            "grant_org": grant_org,
            "grant_active": grant.is_some_and(|g| g.live_approval(now).is_some()),
            "grant_holder": grant.map_or("", |g| g.requested_by.as_str()),
            "grant_approver": grant.and_then(SupportGrantRecord::approver).unwrap_or_default(),
            "break_glass_allowed": target.break_glass_allowed,
            "target_org": target_org,
            "requester": grant.map_or(String::new(), |g| g.requested_by.to_ascii_lowercase()),
            "approver": auth.principal_id.to_ascii_lowercase(),
        }),
        None,
    )
    .map_err(|_| unavailable())?;
    let role_uid = json!({ "type": "Grdr::Operator::Role", "id": "caller-effective" });
    let perm_uids: Vec<_> = permissions
        .iter()
        .map(|p| json!({ "type": "Grdr::Operator::Permission", "id": p }))
        .collect();
    let mut entity_list: Vec<_> = perm_uids
        .iter()
        .map(|uid| json!({ "uid": uid, "attrs": {}, "parents": [] }))
        .collect();
    entity_list.push(json!({ "uid": role_uid, "attrs": {}, "parents": perm_uids }));
    entity_list.push(json!({
        "uid": { "type": caller.principal_type(), "id": auth.principal_id },
        "attrs": { "subject": auth.principal_id },
        "parents": [role_uid],
    }));
    entity_list.push(json!({
        "uid": { "type": "Grdr::Operator::Organisation", "id": grant_org },
        "attrs": {},
        "parents": [],
    }));
    let entities =
        Entities::from_json_value(json!(entity_list), None).map_err(|_| unavailable())?;
    let request = Request::new(
        uid(caller.principal_type(), &auth.principal_id)?,
        uid("Grdr::Operator::Action", action.as_str())?,
        uid("Grdr::Operator::Organisation", grant_org)?,
        context,
        None,
    )
    .map_err(|_| unavailable())?;
    match Authorizer::new()
        .is_authorized(&request, policy, &entities)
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

/// Decides whether the caller may approve support access to, or allow operator break-glass for,
/// their own organisation.
pub(crate) fn authorize_owner_approval(auth: &AuthContext, caller: Caller) -> Result<(), ApiError> {
    let policy = CONSOLE_POLICY.as_ref().ok_or_else(unavailable)?;
    let principal_type = caller.console_principal_type(auth.kind);
    let context = Context::from_json_value(
        json!({
            "person_proof_age_s": caller.factor().1,
        }),
        None,
    )
    .map_err(|_| unavailable())?;
    let role_uids: Vec<_> = auth
        .roles
        .iter()
        .map(|role| json!({ "type": "Grdr::Console::Role", "id": role }))
        .collect();
    let mut entity_list: Vec<_> = role_uids
        .iter()
        .map(|uid| json!({ "uid": uid, "attrs": {}, "parents": [] }))
        .collect();
    entity_list.push(json!({
        "uid": { "type": principal_type, "id": auth.principal_id },
        "attrs": { "subject": auth.principal_id },
        "parents": role_uids,
    }));
    entity_list.push(json!({
        "uid": { "type": "Grdr::Console::Organisation", "id": auth.tenant_id },
        "attrs": {},
        "parents": [],
    }));
    let entities =
        Entities::from_json_value(json!(entity_list), None).map_err(|_| unavailable())?;
    let request = Request::new(
        uid(principal_type, &auth.principal_id)?,
        uid(
            "Grdr::Console::Action",
            crate::access::perm::SUPPORT_APPROVE,
        )?,
        uid("Grdr::Console::Organisation", &auth.tenant_id)?,
        context,
        None,
    )
    .map_err(|_| unavailable())?;
    match Authorizer::new()
        .is_authorized(&request, policy, &entities)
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
    use crate::store::{AppState, StorageBackend};

    fn auth(id: &str, roles: &[&str]) -> AuthContext {
        AuthContext {
            principal_id: id.into(),
            tenant_id: crate::bff::OPERATOR_TENANT.into(),
            plane: AuthPlane::Operator,
            kind: PrincipalKind::Person,
            roles: roles.iter().map(|r| (*r).to_owned()).collect(),
            token_scopes: None,
            sponsor: None,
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
        let app = AppState::init(StorageBackend::Memory, false).unwrap();
        let now = Timestamp::now();
        let alice = auth("opr_alice", &["support-staff"]);
        let read = |who: &AuthContext, g: &SupportGrantRecord| {
            authorize(
                &app,
                who,
                PERSON,
                SupportAction::Read,
                SupportTarget {
                    org_id: "org-default",
                    grant: Some(g),
                    break_glass_allowed: true,
                },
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
        let app = AppState::init(StorageBackend::Memory, false).unwrap();
        let now = Timestamp::now();
        let pending = grant(GrantKind::BreakGlass, "org-default", false);
        let approve = |who: &AuthContext, caller: Caller| {
            authorize(
                &app,
                who,
                caller,
                SupportAction::ApproveBreakGlass,
                SupportTarget {
                    org_id: "org-default",
                    grant: Some(&pending),
                    break_glass_allowed: true,
                },
                now,
            )
        };
        let bob = auth("opr_bob", &["security-oncall"]);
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
        let console = |id: &str, roles: &[&str]| AuthContext {
            principal_id: id.into(),
            tenant_id: "org-default".into(),
            plane: AuthPlane::Console,
            kind: PrincipalKind::Person,
            roles: roles.iter().map(|r| (*r).to_owned()).collect(),
            token_scopes: None,
            sponsor: None,
            confirmation: ConfirmAssertion::StepUpVerified,
        };
        let owner = console("acc_owner", &["owner"]);
        assert!(authorize_owner_approval(&owner, PERSON).is_ok());
        assert!(
            authorize_owner_approval(&console("acc_admin", &["policy-approver"]), PERSON).is_err(),
            "non-owner role does not approve"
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
        let app = AppState::init(StorageBackend::Memory, false).unwrap();
        let now = Timestamp::now();
        let open = grant(GrantKind::BreakGlass, "org-default", true);
        let end = |who: &AuthContext| {
            authorize(
                &app,
                who,
                PERSON,
                SupportAction::End,
                SupportTarget {
                    org_id: "org-default",
                    grant: Some(&open),
                    break_glass_allowed: true,
                },
                now,
            )
        };
        assert!(end(&auth("opr_alice", &["support-staff"])).is_ok());
        assert!(end(&auth("opr_bob", &["support-staff"])).is_ok());
        assert!(end(&auth("opr_carol", &["security-oncall"])).is_ok());
        assert!(end(&auth("opr_carol", &["support-staff"])).is_err());
        let support = grant(GrantKind::Support, "org-default", true);
        assert!(
            authorize(
                &app,
                &auth("opr_carol", &["security-oncall"]),
                PERSON,
                SupportAction::End,
                SupportTarget {
                    org_id: "org-default",
                    grant: Some(&support),
                    break_glass_allowed: true,
                },
                now
            )
            .is_err()
        );
    }

    #[test]
    fn turning_break_glass_off_forbids_break_glass_reads_and_approvals_in_cedar() {
        let app = AppState::init(StorageBackend::Memory, false).unwrap();
        let now = Timestamp::now();
        let alice = auth("opr_alice", &["support-staff"]);
        let bob = auth("opr_bob", &["security-oncall"]);
        let open_glass = grant(GrantKind::BreakGlass, "org-default", true);
        let pending_glass = grant(GrantKind::BreakGlass, "org-default", false);
        let open_support = grant(GrantKind::Support, "org-default", true);

        assert!(
            authorize(
                &app,
                &alice,
                PERSON,
                SupportAction::Read,
                SupportTarget {
                    org_id: "org-default",
                    grant: Some(&open_glass),
                    break_glass_allowed: false,
                },
                now,
            )
            .is_err()
        );
        assert!(
            authorize(
                &app,
                &bob,
                PERSON,
                SupportAction::ApproveBreakGlass,
                SupportTarget {
                    org_id: "org-default",
                    grant: Some(&pending_glass),
                    break_glass_allowed: false,
                },
                now,
            )
            .is_err()
        );
        assert!(
            authorize(
                &app,
                &alice,
                PERSON,
                SupportAction::Read,
                SupportTarget {
                    org_id: "org-default",
                    grant: Some(&open_support),
                    break_glass_allowed: false,
                },
                now,
            )
            .is_ok()
        );
        assert!(
            authorize(
                &app,
                &alice,
                PERSON,
                SupportAction::End,
                SupportTarget {
                    org_id: "org-default",
                    grant: Some(&open_glass),
                    break_glass_allowed: false,
                },
                now,
            )
            .is_ok()
        );
    }
}
