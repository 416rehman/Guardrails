// Base policy for operator support access (design/21 sections 7, 8 and 17; D-55, D-70).
// Embedded in every release and evaluated on every support access request, whatever route it
// came in by. A forbid here cannot be overridden by any permit.

// Support staff ask for, use and end support access to an organisation.
permit(
  principal,
  action in [
    Grdr::Operator::Action::"support.request",
    Grdr::Operator::Action::"support.read",
    Grdr::Operator::Action::"support.end"
  ],
  resource is Grdr::Operator::Organisation
);

// A grant is held by a person signed in to the Operator Plane: a service token never asks for
// one or reads under one, so the break-glass requester is always one of the two people that
// invariant 6 counts.
forbid(
  principal,
  action in [
    Grdr::Operator::Action::"support.request",
    Grdr::Operator::Action::"support.read"
  ],
  resource
)
unless { principal is Grdr::Operator::OperatorUser };

// A person signed in to the Operator Plane opens break-glass; a service token never does.
permit(
  principal is Grdr::Operator::OperatorUser,
  action == Grdr::Operator::Action::"support.break_glass.approve",
  resource is Grdr::Operator::Organisation
);

// Invariant 5: no operator access to organisation records without an active support grant for
// that organisation, held by the caller, and break-glass reads end when break-glass is off.
forbid(
  principal,
  action == Grdr::Operator::Action::"support.read",
  resource
)
unless {
  context.grant_active &&
  context.grant_org == context.target_org &&
  context.grant_holder == context.caller &&
  (context.grant_kind != "break_glass" || context.break_glass_allowed)
};

// Break-glass cannot open when the organisation has turned it off.
forbid(
  principal,
  action == Grdr::Operator::Action::"support.break_glass.approve",
  resource
)
unless { context.break_glass_allowed };

// Invariant 6: break-glass needs two distinct approvers.
forbid(
  principal,
  action == Grdr::Operator::Action::"support.break_glass.approve",
  resource
)
when { context.requester == context.approver };

// Approvals need a passkey proved in the last five minutes; a TOTP account approves nothing.
forbid(
  principal,
  action == Grdr::Operator::Action::"support.break_glass.approve",
  resource
)
unless {
  context.second_factor == "passkey" &&
  context.person_proof_age_s >= 0 &&
  context.person_proof_age_s <= 300
};

forbid(
  principal,
  action == Grdr::Operator::Action::"support.break_glass.approve",
  resource
)
when { context.second_factor == "totp" };

// The account the one-time bootstrap token created never counts as a break-glass approver.
forbid(
  principal,
  action == Grdr::Operator::Action::"support.break_glass.approve",
  resource
)
when { context.bootstrap };

// A grant is ended by its holder; break-glass may also be ended by its approver or by security
// on-call.
forbid(
  principal,
  action == Grdr::Operator::Action::"support.end",
  resource
)
unless {
  context.grant_holder == context.caller ||
  (context.grant_kind == "break_glass" &&
    (context.grant_approver == context.caller ||
     context.token_scopes.contains("operator:break_glass") ||
     context.token_scopes.contains("operator:*")))
};
