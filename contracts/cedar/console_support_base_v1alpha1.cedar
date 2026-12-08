// Base policy for an organisation's decisions on operator support access (design/21 sections 7
// and 8; D-55). Embedded in every release and evaluated on every approval, whatever route it
// came in by. A forbid here cannot be overridden by any permit.

// The organisation owner, signed in as a person, approves support access and allows operator
// break-glass. Service accounts and agent sessions never do (invariant 7).
permit(
  principal is Grdr::Console::Account,
  action == Grdr::Console::Action::"support.approve",
  resource is Grdr::Console::Organisation
)
when { principal in Grdr::Console::Role::"owner" };

// Only with a passkey proved in the last five minutes.
forbid(
  principal,
  action == Grdr::Console::Action::"support.approve",
  resource
)
unless { context.person_proof_age_s >= 0 && context.person_proof_age_s <= 300 };
