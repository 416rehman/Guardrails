// Base policy set of the Operator realm (Cedar `Grdr::Operator`), shipped with every release beside
// `console.cedar`. `grdr-schema` adds one permit per Operator catalogue permission: a principal may
// take an action when one of its roles grants that permission. `@reason`, `@message` and `@fix`
// are what a refused caller is told.
//
// Design/21 section 7 invariants 3 (no `session.content.read` for the platform operator) and 5 (no
// operator access to organisation resources without a support grant) hold by construction: no
// Operator catalogue permission or role names a tenant content, organisation or re-identification
// entity (`Organisation` in `Grdr::Operator` is bound only to the `support.*` actions decided by
// `operator_support_base_v1alpha1.cedar`), and a Console permission is never decided for an
// Operator principal.

// Applying or rolling back a configuration revision from an Operator browser session needs a
// person's passkey proof from the last five minutes (design/21 section 17); the session's request
// names the `revision` resource. An Operator API token caller is decided on the setting
// collection, and applying a revision that widens a setting needs its request-bound step-up proof.
@id("forbid-revision-without-recent-passkey")
@reason("PASSKEY_STEP_UP_REQUIRED")
@message("Applying or rolling back a configuration revision from the Operator console needs a passkey confirmation from the last five minutes.")
@fix("Confirm with your passkey, then try again.")
forbid (
  principal,
  action == Grdr::Operator::Action::"setting.write",
  resource == Grdr::Operator::DeploymentSetting::"revision"
)
unless {
  principal is Grdr::Operator::OperatorUser &&
  context.person_proof_age_s >= 0 &&
  context.person_proof_age_s <= 300
};
