// Base policy set of the Console (Cedar `Grdr::Console`), shipped with every release and applied to
// built-in and custom roles alike. `grdr-schema` adds one permit per catalogue permission:
// a principal may take an action when one of its roles grants that permission. These forbids hold
// the D-55 invariants whatever a role grants. `@reason`, `@message` and `@fix`
// are what a refused caller is told.

// An author never approves their own policy change.
@id("forbid-author-approves-own-change")
@reason("PROPOSER_SELF_APPROVAL_FORBIDDEN")
@message("You proposed this policy change, so you cannot approve it.")
@fix("Ask another policy approver to decide it.")
forbid (
  principal,
  action == Grdr::Console::Action::"policy.change.approve",
  resource is Grdr::Console::PolicyChange
)
when { resource has author && resource.author == principal.subject };

// A person holds policy write or response execution, never both at once. One account
// may be eligible for both roles but works under one of them.
@id("forbid-policy-and-response-together")
@reason("SEPARATION_OF_DUTIES")
@message("Your roles grant both policy writing and response, which one person may not use together.")
@fix("Ask an owner to leave you only the policy role or only the response role.")
forbid (
  principal is Grdr::Console::User,
  action in [
    Grdr::Console::Action::"policy.draft.write",
    Grdr::Console::Action::"policy.change.approve",
    Grdr::Console::Action::"response.execute",
    Grdr::Console::Action::"response.execute.wide"
  ],
  resource
)
when {
  principal in Grdr::Console::Permission::"policy.draft.write" &&
  principal in Grdr::Console::Permission::"response.execute"
};

// An agent session proposes; it never changes state itself.
@id("forbid-agent-session-writes")
@reason("AGENT_SESSION_PROPOSE_ONLY")
@message("Agent sessions may read and propose but never change anything themselves.")
@fix("Propose the change and let a person approve it.")
forbid (
  principal is Grdr::Console::AgentSession,
  action in Grdr::Console::Action::"write",
  resource
);
