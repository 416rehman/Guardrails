// Base policy set of the Console (Cedar `Grdr::Console`), shipped with every release and applied to
// built-in and custom roles alike. `grdr-schema` adds one permit per catalogue permission:
// a principal may take an action when one of its roles grants that permission. These forbids hold
// the D-55 invariants whatever a role grants. `@reason`, `@message` and `@fix`
// are what a refused caller is told.

// An author never approves their own policy change, nor does the person an authoring agent session
// acts for.
@id("forbid-author-approves-own-change")
@requires_record("true")
@reason("PROPOSER_SELF_APPROVAL_FORBIDDEN")
@message("You proposed this policy change, so you cannot approve it.")
@fix("Ask another policy approver to decide it.")
forbid (
  principal,
  action == Grdr::Console::Action::"policy.change.approve",
  resource is Grdr::Console::PolicyChange
)
when {
  (resource has author && resource.author == principal.subject) ||
  (resource has author_sponsor && resource.author_sponsor == principal.subject)
};

// No person or service account holds policy write together with response execution or finding
// suppression. One account may be eligible for both roles but works under one of them. Agent
// sessions never write at all. The deployment's own Console token stands for the whole deployment
// and is the one exception.
@id("forbid-policy-and-response-together")
@reason("SEPARATION_OF_DUTIES")
@message("Your roles grant both policy writing and response or finding updates, which one principal may not use together.")
@fix("Ask an owner to leave you only the policy role or only the response role.")
forbid (
  principal,
  action in [
    Grdr::Console::Action::"policy.draft.write",
    Grdr::Console::Action::"policy.change.approve",
    Grdr::Console::Action::"response.execute",
    Grdr::Console::Action::"response.execute.wide",
    Grdr::Console::Action::"finding.update"
  ],
  resource
)
unless { principal has deployment_credential && principal.deployment_credential }
when {
  principal in Grdr::Console::Permission::"policy.draft.write" &&
  (principal in Grdr::Console::Permission::"response.execute" ||
   principal in Grdr::Console::Permission::"response.execute.wide" ||
   principal in Grdr::Console::Permission::"finding.update")
};

// Whoever asked for an Exception or a re-identification never approves it, nor does the person a
// requesting agent session acts for.
@id("forbid-requester-approves-own-request")
@requires_record("true")
@reason("REQUESTER_SELF_APPROVAL_FORBIDDEN")
@message("You asked for this, so you cannot approve it.")
@fix("Ask another approver to decide it.")
forbid (
  principal,
  action in [
    Grdr::Console::Action::"exception.approve",
    Grdr::Console::Action::"reidentify.approve"
  ],
  resource
)
when {
  (resource has requester && resource.requester == principal.subject) ||
  (resource has requester_sponsor && resource.requester_sponsor == principal.subject)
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

// An agent session is bound to metadata: it never asks to see who is behind a pseudonym.
@id("forbid-agent-session-reidentification")
@reason("AGENT_SESSION_METADATA_ONLY")
@message("Agent sessions may not ask to re-identify a person.")
@fix("Ask an investigator to request the re-identification.")
forbid (
  principal is Grdr::Console::AgentSession,
  action == Grdr::Console::Action::"reidentify.request",
  resource
);

// A contributor submits or withdraws only their own pending policy change, never someone else's.
@id("forbid-contributor-mutates-others-change")
@reason("POLICY_CHANGE_NOT_OWNED")
@message("You can only submit or withdraw your own pending policy changes.")
@fix("Ask the change author or a policy writer to act on this change.")
forbid (
  principal,
  action == Grdr::Console::Action::"policy.change.propose",
  resource is Grdr::Console::PolicyChange
)
unless {
  (resource has author && resource.author == principal.subject) ||
  (resource has author_sponsor && resource.author_sponsor == principal.subject)
}
when {
  resource has author
};
