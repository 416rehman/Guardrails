# Server event feed

Configured destinations receive the Findings, Ask escalations, decisions, and audit records they subscribe to. Each destination keeps its own position in the feed and resumes after a restart. A new destination starts with new records. When a destination falls behind its configured backlog limit, Guardrails raises a coverage-gap Finding.

Decisions, Findings and audit records reach a destination as OCSF events, written by the same mapping as the console's OCSF download, so a record is the same event whichever way an analyst gets it. Decisions carry the action's actor, with the person shown as the organisation's identity mode allows, and agent-written text leaves redacted under the organisation's capture level. Approvals have no OCSF class and leave in the native form, redacted the same way.
