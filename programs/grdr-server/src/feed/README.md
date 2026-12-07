# Server event feed

Configured destinations receive the Findings, Ask escalations, decisions, and audit records they subscribe to. Each destination keeps its own position in the feed and resumes after a restart. A new destination starts with new records. When a destination falls behind its configured backlog limit, Guardrails raises a coverage-gap Finding.
