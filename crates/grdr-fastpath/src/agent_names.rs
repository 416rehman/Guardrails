// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Agent names a rule may scope to, read from the catalogue agent entries, so a rule naming an
//! alias (`gemini`) or a display name (`Gemini CLI`) matches the canonical id (`gemini-cli`) a
//! sensor reports, and the reverse.

use crate::catalogue_generated::AGENT_NAMES;

/// The catalogue id `name` stands for: an id, an alias or a display name, compared without case.
#[must_use]
pub fn canonical_agent_id(name: &str) -> Option<&'static str> {
    let needle = name.trim();
    if needle.is_empty() {
        return None;
    }
    AGENT_NAMES
        .iter()
        .find(|(id, name, aliases)| {
            id.eq_ignore_ascii_case(needle)
                || name.eq_ignore_ascii_case(needle)
                || aliases.iter().any(|a| a.eq_ignore_ascii_case(needle))
        })
        .map(|(id, _, _)| *id)
}

/// The display name of the catalogue agent whose id is `id`, compared without case.
#[must_use]
pub fn agent_display_name(id: &str) -> Option<&'static str> {
    let needle = id.trim();
    AGENT_NAMES
        .iter()
        .find(|(agent_id, _, _)| agent_id.eq_ignore_ascii_case(needle))
        .map(|(_, name, _)| *name)
}

/// Whether a rule's agent name covers the agent that acted: the same name, or two names of one
/// catalogue agent. A name outside the catalogue matches only itself.
#[must_use]
pub fn agent_matches(rule_agent: &str, actual: &str) -> bool {
    let (rule_agent, actual) = (rule_agent.trim(), actual.trim());
    rule_agent.eq_ignore_ascii_case(actual)
        || canonical_agent_id(rule_agent).is_some_and(|id| canonical_agent_id(actual) == Some(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_ids_and_display_names_name_one_agent() {
        assert_eq!(canonical_agent_id("Gemini"), Some("gemini-cli"));
        assert_eq!(canonical_agent_id(" Claude Code "), Some("claude-code"));
        assert!(agent_matches("gemini", "gemini-cli"));
        assert!(agent_matches("copilot-cli", "github-copilot"));
        assert!(agent_matches("claude-code", "claude"));
        assert!(!agent_matches("gemini", "claude-code"));
        assert_eq!(agent_display_name("Claude-Code"), Some("Claude Code"));
        assert_eq!(agent_display_name("claude"), None);
        assert_eq!(agent_display_name("custom-bot"), None);
        assert!(agent_matches("custom-bot", "CUSTOM-BOT"));
        assert!(!agent_matches("custom-bot", "other-bot"));
    }
}
