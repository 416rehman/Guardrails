// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Re-exports canonical artifact identity helpers from `grdr-model` (`docs/design/04`).

pub(crate) use grdr_model::{artifact_id, kind_tag};

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::{ArtifactKind, ArtifactScope};

    #[test]
    fn id_is_26_characters_and_ignores_content() {
        let id = artifact_id(
            ArtifactKind::Skill,
            ArtifactScope::User,
            ".claude/skills",
            "x",
        );
        assert!(id.starts_with("skl_"));
        assert_eq!(id.len(), "skl_".len() + 26);
        assert_eq!(
            id,
            artifact_id(
                ArtifactKind::Skill,
                ArtifactScope::User,
                ".claude/skills",
                "x"
            )
        );
        assert_ne!(
            id,
            artifact_id(
                ArtifactKind::Skill,
                ArtifactScope::Workspace,
                ".claude/skills",
                "x"
            )
        );
        assert_ne!(
            id,
            artifact_id(
                ArtifactKind::Skill,
                ArtifactScope::User,
                ".codex/skills",
                "x"
            )
        );
    }

    #[test]
    fn only_skills_and_plugins_get_their_own_prefix() {
        for (kind, prefix) in [
            (ArtifactKind::Plugin, "plg_"),
            (ArtifactKind::Rule, "art_"),
            (ArtifactKind::Command, "art_"),
            (ArtifactKind::Subagent, "art_"),
            (ArtifactKind::Other, "art_"),
        ] {
            assert!(artifact_id(kind, ArtifactScope::User, "r", "i").starts_with(prefix));
        }
    }
}
