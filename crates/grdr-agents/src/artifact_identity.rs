// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Stable artifact ids over where an item is installed, never over what it contains
//! (`docs/design/04` section 3, `docs/design/05` section 6).

use grdr_crypto::domain_sha256_digest;
use grdr_model::{ArtifactKind, ArtifactScope};

const IDENTITY_DOMAIN: &str = "grdr.artifact.identity";
const ID_DIGEST_BYTES: usize = 16;
const BASE32_ALPHABET: &str = "abcdefghijklmnopqrstuvwxyz234567";
const BASE32_BITS: usize = 5;
const BASE32_GROUP_BYTES: usize = 5;

/// `skl_`, `plg_` or `art_` followed by 26 base32 characters (128 bits).
///
/// The id covers the install scope, the route template that led to the item and the item's path
/// below that route, so it is the same on every device and survives edits; `content_digest`
/// tells the versions apart. A route shared by several agents has one id.
pub(crate) fn artifact_id(
    kind: ArtifactKind,
    scope: ArtifactScope,
    route: &str,
    item: &str,
) -> String {
    let payload = [kind_tag(kind), scope_tag(scope), route, item].join("\0");
    let digest = domain_sha256_digest(IDENTITY_DOMAIN, payload.as_bytes());
    let head: Vec<u8> = digest.iter().copied().take(ID_DIGEST_BYTES).collect();
    format!("{}_{}", id_prefix(kind), encode_base32(&head))
}

pub(crate) fn kind_tag(kind: ArtifactKind) -> &'static str {
    match kind {
        ArtifactKind::Skill => "skl",
        ArtifactKind::Rule => "rul",
        ArtifactKind::Plugin => "plg",
        ArtifactKind::Command => "cmd",
        ArtifactKind::Subagent => "sub",
        ArtifactKind::Other => "oth",
    }
}

fn scope_tag(scope: ArtifactScope) -> &'static str {
    match scope {
        ArtifactScope::User => "usr",
        ArtifactScope::Workspace => "ws",
        ArtifactScope::Managed => "mng",
    }
}

fn id_prefix(kind: ArtifactKind) -> &'static str {
    match kind {
        ArtifactKind::Skill => "skl",
        ArtifactKind::Plugin => "plg",
        ArtifactKind::Rule
        | ArtifactKind::Command
        | ArtifactKind::Subagent
        | ArtifactKind::Other => "art",
    }
}

fn encode_base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    for group in bytes.chunks(BASE32_GROUP_BYTES) {
        let bits = group.len().saturating_mul(8);
        let chars = bits.div_ceil(BASE32_BITS);
        let pad = chars.saturating_mul(BASE32_BITS).saturating_sub(bits);
        let value = group.iter().fold(0u64, |acc, byte| {
            acc.saturating_mul(256).saturating_add(u64::from(*byte))
        });
        let mut rest = value.saturating_mul(2u64.saturating_pow(u32::try_from(pad).unwrap_or(0)));
        let mut digits = Vec::with_capacity(chars);
        for _ in 0..chars {
            let index = usize::try_from(rest % 32).unwrap_or(0);
            digits.extend(
                BASE32_ALPHABET
                    .as_bytes()
                    .get(index)
                    .map(|b| char::from(*b)),
            );
            rest /= 32;
        }
        out.extend(digits.iter().rev());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_rfc4648_lowercase_without_padding() {
        assert_eq!(encode_base32(b"foobar"), "mzxw6ytboi");
        assert_eq!(encode_base32(b"fooba"), "mzxw6ytb");
        assert_eq!(encode_base32(b"f"), "my");
    }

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
