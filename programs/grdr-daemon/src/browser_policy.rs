// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The organisation policy summary a browser extension learns in its `hello` reply: the policy
//! revision, a digest of everything that shaped it, and whether a degraded extension must fail
//! closed (`docs/design/17` section 4).

use grdr_crypto::sha256_hex;
use grdr_model::{Mode, PolicyPack};

pub(crate) struct BrowserPolicySummary {
    pub(crate) revision: String,
    pub(crate) digest: String,
}

/// An enabled rule named by the declaration whose Mode asks or blocks makes a degraded extension
/// fail closed; with no such rule the extension keeps its own default.
pub(crate) fn fail_closed_on_degraded(packs: &[PolicyPack], rule_ids: &[String]) -> bool {
    packs.iter().flat_map(|pack| &pack.rules).any(|rule| {
        rule.enabled && matches!(rule.mode, Mode::Block | Mode::Ask) && rule_ids.contains(&rule.id)
    })
}

pub(crate) fn summarise(
    packs: &[PolicyPack],
    epoch: u64,
    floor_digest: &str,
    fail_closed: bool,
) -> BrowserPolicySummary {
    let mut tags: Vec<String> = packs
        .iter()
        .map(|pack| format!("{}@{}", pack.id, pack.version))
        .collect();
    tags.sort();
    let revision = if tags.is_empty() {
        format!("epoch-{epoch}")
    } else {
        format!("epoch-{epoch}:{}", tags.join(","))
    };

    let mut signatures: Vec<String> = packs
        .iter()
        .map(|pack| {
            format!(
                "{}:{}:{}:{}",
                pack.id,
                pack.version,
                pack.key_id.as_deref().unwrap_or_default(),
                pack.signature.as_deref().unwrap_or_default()
            )
        })
        .collect();
    signatures.sort();
    let material = [
        revision.clone(),
        floor_digest.to_owned(),
        format!("fail_closed={fail_closed}"),
    ]
    .into_iter()
    .chain(signatures)
    .collect::<Vec<_>>()
    .join("|");
    BrowserPolicySummary {
        revision,
        digest: format!("sha256:{}", sha256_hex(material.as_bytes())),
    }
}

#[cfg(test)]
mod tests {
    use grdr_model::{ApprovalGrade, PolicyRule, RuleMatch};

    use super::*;

    fn pack(rule_id: &str, mode: Mode, enabled: bool) -> PolicyPack {
        PolicyPack {
            id: "pack-org".into(),
            name: "Org".into(),
            description: String::new(),
            version: "1.0.0".into(),
            channel: "stable".into(),
            rules: vec![PolicyRule {
                id: rule_id.into(),
                title: String::new(),
                description: String::new(),
                mode,
                min_grade: ApprovalGrade::G1,
                enabled,
                locked: false,
                matcher: RuleMatch {
                    action_classes: Vec::new(),
                    target_prefixes: Vec::new(),
                    target_contains: Vec::new(),
                    agents: Vec::new(),
                },
                hits: 0,
                would_ask_hits: 0,
                would_block_hits: 0,
                reason_template: String::new(),
                cedar: None,
            }],
            key_id: None,
            signature: None,
            declared_reads: Default::default(),
        }
    }

    fn ids() -> Vec<String> {
        vec!["browser.degraded.fail-closed".to_owned()]
    }

    #[test]
    fn only_an_enabled_asking_or_blocking_rule_fails_closed() {
        let rule = "browser.degraded.fail-closed";
        assert!(fail_closed_on_degraded(
            &[pack(rule, Mode::Block, true)],
            &ids()
        ));
        assert!(fail_closed_on_degraded(
            &[pack(rule, Mode::Ask, true)],
            &ids()
        ));
        assert!(!fail_closed_on_degraded(
            &[pack(rule, Mode::Watch, true)],
            &ids()
        ));
        assert!(!fail_closed_on_degraded(
            &[pack(rule, Mode::Block, false)],
            &ids()
        ));
        assert!(!fail_closed_on_degraded(
            &[pack("other.rule", Mode::Block, true)],
            &ids()
        ));
        assert!(!fail_closed_on_degraded(&[], &ids()));
    }

    #[test]
    fn the_digest_follows_the_packs_the_floor_and_the_flag() {
        let packs = [pack("r", Mode::Block, true)];
        let base = summarise(&packs, 3, "floor-a", true);
        assert_eq!(base.revision, "epoch-3:pack-org@1.0.0");
        assert_ne!(base.digest, summarise(&packs, 3, "floor-b", true).digest);
        assert_ne!(base.digest, summarise(&packs, 3, "floor-a", false).digest);
        assert_eq!(base.digest, summarise(&packs, 3, "floor-a", true).digest);
        assert_eq!(summarise(&[], 4, "f", false).revision, "epoch-4");
    }
}
