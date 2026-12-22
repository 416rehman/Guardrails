// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::SigningKeypair;
use grdr_model::{
    ActionClass, ApprovalGrade, KeyPurpose, Mode, PolicyPack, PolicyRule, RuleMatch,
    SigningKeypairExt as _, TrustedKeyInfo,
};

use super::org_bundle::{
    OrgBundleError, OrgBundleSource, PATH_LAYER_SETTINGS, PATH_MANIFEST, PATH_REPO_CONFIG,
    PATH_SIGNATURE, PolicyTree, bundle_signer, effective_policy_hash, export_org_bundle,
    verify_org_bundle,
};

fn rule(id: &str, mode: Mode, cedar: Option<&str>) -> PolicyRule {
    PolicyRule {
        id: id.into(),
        title: format!("Rule {id}"),
        description: "Blocks \"quoted\" paths, and back\\slashes.\nSecond line.".into(),
        mode,
        min_grade: ApprovalGrade::G2,
        enabled: true,
        locked: false,
        matcher: RuleMatch {
            action_classes: vec![ActionClass::FileRead, ActionClass::Exec],
            target_prefixes: vec!["/etc/".into()],
            target_contains: vec!["secret=\"x\"".into()],
            agents: vec!["claude".into()],
        },
        hits: 7,
        would_ask_hits: 3,
        would_block_hits: 2,
        reason_template: "Reads {target} are not allowed".into(),
        cedar: cedar.map(str::to_owned),
    }
}

fn pack(id: &str, rules: Vec<PolicyRule>) -> PolicyPack {
    PolicyPack {
        id: id.into(),
        name: format!("Pack {id}"),
        description: "Organisation rules".into(),
        version: "1.2.3".into(),
        channel: "gitops".into(),
        rules,
        key_id: None,
        signature: None,
        declared_reads: Default::default(),
    }
}

fn packs() -> Vec<PolicyPack> {
    vec![
        pack(
            "org.secrets",
            vec![
                rule(
                    "no-etc",
                    Mode::Block,
                    Some("forbid (principal, action, resource);\n"),
                ),
                rule("watch-home", Mode::Watch, None),
            ],
        ),
        pack("org.empty", Vec::new()),
    ]
}

fn signer() -> SigningKeypair {
    SigningKeypair::from_seed([7; 32])
}

fn trusted(key: &SigningKeypair) -> Vec<TrustedKeyInfo> {
    vec![key.public_info_for(&[KeyPurpose::PolicyBundle])]
}

fn export(packs: &[PolicyPack]) -> PolicyTree {
    export_org_bundle(
        &OrgBundleSource {
            organisation_id: "org_a",
            revision: 4,
            packs,
        },
        &signer(),
    )
    .expect("export")
}

fn counters_cleared(packs: &[PolicyPack]) -> Vec<PolicyPack> {
    let mut cleared = packs.to_vec();
    for rule in cleared.iter_mut().flat_map(|p| p.rules.iter_mut()) {
        rule.hits = 0;
        rule.would_ask_hits = 0;
        rule.would_block_hits = 0;
    }
    cleared
}

fn by_id(mut packs: Vec<PolicyPack>) -> Vec<PolicyPack> {
    packs.sort_by(|a, b| a.id.cmp(&b.id));
    packs
}

fn flip(tree: &mut PolicyTree, path: &str) {
    let bytes = tree.get_mut(path).expect("file");
    bytes.push(b' ');
}

#[test]
fn a_bundle_round_trips_to_the_same_packs_and_hash() {
    let original = packs();
    let tree = export(&original);
    let verified = verify_org_bundle(&tree, &trusted(&signer())).expect("verifies");

    assert_eq!(by_id(verified.packs), by_id(counters_cleared(&original)));
    assert_eq!(verified.manifest.organisation_id, "org_a");
    assert_eq!(verified.manifest.revision, 4);
    assert_eq!(
        verified.manifest.effective_hash,
        effective_policy_hash(&original).expect("hash")
    );
    assert_eq!(verified.signer_key_id, signer().key_id());
}

#[test]
fn the_tree_uses_the_repository_layout() {
    let tree = export(&packs());
    let paths: Vec<&str> = tree.keys().map(String::as_str).collect();
    for expected in [
        PATH_REPO_CONFIG,
        PATH_LAYER_SETTINGS,
        "packs/org.secrets/pack.toml",
        "packs/org.secrets/rules/no-etc.cedar",
        "packs/org.empty/pack.toml",
    ] {
        assert!(paths.contains(&expected), "missing {expected} in {paths:?}");
    }
    assert!(!paths.contains(&"packs/org.secrets/rules/watch-home.cedar"));
}

#[test]
fn exporting_twice_gives_the_same_bytes() {
    assert_eq!(export(&packs()), export(&packs()));
}

#[test]
fn one_altered_file_fails_verification() {
    for path in [
        "packs/org.secrets/rules/no-etc.cedar",
        "packs/org.secrets/pack.toml",
        PATH_LAYER_SETTINGS,
        PATH_REPO_CONFIG,
    ] {
        let mut tree = export(&packs());
        flip(&mut tree, path);
        let err = verify_org_bundle(&tree, &trusted(&signer())).expect_err(path);
        assert!(
            matches!(&err, OrgBundleError::Integrity { path: p, .. } if p == path),
            "{path}: {err:?}"
        );
    }
}

#[test]
fn a_rewritten_manifest_signed_by_another_key_is_untrusted() {
    let attacker = SigningKeypair::from_seed([9; 32]);
    let tree = export_org_bundle(
        &OrgBundleSource {
            organisation_id: "org_a",
            revision: 4,
            packs: &packs(),
        },
        &attacker,
    )
    .expect("export");

    let err = verify_org_bundle(&tree, &trusted(&signer())).expect_err("untrusted");
    assert!(
        matches!(err, OrgBundleError::UntrustedSigner { .. }),
        "{err:?}"
    );
}

#[test]
fn a_key_without_the_policy_bundle_purpose_is_untrusted() {
    let key = signer().public_info_for(&[KeyPurpose::Receipt]);
    let err = verify_org_bundle(&export(&packs()), &[key]).expect_err("wrong purpose");
    assert!(
        matches!(err, OrgBundleError::UntrustedSigner { .. }),
        "{err:?}"
    );
}

#[test]
fn a_signature_over_another_manifest_does_not_verify() {
    let mut tree = export(&packs());
    let other = export(&[pack("org.other", Vec::new())]);
    tree.insert(PATH_MANIFEST.into(), other[PATH_MANIFEST].clone());

    let err = verify_org_bundle(&tree, &trusted(&signer())).expect_err("mismatch");
    assert!(
        matches!(err, OrgBundleError::UntrustedSigner { .. }),
        "{err:?}"
    );
}

#[test]
fn a_missing_or_extra_file_fails_verification() {
    let mut missing = export(&packs());
    missing.remove("packs/org.secrets/rules/no-etc.cedar");
    assert!(verify_org_bundle(&missing, &trusted(&signer())).is_err());

    let mut extra = export(&packs());
    extra.insert("packs/org.secrets/rules/extra.cedar".into(), b"x".to_vec());
    let err = verify_org_bundle(&extra, &trusted(&signer())).expect_err("extra");
    assert!(matches!(err, OrgBundleError::Integrity { .. }), "{err:?}");

    let mut unsigned = export(&packs());
    unsigned.remove(PATH_SIGNATURE);
    assert!(matches!(
        verify_org_bundle(&unsigned, &trusted(&signer())),
        Err(OrgBundleError::Malformed { .. })
    ));
}

#[test]
fn the_effective_hash_ignores_order_signatures_and_counters() {
    let original = packs();
    let mut shuffled = original.clone();
    shuffled.reverse();
    for pack in &mut shuffled {
        pack.key_id = Some("other-server".into());
        pack.signature = Some("c2ln".into());
    }
    assert_eq!(
        effective_policy_hash(&original).expect("hash"),
        effective_policy_hash(&shuffled).expect("hash")
    );

    let mut weaker = original.clone();
    weaker[0].rules[0].mode = Mode::Watch;
    assert_ne!(
        effective_policy_hash(&original).expect("hash"),
        effective_policy_hash(&weaker).expect("hash")
    );
}

#[test]
fn ids_that_are_not_path_safe_round_trip() {
    let original = vec![pack(
        "My Pack/../x",
        vec![rule(
            "rule one/..",
            Mode::Ask,
            Some("forbid (principal, action, resource);"),
        )],
    )];
    let tree = export(&original);
    assert!(tree.keys().all(|path| {
        !path.contains(' ')
            && path
                .split('/')
                .all(|segment| !matches!(segment, "" | "." | ".."))
    }));

    let verified = verify_org_bundle(&tree, &trusted(&signer())).expect("verifies");
    assert_eq!(by_id(verified.packs), by_id(counters_cleared(&original)));
}

#[test]
fn duplicate_ids_and_an_empty_organisation_cannot_be_exported() {
    let duplicated = vec![pack("org.a", Vec::new()), pack("org.a", Vec::new())];
    let result = export_org_bundle(
        &OrgBundleSource {
            organisation_id: "org_a",
            revision: 1,
            packs: &duplicated,
        },
        &signer(),
    );
    assert!(matches!(
        result,
        Err(OrgBundleError::Unrepresentable { .. })
    ));

    let result = export_org_bundle(
        &OrgBundleSource {
            organisation_id: " ",
            revision: 1,
            packs: &packs(),
        },
        &signer(),
    );
    assert!(matches!(
        result,
        Err(OrgBundleError::Unrepresentable { .. })
    ));
}

#[test]
fn the_signer_a_bundle_names_can_be_pinned() {
    let tree = export(&packs());
    let named = bundle_signer(&tree).expect("signer");
    assert_eq!(named, signer().public_info_for(&[KeyPurpose::PolicyBundle]));
    verify_org_bundle(&tree, &[named]).expect("pinned key verifies");
}

#[test]
fn a_policy_change_is_read_rule_by_rule() {
    use super::org_bundle_delta::{ChangeEffect, classify_policy_change};

    let before = packs();
    assert_eq!(
        classify_policy_change(&before, &before).effect,
        ChangeEffect::Neutral
    );

    let mut weaker = before.clone();
    weaker[0].rules[0].mode = Mode::Watch;
    let delta = classify_policy_change(&before, &weaker);
    assert_eq!(delta.effect, ChangeEffect::Widening);
    assert!(delta.reasons[0].contains("no-etc"), "{:?}", delta.reasons);

    let mut stricter = before.clone();
    stricter[0].rules[1].mode = Mode::Ask;
    let delta = classify_policy_change(&before, &stricter);
    assert_eq!(delta.effect, ChangeEffect::Narrowing);
    assert!(delta.promotes_enforcement);

    let mut rewritten = before.clone();
    rewritten[0].rules[0].cedar =
        Some("forbid (principal, action, resource) when { false };".into());
    assert_eq!(
        classify_policy_change(&before, &rewritten).effect,
        ChangeEffect::Widening
    );

    let removed = vec![before[1].clone()];
    let delta = classify_policy_change(&before, &removed);
    assert_eq!(delta.effect, ChangeEffect::Widening);
    assert!(delta.reasons.iter().any(|r| r.contains("was removed")));

    let mut added = before.clone();
    added[1].rules.push(rule("org.new", Mode::Block, None));
    let delta = classify_policy_change(&before, &added);
    assert_eq!(delta.effect, ChangeEffect::Narrowing);
    assert!(delta.promotes_enforcement);

    let mut unlocked_before = before.clone();
    unlocked_before[0].rules[0].locked = true;
    let delta = classify_policy_change(&unlocked_before, &before);
    assert_eq!(delta.effect, ChangeEffect::Widening);
    assert!(
        delta.reasons.iter().any(|r| r.contains("unlocked")),
        "{:?}",
        delta.reasons
    );

    let mut locking = before.clone();
    locking[0].rules[0].locked = true;
    assert_eq!(
        classify_policy_change(&before, &locking).effect,
        ChangeEffect::Neutral
    );
}

#[test]
fn mismatched_signature_public_key_metadata_is_untrusted() {
    let mut tree = export(&packs());
    let attacker = SigningKeypair::from_seed([11; 32]);
    let mut sig: serde_json::Value =
        serde_json::from_slice(&tree[PATH_SIGNATURE]).expect("signature json");
    sig["public_key_b64"] = serde_json::Value::String(
        attacker
            .public_info_for(&[KeyPurpose::PolicyBundle])
            .public_key_b64,
    );
    tree.insert(
        PATH_SIGNATURE.into(),
        serde_json::to_vec(&sig).expect("encode signature"),
    );

    let err = verify_org_bundle(&tree, &trusted(&signer())).expect_err("mismatched key");
    assert!(
        matches!(err, OrgBundleError::UntrustedSigner { .. }),
        "{err:?}"
    );
}

#[test]
fn declared_reads_round_trip_and_match_effective_hash() {
    let mut original = packs();
    original[0].declared_reads = ["context.cloud", "resource.classes"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let tree = export(&original);
    let verified = verify_org_bundle(&tree, &trusted(&signer())).expect("verifies");
    assert_eq!(by_id(verified.packs), by_id(counters_cleared(&original)));
}
