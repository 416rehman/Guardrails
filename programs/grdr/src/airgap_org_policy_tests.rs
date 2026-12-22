// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! An organisation's signed policy inside an air-gap bundle: carried, verified and extracted.

use std::fs;
use std::path::{Path, PathBuf};

use grdr_core::policy::{ChangeEffect, OrgBundleSource, PolicyTree, export_org_bundle};
use grdr_crypto::SigningKeypair;
use grdr_model::{
    ActionClass, ApprovalGrade, KeyPurpose, Mode, PolicyPack, PolicyRule, RuleMatch,
    SigningKeypairExt as _, TrustedKeyInfo,
};

use super::AirgapCliError;
use super::airgap_org_policy::{
    OrgPolicyInput, OrgPolicySource, bundle_org_policy, compare_with_baseline, parse_org_trust_keys,
};
use super::airgap_s31_authority::{S31Authority, build_with_authority, create_authority};
use super::airgap_s31_extended::{empty_s31_req, write_s31_packs};
use super::airgap_verify_flow::{AirgapVerifyRequest, verify_airgap_tar};

struct Site {
    root: PathBuf,
    authority: S31Authority,
    packs: PathBuf,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn site() -> Site {
    let root = std::env::temp_dir().join(format!(
        "grdr-airgap-org-policy-{}",
        uuid::Uuid::now_v7().simple()
    ));
    fs::create_dir(&root).expect("site dir");
    let packs = root.join("packs");
    write_s31_packs(&packs).expect("packs");
    let authority = create_authority(&root.join("authority"), "org-policy").expect("authority");
    Site {
        root,
        authority,
        packs,
    }
}

fn organisation_key() -> SigningKeypair {
    SigningKeypair::from_seed([21; 32])
}

fn pin(key: &SigningKeypair) -> String {
    key.public_info_for(&[KeyPurpose::PolicyBundle])
        .pinned_spec()
}

fn trusted(key: &SigningKeypair) -> Vec<TrustedKeyInfo> {
    parse_org_trust_keys(&[pin(key)]).expect("pin")
}

fn policy_tree(signer: &SigningKeypair) -> PolicyTree {
    policy_tree_at(signer, 3, Mode::Block)
}

fn policy_tree_at(signer: &SigningKeypair, revision: u64, mode: Mode) -> PolicyTree {
    let rule = PolicyRule {
        id: "org.no-etc".into(),
        title: "No /etc reads".into(),
        description: "Organisation rule".into(),
        mode,
        min_grade: ApprovalGrade::G1,
        enabled: true,
        locked: false,
        matcher: RuleMatch {
            action_classes: vec![ActionClass::FileRead],
            target_prefixes: vec!["/etc/".into()],
            target_contains: Vec::new(),
            agents: Vec::new(),
        },
        hits: 0,
        would_ask_hits: 0,
        would_block_hits: 0,
        reason_template: "Reading {target} is not allowed".into(),
        cedar: Some("forbid (principal, action, resource);\n".into()),
    };
    let packs = vec![PolicyPack {
        id: "org.secrets".into(),
        name: "Secrets".into(),
        description: "Organisation secrets rules".into(),
        version: "1.0.0".into(),
        channel: "gitops".into(),
        rules: vec![rule],
        declared_reads: Default::default(),
        key_id: None,
        signature: None,
    }];
    export_org_bundle(
        &OrgBundleSource {
            organisation_id: "org_a",
            revision,
            packs: &packs,
        },
        signer,
    )
    .expect("export")
}

fn write_tree(dir: &Path, tree: &PolicyTree) {
    for (path, bytes) in tree {
        let target = dir.join(path);
        fs::create_dir_all(target.parent().expect("parent")).expect("dirs");
        fs::write(target, bytes).expect("file");
    }
}

fn read_tree(dir: &Path) -> PolicyTree {
    fn walk(root: &Path, dir: &Path, out: &mut PolicyTree) {
        for entry in fs::read_dir(dir).expect("dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .expect("prefix")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).expect("read"));
            }
        }
    }
    let mut tree = PolicyTree::new();
    walk(dir, dir, &mut tree);
    tree
}

fn build(
    site: &Site,
    policy: OrgPolicyInput<'_>,
) -> Result<crate::airgap_bundle::AirgapBuildSummary, AirgapCliError> {
    let tar = site.root.join("bundle.tar");
    let mut req = empty_s31_req(&site.packs, &tar, "org-policy", "1.0.0");
    req.org_policy = Some(policy);
    build_with_authority(&req, &site.authority)
}

fn verify_request<'a>(
    site: &'a Site,
    summary: &'a crate::airgap_bundle::AirgapBuildSummary,
    tar: &'a Path,
) -> AirgapVerifyRequest<'a> {
    AirgapVerifyRequest {
        override_root: Some(&site.authority.root_path),
        expected_fingerprint: Some(&summary.root_fingerprint),
        accept_terms_digest: Some(&summary.manifest_sha256),
        ..AirgapVerifyRequest::new(tar, "op-1")
    }
}

#[test]
fn a_signed_policy_is_carried_verified_and_extracted_as_the_repository() {
    let site = site();
    let key = organisation_key();
    let tree = policy_tree(&key);
    let dir = site.root.join("policy");
    write_tree(&dir, &tree);
    let keys = trusted(&key);

    let summary = build(
        &site,
        OrgPolicyInput {
            source: OrgPolicySource::Directory(&dir),
            trusted: &keys,
        },
    )
    .expect("build");
    let carried = summary.org_policy.clone().expect("summary");
    assert_eq!(carried.organisation_id, "org_a");
    assert_eq!(carried.revision, 3);
    assert_eq!(carried.pack_count, 1);

    let tar = site.root.join("bundle.tar");
    let extract = site.root.join("extracted");
    verify_airgap_tar(&AirgapVerifyRequest {
        extract_dir: Some(&extract),
        org_trust_keys: &keys,
        ..verify_request(&site, &summary, &tar)
    })
    .expect("verify");
    assert_eq!(read_tree(&extract.join("org-policy")), tree);
    let embedded = bundle_org_policy(&tar, &keys)
        .expect("report")
        .expect("policy");
    assert_eq!(embedded.summary, carried);

    let request: serde_json::Value =
        serde_json::from_slice(&embedded.import_request).expect("import request");
    assert_eq!(
        request["files"].as_object().expect("files").len(),
        tree.len()
    );
    assert_eq!(
        request["files"]["grdr.toml"]
            .as_str()
            .expect("grdr.toml")
            .as_bytes(),
        tree["grdr.toml"].as_slice()
    );
}

#[test]
fn a_bundle_with_a_policy_is_refused_without_a_pinned_organisation_key() {
    let site = site();
    let key = organisation_key();
    let dir = site.root.join("policy");
    write_tree(&dir, &policy_tree(&key));
    let keys = trusted(&key);
    let summary = build(
        &site,
        OrgPolicyInput {
            source: OrgPolicySource::Directory(&dir),
            trusted: &keys,
        },
    )
    .expect("build");

    let tar = site.root.join("bundle.tar");
    let extract = site.root.join("extracted");
    let err = verify_airgap_tar(&AirgapVerifyRequest {
        extract_dir: Some(&extract),
        ..verify_request(&site, &summary, &tar)
    })
    .expect_err("no key");
    assert!(err.to_string().contains("--org-trust-key"), "{err}");
    assert!(!extract.exists());

    let stranger = trusted(&SigningKeypair::from_seed([22; 32]));
    let err = verify_airgap_tar(&AirgapVerifyRequest {
        extract_dir: Some(&extract),
        org_trust_keys: &stranger,
        ..verify_request(&site, &summary, &tar)
    })
    .expect_err("wrong key");
    assert!(err.to_string().contains("GRDR-POLBUNDLE-0003"), "{err}");
    assert!(!extract.exists());
}

#[test]
fn one_altered_rule_file_stops_the_build() {
    let site = site();
    let key = organisation_key();
    let dir = site.root.join("policy");
    write_tree(&dir, &policy_tree(&key));
    let rule = dir.join("packs/org.secrets/rules/org.no-etc.cedar");
    fs::write(&rule, "permit (principal, action, resource);\n").expect("alter");
    let keys = trusted(&key);

    let err = build(
        &site,
        OrgPolicyInput {
            source: OrgPolicySource::Directory(&dir),
            trusted: &keys,
        },
    )
    .expect_err("altered");
    assert!(err.to_string().contains("GRDR-POLBUNDLE-0002"), "{err}");
}

#[test]
fn a_policy_signed_by_another_key_stops_the_build() {
    let site = site();
    let dir = site.root.join("policy");
    write_tree(&dir, &policy_tree(&SigningKeypair::from_seed([23; 32])));
    let keys = trusted(&organisation_key());

    let err = build(
        &site,
        OrgPolicyInput {
            source: OrgPolicySource::Directory(&dir),
            trusted: &keys,
        },
    )
    .expect_err("untrusted");
    assert!(err.to_string().contains("GRDR-POLBUNDLE-0003"), "{err}");
}

#[test]
fn the_json_a_server_exports_builds_like_the_directory_it_describes() {
    let site = site();
    let key = organisation_key();
    let files: std::collections::BTreeMap<String, String> = policy_tree(&key)
        .into_iter()
        .map(|(path, bytes)| (path, String::from_utf8(bytes).expect("text")))
        .collect();
    let export = site.root.join("export.json");
    fs::write(
        &export,
        serde_json::to_vec(&serde_json::json!({ "revision": 3, "files": files })).expect("json"),
    )
    .expect("write");
    let keys = trusted(&key);

    let summary = build(
        &site,
        OrgPolicyInput {
            source: OrgPolicySource::ServerExport(&export),
            trusted: &keys,
        },
    )
    .expect("build");
    assert_eq!(summary.org_policy.expect("summary").revision, 3);
}

#[test]
fn a_pin_for_another_purpose_is_not_an_organisation_key() {
    let pin = organisation_key()
        .public_info_for(&[KeyPurpose::Receipt])
        .pinned_spec();
    assert!(parse_org_trust_keys(&[pin]).is_err());
}

#[test]
fn the_verifier_reads_whether_the_policy_widens_or_narrows_the_one_running() {
    let site = site();
    let key = organisation_key();
    let keys = trusted(&key);
    let incoming = site.root.join("incoming");
    write_tree(&incoming, &policy_tree_at(&key, 4, Mode::Watch));
    build(
        &site,
        OrgPolicyInput {
            source: OrgPolicySource::Directory(&incoming),
            trusted: &keys,
        },
    )
    .expect("build");
    let tar = site.root.join("bundle.tar");

    let relaxed_from_block = site.root.join("running-block");
    write_tree(&relaxed_from_block, &policy_tree_at(&key, 3, Mode::Block));
    let mut embedded = bundle_org_policy(&tar, &keys)
        .expect("report")
        .expect("policy");
    compare_with_baseline(&mut embedded, &relaxed_from_block, &keys).expect("compare");
    let change = embedded.summary.change.expect("change");
    assert_eq!(change.effect, ChangeEffect::Widening);
    assert!(
        change.reasons[0].contains("org.no-etc"),
        "{:?}",
        change.reasons
    );

    let tightened_from_off = site.root.join("running-off");
    write_tree(&tightened_from_off, &policy_tree_at(&key, 3, Mode::Off));
    let mut embedded = bundle_org_policy(&tar, &keys)
        .expect("report")
        .expect("policy");
    compare_with_baseline(&mut embedded, &tightened_from_off, &keys).expect("compare");
    assert_eq!(
        embedded.summary.change.expect("change").effect,
        ChangeEffect::Narrowing
    );

    let unsigned_baseline = site.root.join("running-forged");
    write_tree(
        &unsigned_baseline,
        &policy_tree_at(&SigningKeypair::from_seed([24; 32]), 3, Mode::Block),
    );
    let mut embedded = bundle_org_policy(&tar, &keys)
        .expect("report")
        .expect("policy");
    assert!(compare_with_baseline(&mut embedded, &unsigned_baseline, &keys).is_err());
}
