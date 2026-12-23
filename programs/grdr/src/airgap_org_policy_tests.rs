// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! An organisation's signed policy inside an air-gap bundle: carried, verified and extracted.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_core::policy::{
    ChangeEffect, OrgBundleSource, PolicyTree, export_org_bundle, verify_org_bundle,
};
use grdr_crypto::SigningKeypair;
use grdr_model::{
    ActionClass, ApprovalGrade, KeyPurpose, Mode, PolicyPack, PolicyRule, RuleMatch,
    SigningKeypairExt as _, TrustedKeyInfo,
};
use grdr_update::{AirgapArtifactDigest, UpdateError, canonical_sha256};

use super::AirgapCliError;
use super::airgap_org_policy::{
    OrgPolicyInput, OrgPolicySource, build_embedded_org_policy, bundle_org_policy,
    compare_with_baseline, load_verified_org_policy, parse_org_trust_keys,
};
use super::airgap_org_policy_stream::{
    OrgPolicySink, PolicyReadLimits, read_embedded_org_policy_with_limits,
};
use super::airgap_s31_authority::{S31Authority, build_with_authority, create_authority};
use super::airgap_s31_extended::{empty_s31_req, write_s31_packs};
use super::airgap_verify_flow::{AirgapVerifyRequest, verify_airgap_tar};
use crate::airgap_stream::{BundleSource, replay_members};
use crate::airgap_verify::{allowed_non_artifact_paths, load_parsed_tar_bundle};
use crate::tar_archive::{TarEntry, write_tar_file};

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

fn push_raw_tar_file(buf: &mut Vec<u8>, path: &str, data: &[u8]) {
    let mut header = [0_u8; 512];
    header[..path.len()].copy_from_slice(path.as_bytes());
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size = format!("{:011o}\0", data.len());
    header[124..136].copy_from_slice(size.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let cksum_field = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(cksum_field.as_bytes());
    buf.extend_from_slice(&header);
    buf.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        buf.extend(std::iter::repeat_n(0_u8, 512 - rem));
    }
}

fn finish_raw_tar(buf: &mut Vec<u8>) {
    buf.extend(std::iter::repeat_n(0_u8, 1024));
}

fn digest(path: &str, bytes: &[u8]) -> AirgapArtifactDigest {
    AirgapArtifactDigest {
        path: path.to_owned(),
        sha256: canonical_sha256(bytes),
        length: bytes.len() as u64,
    }
}

#[test]
fn cumulative_and_per_file_limits_reject_org_policy_before_buffering() {
    let site = site();
    let key = organisation_key();
    let tree = policy_tree(&key);
    let total_bytes: u64 = tree.values().map(|b| b.len() as u64).sum();
    let largest_file: u64 = tree.values().map(|b| b.len() as u64).max().expect("file");
    let dir = site.root.join("policy");
    write_tree(&dir, &tree);
    let keys = trusted(&key);
    build(
        &site,
        OrgPolicyInput {
            source: OrgPolicySource::Directory(&dir),
            trusted: &keys,
        },
    )
    .expect("build");
    let parsed = load_parsed_tar_bundle(&site.root.join("bundle.tar")).expect("parse");

    let err = read_embedded_org_policy_with_limits(
        &parsed,
        PolicyReadLimits {
            max_files: 64,
            max_file_bytes: largest_file,
            max_total_bytes: total_bytes - 1,
        },
    )
    .expect_err("cumulative limit");
    assert!(err.to_string().contains("exceeds"), "{err}");

    let err = read_embedded_org_policy_with_limits(
        &parsed,
        PolicyReadLimits {
            max_files: tree.len() - 1,
            max_file_bytes: largest_file,
            max_total_bytes: total_bytes,
        },
    )
    .expect_err("file count precheck");
    assert!(err.to_string().contains("more than"), "{err}");

    let allowed = allowed_non_artifact_paths(&parsed.manifest_sha256);
    let mut sink_files = OrgPolicySink::new(
        &parsed.source,
        PolicyReadLimits {
            max_files: tree.len() - 1,
            max_file_bytes: largest_file,
            max_total_bytes: total_bytes,
        },
    );
    let err = replay_members(&parsed.source, &parsed.artifacts, &allowed, &mut sink_files)
        .expect_err("sink max_files");
    assert!(err.to_string().contains("more than"), "{err}");

    let mut sink_file_bytes = OrgPolicySink::new(
        &parsed.source,
        PolicyReadLimits {
            max_files: 64,
            max_file_bytes: largest_file - 1,
            max_total_bytes: total_bytes,
        },
    );
    let err = replay_members(
        &parsed.source,
        &parsed.artifacts,
        &allowed,
        &mut sink_file_bytes,
    )
    .expect_err("sink max_file_bytes");
    assert!(err.to_string().contains("byte limit"), "{err}");

    let mut sink_total = OrgPolicySink::new(
        &parsed.source,
        PolicyReadLimits {
            max_files: 64,
            max_file_bytes: largest_file,
            max_total_bytes: total_bytes - 1,
        },
    );
    let err = replay_members(&parsed.source, &parsed.artifacts, &allowed, &mut sink_total)
        .expect_err("sink cumulative");
    assert!(err.to_string().contains("byte limit"), "{err}");
}

#[test]
fn case_aliased_and_bare_org_policy_paths_fail_closed() {
    let site = site();
    let key = organisation_key();
    let dir = site.root.join("policy");
    write_tree(&dir, &policy_tree(&key));
    let keys = trusted(&key);
    build(
        &site,
        OrgPolicyInput {
            source: OrgPolicySource::Directory(&dir),
            trusted: &keys,
        },
    )
    .expect("build");
    let mut parsed = load_parsed_tar_bundle(&site.root.join("bundle.tar")).expect("parse");
    let original_artifacts = parsed.artifacts.clone();
    let original_path = original_artifacts
        .iter()
        .find(|a| a.path.starts_with("org-policy/"))
        .expect("org-policy entry")
        .path
        .clone();

    for bad_path in ["Org-Policy/grdr.toml", "org-policy"] {
        let mut tampered = original_artifacts.clone();
        tampered
            .iter_mut()
            .find(|a| a.path == original_path)
            .expect("entry")
            .path = bad_path.to_owned();
        parsed.artifacts = tampered;
        let err = read_embedded_org_policy_with_limits(
            &parsed,
            PolicyReadLimits {
                max_files: 64,
                max_file_bytes: 1_048_576,
                max_total_bytes: 4 * 1_048_576,
            },
        )
        .expect_err(bad_path);
        assert!(
            err.to_string()
                .contains("non-canonical organisation policy path"),
            "{err}"
        );
    }

    let tar = site.root.join("alias.tar");
    write_tar_file(
        &tar,
        &[TarEntry {
            path: "Org-Policy/grdr.toml".into(),
            bytes: b"evil".to_vec(),
        }],
    )
    .expect("tar");
    let source = BundleSource::resolve(&tar).expect("source");
    let scanned = vec![digest("Org-Policy/grdr.toml", b"evil")];
    let mut sink = OrgPolicySink::new(
        &source,
        PolicyReadLimits {
            max_files: 64,
            max_file_bytes: 1_048_576,
            max_total_bytes: 4 * 1_048_576,
        },
    );
    let err = replay_members(&source, &scanned, &BTreeSet::new(), &mut sink)
        .expect_err("sink rejects case alias");
    assert!(
        err.to_string()
            .contains("non-canonical organisation policy path"),
        "{err}"
    );
}

#[test]
fn replay_members_rejects_extra_swapped_missing_and_duplicate_org_policy_entries() {
    let site = site();
    let limits = PolicyReadLimits {
        max_files: 64,
        max_file_bytes: 1_048_576,
        max_total_bytes: 4 * 1_048_576,
    };

    let extra_tar = site.root.join("extra.tar");
    write_tar_file(
        &extra_tar,
        &[
            TarEntry {
                path: "org-policy/grdr.toml".into(),
                bytes: b"ok".to_vec(),
            },
            TarEntry {
                path: "org-policy/sneaky.toml".into(),
                bytes: b"x".to_vec(),
            },
        ],
    )
    .expect("extra tar");
    let extra_src = BundleSource::resolve(&extra_tar).expect("src");
    let mut sink = OrgPolicySink::new(&extra_src, limits);
    let err = replay_members(
        &extra_src,
        &[digest("org-policy/grdr.toml", b"ok")],
        &BTreeSet::new(),
        &mut sink,
    )
    .expect_err("extra entry");
    assert!(
        matches!(
            err,
            AirgapCliError::Update(UpdateError::ArtifactIntegrity { .. })
        ),
        "{err}"
    );

    let single_tar = site.root.join("single.tar");
    write_tar_file(
        &single_tar,
        &[TarEntry {
            path: "org-policy/grdr.toml".into(),
            bytes: b"real".to_vec(),
        }],
    )
    .expect("single tar");
    let single_src = BundleSource::resolve(&single_tar).expect("src");

    let mut swapped_digest = digest("org-policy/grdr.toml", b"real");
    swapped_digest.sha256 = "0".repeat(64);
    let mut sink = OrgPolicySink::new(&single_src, limits);
    let err = replay_members(&single_src, &[swapped_digest], &BTreeSet::new(), &mut sink)
        .expect_err("swapped bytes");
    assert!(
        matches!(
            err,
            AirgapCliError::Update(UpdateError::ArtifactIntegrity { .. })
        ),
        "{err}"
    );

    let mut wrong_len = digest("org-policy/grdr.toml", b"real");
    wrong_len.length = 99;
    let mut sink = OrgPolicySink::new(&single_src, limits);
    let err = replay_members(&single_src, &[wrong_len], &BTreeSet::new(), &mut sink)
        .expect_err("length mismatch");
    assert!(
        matches!(
            err,
            AirgapCliError::Update(UpdateError::ArtifactIntegrity { .. })
        ),
        "{err}"
    );

    let mut sink = OrgPolicySink::new(&single_src, limits);
    let err = replay_members(
        &single_src,
        &[
            digest("org-policy/grdr.toml", b"real"),
            digest("org-policy/missing.toml", b"gone"),
        ],
        &BTreeSet::new(),
        &mut sink,
    )
    .expect_err("missing member");
    assert!(
        matches!(
            err,
            AirgapCliError::Update(UpdateError::ArtifactIntegrity { .. })
        ),
        "{err}"
    );

    let dup_tar = site.root.join("dup.tar");
    let mut raw = Vec::new();
    push_raw_tar_file(&mut raw, "org-policy/grdr.toml", b"one");
    push_raw_tar_file(&mut raw, "org-policy/grdr.toml", b"two");
    finish_raw_tar(&mut raw);
    fs::write(&dup_tar, raw).expect("dup tar");
    let dup_src = BundleSource::resolve(&dup_tar).expect("src");
    let mut sink = OrgPolicySink::new(&dup_src, limits);
    let err = replay_members(
        &dup_src,
        &[digest("org-policy/grdr.toml", b"one")],
        &BTreeSet::new(),
        &mut sink,
    )
    .expect_err("duplicate entry");
    assert!(
        err.to_string().contains("duplicate"),
        "expected duplicate member rejection, got: {err}"
    );
}

#[test]
fn non_utf8_org_policy_member_fails_closed_before_extraction() {
    let site = site();
    let key = organisation_key();
    let keys = trusted(&key);
    let verified = verify_org_bundle(&policy_tree(&key), &keys).expect("verify");
    let mut bad_tree = policy_tree(&key);
    bad_tree.insert("packs/org.secrets/bad.bin".into(), vec![0xff, 0xfe]);
    let err = build_embedded_org_policy(bad_tree, verified)
        .err()
        .expect("non-utf8 rejected");
    assert!(err.to_string().contains("not text"), "{err}");

    let mut dir = site.root.join("deep");
    for i in 0..14 {
        dir = dir.join(format!("d{i}"));
    }
    fs::create_dir_all(&dir).expect("deep dirs");
    fs::write(dir.join("grdr.toml"), "x").expect("leaf");
    let err = load_verified_org_policy(&OrgPolicyInput {
        source: OrgPolicySource::Directory(&site.root.join("deep")),
        trusted: &keys,
    })
    .expect_err("depth cap");
    assert!(err.to_string().contains("nesting"), "{err}");

    let export = site.root.join("collision.json");
    fs::write(
        &export,
        serde_json::to_vec(&serde_json::json!({
            "files": {
                "grdr.toml": "a",
                "GRDR.TOML": "b"
            }
        }))
        .expect("json"),
    )
    .expect("write");
    let err = load_verified_org_policy(&OrgPolicyInput {
        source: OrgPolicySource::ServerExport(&export),
        trusted: &keys,
    })
    .expect_err("case collision");
    assert!(err.to_string().contains("case-colliding"), "{err}");
}
