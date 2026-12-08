// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use grdr_crypto::SigningKeypair;
use grdr_intel::{
    OrgIntelPackDraft, OrgIntelSignerRole, OrgIntelWatermark, SignedOrgIntelPack,
    sign_org_intel_pack,
};
use grdr_model::{KeyPurpose, Mode, SigningKeypairExt as _, TrustedKeyInfo};
use grdr_wire::limits::embedded_limits;
use jiff::{SignedDuration, Timestamp};

use super::{INTEL_PACKS_SUBDIR, ORG_INTEL_REFUSAL_CODE, build_org_intel_sync_plan};

fn scratch_dir(tag: &str) -> PathBuf {
    let dir = crate::dir_guard::private_ephemeral_base_dir()
        .join(format!("grdr-intel-packs-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn future_ts() -> Timestamp {
    Timestamp::now()
        .checked_add(SignedDuration::from_secs(3600))
        .expect("future ts")
}

fn past_ts() -> Timestamp {
    Timestamp::now()
        .checked_sub(SignedDuration::from_secs(60))
        .expect("past ts")
}

fn sign_pack_json(
    key: &SigningKeypair,
    id: &str,
    version: u64,
    expires_at: Timestamp,
    mode: Mode,
    role: OrgIntelSignerRole,
    pack: &str,
) -> String {
    let signed = sign_org_intel_pack(
        key,
        OrgIntelPackDraft {
            id,
            version,
            expires_at,
            mode,
            signer_role: role,
            pack,
        },
    )
    .expect("sign pack");
    serde_json::to_string(&signed).expect("encode signed envelope")
}

fn craft_signed_pack_json(
    key: &SigningKeypair,
    id: &str,
    version: u64,
    expires_at: Timestamp,
    mode: Mode,
    role: OrgIntelSignerRole,
    pack: &str,
) -> String {
    let mut env = SignedOrgIntelPack {
        kind: grdr_intel::ORG_INTEL_KIND.to_owned(),
        id: id.to_owned(),
        version,
        expires_at,
        mode,
        signer_role: role,
        key_id: key.key_id().to_owned(),
        signature: String::new(),
        pack: pack.to_owned(),
    };
    env.signature = key.sign_bytes(
        grdr_intel::ORG_INTEL_SIGNATURE_DOMAIN,
        &env.signing_payload(),
    );
    serde_json::to_string(&env).expect("encode crafted envelope")
}

fn stage(root: &Path, files: &[(&str, &str)]) {
    let packs = root.join(INTEL_PACKS_SUBDIR);
    grdr_peer_os::fs_open::create_private_dir_all(&packs).expect("create packs dir");
    for (name, body) in files {
        std::fs::write(packs.join(name), body).expect("write pack file");
    }
}

fn loaded_packs_and_refusals(
    root: &Path,
    keys: &[TrustedKeyInfo],
    server: &[SignedOrgIntelPack],
    watermarks: &BTreeMap<String, OrgIntelWatermark>,
) -> (Vec<(String, Mode, String)>, Vec<String>) {
    let plan = build_org_intel_sync_plan(root, keys, server, watermarks, Timestamp::now())
        .expect("plan sync");
    let wire: serde_json::Value = serde_json::from_slice(&plan.payload).expect("decode payload");
    let items = wire["packs"]
        .as_array()
        .expect("packs array")
        .iter()
        .map(|v| {
            let mode = serde_json::from_value(v["mode"].clone()).expect("mode");
            (
                v["name"].as_str().expect("name").to_owned(),
                mode,
                v["pack_json"].as_str().expect("pack_json").to_owned(),
            )
        })
        .collect();
    let refusals = plan.refusals.into_iter().map(|r| r.reason).collect();
    (items, refusals)
}

#[test]
fn missing_directory_yields_no_packs() {
    let root = scratch_dir("missing");
    let (loaded, refusals) = loaded_packs_and_refusals(&root, &[], &[], &BTreeMap::new());
    assert!(loaded.is_empty());
    assert!(refusals.is_empty());
}

#[test]
fn signed_packs_load_sorted_with_modes_and_refused_packs_emit_codes() {
    let root = scratch_dir("sorted");
    let deploy = SigningKeypair::generate().expect("dep key");
    let org = SigningKeypair::generate().expect("org key");
    let dep_trust = deploy.public_info_for(&[KeyPurpose::OrgIntel]);
    let org_trust = org.public_info_for(&[KeyPurpose::OrgIntelOrganisation]);
    let exp = future_ts();

    let good_b = sign_pack_json(
        &deploy,
        "org.b",
        1,
        exp,
        Mode::Ask,
        OrgIntelSignerRole::Deployment,
        "{\"b\":1}",
    );
    let good_a = sign_pack_json(
        &org,
        "org.a",
        1,
        exp,
        Mode::Block,
        OrgIntelSignerRole::Organisation,
        "{\"a\":1}",
    );
    let escalated_deploy = craft_signed_pack_json(
        &deploy,
        "org.bad-mode",
        1,
        exp,
        Mode::Block,
        OrgIntelSignerRole::Deployment,
        "{\"x\":1}",
    );
    let expired = sign_pack_json(
        &org,
        "org.expired",
        1,
        past_ts(),
        Mode::Block,
        OrgIntelSignerRole::Organisation,
        "{\"old\":1}",
    );

    stage(
        &root,
        &[
            ("b.json", &good_b),
            ("a.json", &good_a),
            ("c-escalated.json", &escalated_deploy),
            ("d-expired.json", &expired),
            ("e-unsigned.json", "{\"raw\":1}"),
            ("notes.txt", "ignored"),
        ],
    );
    let (loaded, refusals) =
        loaded_packs_and_refusals(&root, &[dep_trust, org_trust], &[], &BTreeMap::new());
    assert_eq!(loaded.len(), 2);
    assert_eq!(
        loaded.first(),
        Some(&("a.json".to_owned(), Mode::Block, "{\"a\":1}".to_owned()))
    );
    assert_eq!(
        loaded.get(1),
        Some(&("b.json".to_owned(), Mode::Ask, "{\"b\":1}".to_owned()))
    );
    assert_eq!(refusals.len(), 3);
    assert!(refusals.iter().all(|r| r.contains(ORG_INTEL_REFUSAL_CODE)));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn purpose_and_watermark_rollback_are_enforced() {
    let root = scratch_dir("watermark");
    let deploy = SigningKeypair::generate().expect("key");
    let exp = future_ts();

    for refused_purpose in [
        KeyPurpose::KernelObject,
        KeyPurpose::Grant,
        KeyPurpose::PolicyBundle,
        KeyPurpose::CheckinReply,
    ] {
        let pack = sign_pack_json(
            &deploy,
            "org.p",
            1,
            exp,
            Mode::Ask,
            OrgIntelSignerRole::Deployment,
            "{}",
        );
        stage(&root, &[("pack.json", &pack)]);
        let (loaded, refusals) = loaded_packs_and_refusals(
            &root,
            &[deploy.public_info_for(&[refused_purpose])],
            &[],
            &BTreeMap::new(),
        );
        assert!(loaded.is_empty());
        assert_eq!(refusals.len(), 1);
    }

    let mut watermarks = BTreeMap::new();
    watermarks.insert(
        "org.p".to_owned(),
        OrgIntelWatermark {
            version: 5,
            signer_role: OrgIntelSignerRole::Organisation,
        },
    );
    let keys = vec![deploy.public_info_for(&[KeyPurpose::OrgIntel])];
    let role_downgrade = sign_pack_json(
        &deploy,
        "org.p",
        6,
        exp,
        Mode::Ask,
        OrgIntelSignerRole::Deployment,
        "{}",
    );
    stage(&root, &[("pack.json", &role_downgrade)]);
    let (loaded, refusals) = loaded_packs_and_refusals(&root, &keys, &[], &watermarks);
    assert!(loaded.is_empty());
    assert_eq!(refusals.len(), 1);
    assert!(
        refusals
            .first()
            .is_some_and(|r| r.contains("cannot replace organisation-owned")),
        "{refusals:?}"
    );

    watermarks.insert(
        "org.dep".to_owned(),
        OrgIntelWatermark {
            version: 5,
            signer_role: OrgIntelSignerRole::Deployment,
        },
    );
    let rollback = sign_pack_json(
        &deploy,
        "org.dep",
        4,
        exp,
        Mode::Ask,
        OrgIntelSignerRole::Deployment,
        "{}",
    );
    stage(&root, &[("pack.json", &rollback)]);
    let (loaded, refusals) = loaded_packs_and_refusals(&root, &keys, &[], &watermarks);
    assert!(loaded.is_empty());
    assert_eq!(refusals.len(), 1);
    assert!(
        refusals
            .first()
            .is_some_and(|r| r.contains("below accepted watermark")),
        "{refusals:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn byte_and_file_count_caps_refuse_whole_set_with_code() {
    let limits = embedded_limits().expect("limits");
    let key = SigningKeypair::generate().expect("key");
    let trust = vec![key.public_info_for(&[KeyPurpose::OrgIntel])];
    let exp = future_ts();

    let root_bytes = scratch_dir("oversized-bytes");
    let big_pack = " ".repeat(limits.org_intel_max_bytes);
    let big_env = sign_pack_json(
        &key,
        "org.big",
        1,
        exp,
        Mode::Ask,
        OrgIntelSignerRole::Deployment,
        &big_pack,
    );
    stage(&root_bytes, &[("big.json", &big_env)]);
    let err =
        build_org_intel_sync_plan(&root_bytes, &trust, &[], &BTreeMap::new(), Timestamp::now())
            .expect_err("oversized byte set must fail");
    assert!(err.contains(ORG_INTEL_REFUSAL_CODE), "{err}");
    assert!(
        err.contains(&limits.org_intel_max_bytes.to_string()),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&root_bytes);

    let root_files = scratch_dir("oversized-count");
    let small_env = sign_pack_json(
        &key,
        "org.small",
        1,
        exp,
        Mode::Ask,
        OrgIntelSignerRole::Deployment,
        "{}",
    );
    let mut files = Vec::new();
    for idx in 0..=limits.org_intel_max_files {
        files.push((format!("p-{idx:02}.json"), small_env.clone()));
    }
    let refs: Vec<(&str, &str)> = files
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_str()))
        .collect();
    stage(&root_files, &refs);
    let err =
        build_org_intel_sync_plan(&root_files, &trust, &[], &BTreeMap::new(), Timestamp::now())
            .expect_err("excess file count must fail");
    assert!(err.contains(ORG_INTEL_REFUSAL_CODE), "{err}");
    assert!(
        err.contains(&limits.org_intel_max_files.to_string()),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&root_files);
}
