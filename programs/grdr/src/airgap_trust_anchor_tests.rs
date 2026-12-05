// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The anchor a site pinned outlives a rotation carried in a bundle, a later enrolment that
//! names another root, and a crash between the journal and the pinned root.

use grdr_update::sign_metadata;

use super::*;
use crate::airgap::airgap_s31_authority::S31Authority;

fn temp_base(label: &str) -> std::path::PathBuf {
    crate::fs_safe::private_test_base_dir().join(format!(
        "grdr-airgap-{label}-{}",
        uuid::Uuid::now_v7().simple()
    ))
}

fn build(packs: &Path, out: &Path, version: &str, tuf: u64, authority: &S31Authority) -> String {
    let mut req = request(packs, out, version);
    req.base.tuf_version = tuf;
    build_with_authority(&req, authority)
        .unwrap()
        .manifest_sha256
}

fn verify(
    tar: &Path,
    digest: &str,
    state_dir: &Path,
    root: Option<&Path>,
    fingerprint: Option<&str>,
) -> Result<(AirgapVerificationOutcome, String), AirgapCliError> {
    verify_airgap_tar(&AirgapVerifyRequest {
        override_root: root,
        expected_fingerprint: fingerprint,
        state_dir: Some(state_dir),
        accept_terms_digest: Some(digest),
        ..AirgapVerifyRequest::new(tar, "op-anchor")
    })
}

fn pinned_fingerprint(state_dir: &Path) -> String {
    let pinned = read_root_metadata_file(&state_dir.join("project-root.json")).unwrap();
    root_fingerprint(&pinned.signed).unwrap()
}

fn assert_anchor_conflict(result: &Result<(AirgapVerificationOutcome, String), AirgapCliError>) {
    assert!(
        matches!(
            result,
            Err(AirgapCliError::Update(UpdateError::UnauthorizedRoot(msg))) if msg.contains("anchored to project root")
        ),
        "{result:?}"
    );
}

#[test]
fn a_bundle_carrying_a_threshold_signed_root_moves_the_pin_without_root_flag() {
    let base = temp_base("embedded-rotate");
    let packs = setup_packs(&base);
    let authority = create_authority(&base.join("authority"), "ceremony-embedded").unwrap();
    let state = base.join("state");

    let v1_tar = base.join("v1.tar");
    let v1 = build(&packs, &v1_tar, "1.0.0", 2, &authority);
    verify(
        &v1_tar,
        &v1,
        &state,
        Some(&authority.root_path),
        Some(&authority.fingerprint),
    )
    .unwrap();

    let mut v2_meta = read_root_metadata_file(&authority.root_path)
        .unwrap()
        .signed;
    v2_meta.version = 2;
    let custodians = [
        crate::airgap::airgap_bundle_tuf::load_existing_private_keypair(
            authority.key("release-signer-root").unwrap(),
        )
        .unwrap(),
        crate::airgap::airgap_bundle_tuf::load_existing_private_keypair(
            authority.key("rebuilder-root").unwrap(),
        )
        .unwrap(),
    ];
    let v2 = sign_metadata(v2_meta, &[&custodians[0], &custodians[1]]).unwrap();
    let v2_path = base.join("2.root.json");
    fs::write(&v2_path, serde_json::to_vec_pretty(&v2).unwrap()).unwrap();
    let v2_fingerprint = root_fingerprint(&v2.signed).unwrap();
    let v2_authority = S31Authority {
        root_path: v2_path,
        fingerprint: v2_fingerprint.clone(),
        ..authority.clone()
    };

    let rotated_tar = base.join("rotated.tar");
    let rotated = build(&packs, &rotated_tar, "1.1.0", 3, &v2_authority);
    verify(&rotated_tar, &rotated, &state, None, None).unwrap();
    assert_eq!(pinned_fingerprint(&state), v2_fingerprint);

    let _ = fs::remove_dir_all(&base);
}

fn join(base: &Path, state: &Path, project_root_fingerprint: Option<&str>) {
    let enrol_file = base.join(format!("enrol-{}.json", uuid::Uuid::now_v7().simple()));
    let mut doc = serde_json::json!({
        "token": format!("enrol-token-{}", uuid::Uuid::now_v7().simple()),
        "server_url": "https://server.airgap.test:8443",
    });
    if let Some(fp) = project_root_fingerprint {
        doc["project_root_fingerprint"] = serde_json::Value::from(fp);
    }
    fs::write(&enrol_file, serde_json::to_vec(&doc).unwrap()).unwrap();
    execute_join(&JoinOptions {
        server: "https://server.airgap.test:8443".into(),
        enrol_file: Some(enrol_file),
        readers: Vec::new(),
        packs_dir: None,
        backfill: false,
        network_mode: NetworkMode::Isolated,
        allow_patterns: vec![".airgap.test".into()],
        state_dir: Some(state.to_path_buf()),
    })
    .unwrap();
}

#[test]
fn a_later_enrolment_naming_another_root_does_not_re_anchor_the_site() {
    let base = temp_base("rejoin");
    let packs = setup_packs(&base);
    let authority = create_authority(&base.join("authority"), "ceremony-rejoin").unwrap();
    let other = create_authority(&base.join("other"), "ceremony-other").unwrap();
    let state = base.join("state");

    // The site joins without a root pin and anchors to the ceremony root on its first import.
    join(&base, &state, None);
    let v1_tar = base.join("v1.tar");
    let v1 = build(&packs, &v1_tar, "1.0.0", 1, &authority);
    verify(
        &v1_tar,
        &v1,
        &state,
        Some(&authority.root_path),
        Some(&authority.fingerprint),
    )
    .unwrap();

    // A later enrolment that pins another root leaves the anchor alone and imports stop.
    join(&base, &state, Some(&other.fingerprint));
    let next_tar = base.join("next.tar");
    let next = build(&packs, &next_tar, "1.1.0", 2, &authority);
    assert_anchor_conflict(&verify(&next_tar, &next, &state, None, None));
    assert_eq!(pinned_fingerprint(&state), authority.fingerprint);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn a_crash_between_journal_and_pin_recovers_only_under_the_recorded_anchor() {
    let base = temp_base("crash-recovery");
    let packs = setup_packs(&base);
    let authority = create_authority(&base.join("authority"), "ceremony-crash").unwrap();
    let other = create_authority(&base.join("other"), "ceremony-crash-other").unwrap();
    let state = base.join("state");

    let v1_tar = base.join("v1.tar");
    let v1 = build(&packs, &v1_tar, "1.0.0", 1, &authority);
    verify(
        &v1_tar,
        &v1,
        &state,
        Some(&authority.root_path),
        Some(&authority.fingerprint),
    )
    .unwrap();
    // The journal is committed before the pin, so a crash in between leaves only the journal.
    fs::remove_file(state.join("project-root.json")).unwrap();

    assert!(matches!(
        verify(&v1_tar, &v1, &state, None, None),
        Err(AirgapCliError::Update(UpdateError::UnauthorizedRoot(_)))
    ));

    // Bootstrapping again under a different root is refused: the journal names the anchor.
    let other_tar = base.join("other.tar");
    let other_digest = build(&packs, &other_tar, "1.0.0", 1, &other);
    assert_anchor_conflict(&verify(
        &other_tar,
        &other_digest,
        &state,
        Some(&other.root_path),
        Some(&other.fingerprint),
    ));
    assert!(!state.join("project-root.json").exists());

    // Re-running the interrupted import under the recorded anchor finishes it.
    verify(
        &v1_tar,
        &v1,
        &state,
        Some(&authority.root_path),
        Some(&authority.fingerprint),
    )
    .unwrap();
    assert_eq!(pinned_fingerprint(&state), authority.fingerprint);

    let _ = fs::remove_dir_all(&base);
}
