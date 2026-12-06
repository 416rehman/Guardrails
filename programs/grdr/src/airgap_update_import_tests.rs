// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `update import` takes a bundle, an export or a directory, and a halting metadata export
//! stops the release it names.

use std::fs;

use grdr_update::{ReleasePublishStatus, SignedRolloutPlan};
use jiff::Timestamp;

use super::*;
use crate::airgap::airgap_import::run_server_airgap_import;
use crate::airgap::airgap_mirror::{MirrorExportArgs, MirrorKindCli, run_mirror_export};
use crate::airgap::airgap_s31_authority::{build_with_authority, create_authority};
use crate::airgap::airgap_s31_mirror::{SignedOrigin, signed_origin_with};
use crate::airgap_bundle::AirgapFullBuildRequest;

fn bundle_request<'a>(packs: &'a Path, out: &'a Path) -> AirgapFullBuildRequest<'a> {
    crate::airgap::airgap_s31_extended::empty_s31_req(packs, out, "test-airgap", "1.0.0")
}

fn options(work: &Path, name: &str, mirror: Option<PathBuf>) -> ImportOptions {
    ImportOptions {
        root: None,
        expected_fingerprint: None,
        state_dir: work.join(format!("{name}-state")),
        blob_store_dir: work.join(format!("{name}-blobs")),
        mirror_dir: mirror,
        org_id: "site".into(),
        registry_out: None,
        installed_base_sha256: None,
        print_root: false,
        accept_terms: None,
        operator_id: "op".into(),
        yanks_file: None,
        deployment_root: None,
        deployment_key_dir: None,
        keys: Default::default(),
        deployment_keys: Vec::new(),
        valid_hours: None,
        resume_session: None,
        pause_after_blobs: None,
        json: false,
    }
}

fn halting_plan(origin: &SignedOrigin, release: &str) {
    let plan = SignedRolloutPlan {
        release_id: release.into(),
        generation: 2,
        open_at: Timestamp::now(),
        ramp_window_secs: 60,
        rate_scale_bps: 10_000,
        self_hosted_min_delay_hours: 0,
        self_hosted_jitter_hours: 0,
        active_ring_index: 0,
        rings: Vec::new(),
        publish_status: ReleasePublishStatus::Halted,
        halted_reason: Some("regression".into()),
        yanked: None,
    };
    origin.publish(2, Some(&plan)).unwrap();
}

fn export(mirror: &Path, out: &Path, kind: MirrorKindCli) {
    run_mirror_export(&MirrorExportArgs {
        mirror_dir: mirror.to_path_buf(),
        out: out.to_path_buf(),
        kind,
        base: None,
        split_bytes: None,
        json: false,
    })
    .unwrap();
}

#[test]
fn sources_are_classified_and_a_halting_metadata_export_refuses_the_halted_release() {
    let work = std::env::temp_dir().join(format!(
        "grdr-update-import-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let packs = work.join("packs");
    crate::airgap::airgap_s31_extended::write_s31_packs(&packs).unwrap();
    let authority = create_authority(&work.join("authority"), "upd-1").unwrap();
    let bundle_dir = work.join("bundle");
    fs::create_dir_all(&bundle_dir).unwrap();
    let tar = bundle_dir.join("grdr-airgap.tar");
    let summary = build_with_authority(&bundle_request(&packs, &tar), &authority).unwrap();

    assert_eq!(
        classify_source(&tar).unwrap(),
        ImportSource::Bundle(tar.clone())
    );
    assert_eq!(
        classify_source(&bundle_dir).unwrap(),
        ImportSource::Bundle(tar.clone())
    );
    assert!(classify_source(&work.join("packs")).is_err());

    let ceremony_root: grdr_update::SignedMetadata<grdr_update::RootMetadata> =
        serde_json::from_slice(&fs::read(&authority.root_path).unwrap()).unwrap();
    let online_keys = authority
        .keys
        .iter()
        .filter(|(role, _)| !role.ends_with("-root") && !role.ends_with("-binaries"))
        .map(|(_, path)| crate::airgap::airgap_bundle_tuf::load_existing_private_keypair(path))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let expires = ceremony_root.signed.expires;
    let origin =
        signed_origin_with(&work.join("site"), 2, ceremony_root, online_keys, expires).unwrap();
    assert_eq!(
        classify_source(&origin.origin).unwrap(),
        ImportSource::Mirror(origin.origin.clone())
    );
    let sync = |from: &Path, mirror: &Path| {
        run_mirror_sync(&MirrorSyncArgs {
            from: from.display().to_string(),
            http_timeout_secs: None,
            mirror_dir: mirror.to_path_buf(),
            root: Some(origin.root_path.clone()),
            expected_root_fingerprint: Some(origin.root_fingerprint.clone()),
            deployment_root: None,
            freshness: None,
            platforms: Vec::new(),
            all: true,
            network_mode: crate::egress::NetworkMode::Standard,
            allow: Vec::new(),
            json: false,
        })
        .unwrap()
    };
    sync(&origin.origin, &origin.mirror);
    let content = work.join("content.tar");
    export(&origin.mirror, &content, MirrorKindCli::Content);
    assert_eq!(
        classify_source(&content).unwrap(),
        ImportSource::Mirror(content.clone())
    );

    let site_mirror = work.join("site-mirror");
    let mut mirror_options = options(&work, "mirror", Some(site_mirror.clone()));
    mirror_options.root = Some(origin.root_path.clone());
    mirror_options.expected_fingerprint = Some(origin.root_fingerprint.clone());
    run_update_import(UpdateImportArgs {
        source: content,
        options: mirror_options,
    })
    .unwrap();
    assert!(site_mirror.join("tuf/timestamp.json").is_file());

    let bundle_options = |name: &str| {
        let mut o = options(&work, name, Some(site_mirror.clone()));
        o.root = Some(authority.root_path.clone());
        o.expected_fingerprint = Some(authority.fingerprint.clone());
        o.accept_terms = Some(summary.manifest_sha256.clone());
        o
    };
    run_server_airgap_import(&ServerAirgapImportArgs {
        bundle: tar.clone(),
        options: bundle_options("before-halt"),
    })
    .expect("a release nothing halts imports");

    halting_plan(&origin, "test-airgap@1.0.0");
    sync(&origin.origin, &origin.mirror);
    let metadata = work.join("metadata.tar");
    export(&origin.mirror, &metadata, MirrorKindCli::Metadata);
    let mut halt_options = options(&work, "halt", Some(site_mirror.clone()));
    halt_options.root = Some(origin.root_path.clone());
    halt_options.expected_fingerprint = Some(origin.root_fingerprint.clone());
    run_update_import(UpdateImportArgs {
        source: metadata,
        options: halt_options,
    })
    .unwrap();

    let refused = run_server_airgap_import(&ServerAirgapImportArgs {
        bundle: tar,
        options: bundle_options("after-halt"),
    })
    .unwrap_err()
    .to_string();
    assert!(refused.contains("test-airgap@1.0.0"), "{refused}");
    let _ = fs::remove_dir_all(&work);
}

fn enrol(state_dir: &Path, work: &Path, project_root_fingerprint: &str) {
    let enrol_file = work.join(format!("enrol-{}.json", uuid::Uuid::now_v7().simple()));
    fs::write(
        &enrol_file,
        serde_json::to_vec(&serde_json::json!({
            "token": format!("enrol-token-{}", uuid::Uuid::now_v7().simple()),
            "server_url": "https://server.airgap.test:8443",
            "project_root_fingerprint": project_root_fingerprint,
        }))
        .unwrap(),
    )
    .unwrap();
    crate::enrol::execute_join(&crate::enrol::JoinOptions {
        server: "https://server.airgap.test:8443".into(),
        enrol_file: Some(enrol_file),
        readers: Vec::new(),
        packs_dir: None,
        backfill: false,
        network_mode: NetworkMode::Isolated,
        allow_patterns: vec![".airgap.test".into()],
        state_dir: Some(state_dir.to_path_buf()),
    })
    .unwrap();
}

#[test]
fn an_enrolled_site_imports_a_mirror_export_only_under_its_enrolled_root() {
    let work = crate::fs_safe::private_test_base_dir().join(format!(
        "grdr-update-import-enrolled-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let origin = crate::airgap::airgap_s31_mirror::signed_origin(&work.join("site"), 2).unwrap();
    let other = crate::airgap::airgap_s31_mirror::signed_origin(&work.join("other"), 1).unwrap();
    assert_ne!(origin.root_fingerprint, other.root_fingerprint);
    run_mirror_sync(&MirrorSyncArgs {
        from: origin.origin.display().to_string(),
        http_timeout_secs: None,
        mirror_dir: origin.mirror.clone(),
        root: Some(origin.root_path.clone()),
        expected_root_fingerprint: Some(origin.root_fingerprint.clone()),
        deployment_root: None,
        freshness: None,
        platforms: Vec::new(),
        all: true,
        network_mode: NetworkMode::Standard,
        allow: Vec::new(),
        json: false,
    })
    .unwrap();
    let content = work.join("content.tar");
    export(&origin.mirror, &content, MirrorKindCli::Content);

    let import = |name: &str, enrolled_fp: &str, cli_fp: Option<&str>| {
        let mut opts = options(&work, name, Some(work.join(format!("{name}-mirror"))));
        enrol(&opts.state_dir, &work, enrolled_fp);
        opts.root = Some(origin.root_path.clone());
        opts.expected_fingerprint = cli_fp.map(str::to_owned);
        let result = run_update_import(UpdateImportArgs {
            source: content.clone(),
            options: opts,
        });
        (result, work.join(format!("{name}-mirror/tuf/root.json")))
    };

    // A CLI fingerprint that names the export's root conflicts with the enrolment pin.
    let (conflict, pinned) = import(
        "conflict",
        &other.root_fingerprint,
        Some(&origin.root_fingerprint),
    );
    assert!(
        matches!(&conflict, Err(AirgapCliError::Update(UpdateError::UnauthorizedRoot(msg)))
            if msg.contains("conflicts with enrolment project root pin")),
        "{conflict:?}"
    );
    assert!(!pinned.exists());

    // Without a CLI fingerprint the enrolment pin is the expected root, so another root is refused.
    let (mismatch, pinned) = import("mismatch", &other.root_fingerprint, None);
    assert!(
        matches!(
            &mismatch,
            Err(AirgapCliError::Update(UpdateError::UnauthorizedRoot(_)))
        ),
        "{mismatch:?}"
    );
    assert!(!pinned.exists());

    // A site enrolled to the export's root imports it with no fingerprint on the command line.
    let (accepted, pinned) = import("enrolled", &origin.root_fingerprint, None);
    accepted.unwrap();
    assert!(pinned.is_file());
    let _ = fs::remove_dir_all(&work);
}
