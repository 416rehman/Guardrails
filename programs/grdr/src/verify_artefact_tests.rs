// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Trust-anchor tests of `grdr verify-artefact`: the Sigstore trusted root must be pinned.

use grdr_update::canonical_sha256;

use super::*;

const TRUSTED_ROOT: &str = include_str!("../tests/fixtures/sigstore/trusted_root.json");
const BUNDLE: &str =
    include_str!("../tests/fixtures/sigstore/cosign-attestation-bundle.sigstore.json");

struct Inputs {
    dir: PathBuf,
    identity: ReleaseIdentity,
    tuf: VerifyArtefactTufInputs<'static>,
}

fn inputs() -> Inputs {
    let dir = std::env::temp_dir().join(format!("grdr-verify-{}", uuid::Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("artefact.bin"),
        b"bytes that are not the signed subject",
    )
    .unwrap();
    std::fs::write(dir.join("artefact.sigstore.json"), BUNDLE).unwrap();
    std::fs::write(dir.join("trusted_root.json"), TRUSTED_ROOT).unwrap();
    Inputs {
        dir,
        identity: ReleaseIdentity {
            issuer: "https://token.actions.githubusercontent.com".into(),
            repository: "kubewarden/kubewarden-controller".into(),
            workflow_path: ".github/workflows/release.yml".into(),
            source_ref: "refs/tags/".into(),
            builder_id: "https://github.com/actions/runner/github-hosted".into(),
            build_type: "https://actions.github.io/buildtypes/workflow/v1".into(),
        },
        tuf: VerifyArtefactTufInputs::default(),
    }
}

fn run(inputs: &Inputs, pin: Option<&str>) -> Result<ArtefactVerificationReport, AirgapCliError> {
    verify_artefact_offline(&VerifyArtefactRequest {
        artefact: &inputs.dir.join("artefact.bin"),
        bundle: &inputs.dir.join("artefact.sigstore.json"),
        trusted_root: &inputs.dir.join("trusted_root.json"),
        trusted_root_sha256: pin,
        release_manifest: None,
        tuf: &inputs.tuf,
        platform_sig: None,
        identity: &inputs.identity,
        require_platform_signature: false,
    })
}

#[test]
pub(crate) fn an_unpinned_trusted_root_is_refused_before_any_bundle_is_read() {
    let inputs = inputs();
    let err = run(&inputs, None).unwrap_err().to_string();
    assert!(err.starts_with("GRDR-AIRGAP-0015:"), "{err}");
    assert!(err.contains("is not pinned"), "{err}");
    let _ = std::fs::remove_dir_all(&inputs.dir);
}

#[test]
pub(crate) fn a_mismatched_trusted_root_pin_is_refused() {
    let inputs = inputs();
    let wrong = canonical_sha256(b"another root");
    let err = run(&inputs, Some(&wrong)).unwrap_err().to_string();
    assert!(err.starts_with("GRDR-AIRGAP-0015:"), "{err}");
    assert!(err.contains("is not pinned"), "{err}");
    let _ = std::fs::remove_dir_all(&inputs.dir);
}

#[test]
pub(crate) fn a_correct_pin_still_requires_the_bundle_to_match_the_artefact() {
    let inputs = inputs();
    let pin = canonical_sha256(TRUSTED_ROOT.as_bytes());
    let err = run(&inputs, Some(&pin)).unwrap_err().to_string();
    assert!(err.starts_with("GRDR-AIRGAP-0008:"), "{err}");
    let _ = std::fs::remove_dir_all(&inputs.dir);
}

#[test]
pub(crate) fn explicit_pin_mismatch_non_designated_target_and_deferred_watermarks_fail_closed() {
    use grdr_crypto::SigningKeypair;
    use grdr_model::SigningKeypairExt as _;
    use grdr_update::{
        PackKind, RootKeyRole, RootMetadata, SignerClass, SnapshotMetadata, SnapshotTargetRef,
        TargetDescriptor, TargetsMetadata, TimestampMetadata, TufRole, TufRootKind, sign_metadata,
    };
    use std::collections::BTreeMap;

    let inputs = inputs();
    let key = SigningKeypair::generate().unwrap();
    let expires = Timestamp::from_second(Timestamp::now().as_second() + 86_400).unwrap();
    let role = RootKeyRole {
        key_ids: vec![key.key_id().to_owned()],
        threshold: 1,
    };
    let root = sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Project,
            version: 1,
            expires,
            keys: BTreeMap::from([(key.key_id().to_owned(), key.public_info())]),
            roles: BTreeMap::from([
                (TufRole::Root, role.clone()),
                (TufRole::Timestamp, role.clone()),
                (TufRole::Snapshot, role.clone()),
                (TufRole::Targets, role),
            ]),
            consistent_snapshot: None,
        },
        &[&key],
    )
    .unwrap();
    let root_fp = crate::airgap_bundle::root_fingerprint(&root.signed).unwrap();
    let root_path = inputs.dir.join("root.json");
    std::fs::write(&root_path, serde_json::to_vec(&root).unwrap()).unwrap();

    let artefact_bytes = std::fs::read(inputs.dir.join("artefact.bin")).unwrap();
    let artefact_sha = canonical_sha256(&artefact_bytes);
    let tr_sha = canonical_sha256(TRUSTED_ROOT.as_bytes());

    let write_chain = |tr_target_path: &str, name: &str| {
        let targets = sign_metadata(
            TargetsMetadata {
                role: TufRole::Targets,
                version: 1,
                expires,
                targets: BTreeMap::from([
                    (
                        "bin/artefact.bin".to_owned(),
                        TargetDescriptor {
                            role: TufRole::Targets,
                            pack_kind: PackKind::SchemaPolicy,
                            signer_class: SignerClass::ProjectContent,
                            version: "1.0.0".into(),
                            generation: 1,
                            sha256: artefact_sha.clone(),
                            length: u64::try_from(artefact_bytes.len()).unwrap(),
                        },
                    ),
                    (
                        tr_target_path.to_owned(),
                        TargetDescriptor {
                            role: TufRole::Targets,
                            pack_kind: PackKind::SchemaPolicy,
                            signer_class: SignerClass::ProjectContent,
                            version: "1.0.0".into(),
                            generation: 1,
                            sha256: tr_sha.clone(),
                            length: u64::try_from(TRUSTED_ROOT.len()).unwrap(),
                        },
                    ),
                ]),
            },
            &[&key],
        )
        .unwrap();
        let targets_canonical = grdr_update::tuf_types::canonical_json(&targets.signed).unwrap();
        let snapshot = sign_metadata(
            SnapshotMetadata {
                version: 1,
                expires,
                meta: BTreeMap::from([(
                    TufRole::Targets,
                    SnapshotTargetRef {
                        version: 1,
                        sha256: canonical_sha256(&targets_canonical),
                        length: u64::try_from(targets_canonical.len()).unwrap(),
                    },
                )]),
                published_unix_s: None,
            },
            &[&key],
        )
        .unwrap();
        let snap_canonical = grdr_update::tuf_types::canonical_json(&snapshot.signed).unwrap();
        let timestamp = sign_metadata(
            TimestampMetadata {
                version: 1,
                expires,
                snapshot: SnapshotTargetRef {
                    version: 1,
                    sha256: canonical_sha256(&snap_canonical),
                    length: u64::try_from(snap_canonical.len()).unwrap(),
                },
            },
            &[&key],
        )
        .unwrap();
        let ts_p = inputs.dir.join(format!("{name}-ts.json"));
        let snap_p = inputs.dir.join(format!("{name}-snap.json"));
        let tgt_p = inputs.dir.join(format!("{name}-tgt.json"));
        std::fs::write(&ts_p, serde_json::to_vec(&timestamp).unwrap()).unwrap();
        std::fs::write(&snap_p, serde_json::to_vec(&snapshot).unwrap()).unwrap();
        std::fs::write(&tgt_p, serde_json::to_vec(&targets).unwrap()).unwrap();
        (ts_p, snap_p, tgt_p)
    };

    // 1. Non-designated target path must NOT pin trusted_root.json.
    let (ts1, snap1, tgt1) = write_chain("untrusted/random.bin", "nondesig");
    let state_dir = inputs.dir.join("state");
    let tuf1 = VerifyArtefactTufInputs {
        tuf_root: Some(&root_path),
        expected_root_fingerprint: Some(&root_fp),
        tuf_timestamp: Some(&ts1),
        tuf_snapshot: Some(&snap1),
        tuf_targets: Some(&tgt1),
        tuf_state_dir: Some(&state_dir),
        ..VerifyArtefactTufInputs::default()
    };
    let err = verify_artefact_offline(&VerifyArtefactRequest {
        artefact: &inputs.dir.join("artefact.bin"),
        bundle: &inputs.dir.join("artefact.sigstore.json"),
        trusted_root: &inputs.dir.join("trusted_root.json"),
        trusted_root_sha256: None,
        release_manifest: None,
        tuf: &tuf1,
        platform_sig: None,
        identity: &inputs.identity,
        require_platform_signature: false,
    })
    .unwrap_err()
    .to_string();
    assert!(err.contains("is not pinned"), "{err}");
    assert!(
        !state_dir.join("verify-artefact-watermarks.json").exists(),
        "failed verification must not persist watermarks"
    );

    // 2. Explicit --trusted-root-sha256 mismatch must fail even when designated TUF target matches.
    let (ts2, snap2, tgt2) = write_chain("meta/sigstore-trusted-root.json", "desig");
    let tuf2 = VerifyArtefactTufInputs {
        tuf_root: Some(&root_path),
        expected_root_fingerprint: Some(&root_fp),
        tuf_timestamp: Some(&ts2),
        tuf_snapshot: Some(&snap2),
        tuf_targets: Some(&tgt2),
        tuf_state_dir: Some(&state_dir),
        ..VerifyArtefactTufInputs::default()
    };
    let wrong = canonical_sha256(b"wrong-operator-pin");
    let err = verify_artefact_offline(&VerifyArtefactRequest {
        artefact: &inputs.dir.join("artefact.bin"),
        bundle: &inputs.dir.join("artefact.sigstore.json"),
        trusted_root: &inputs.dir.join("trusted_root.json"),
        trusted_root_sha256: Some(&wrong),
        release_manifest: None,
        tuf: &tuf2,
        platform_sig: None,
        identity: &inputs.identity,
        require_platform_signature: false,
    })
    .unwrap_err()
    .to_string();
    assert!(err.contains("is not pinned"), "{err}");
    assert!(!state_dir.join("verify-artefact-watermarks.json").exists());

    // 3. Designated TUF target passes root pinning, fails Sigstore, and does NOT persist watermarks.
    let err = verify_artefact_offline(&VerifyArtefactRequest {
        artefact: &inputs.dir.join("artefact.bin"),
        bundle: &inputs.dir.join("artefact.sigstore.json"),
        trusted_root: &inputs.dir.join("trusted_root.json"),
        trusted_root_sha256: None,
        release_manifest: None,
        tuf: &tuf2,
        platform_sig: None,
        identity: &inputs.identity,
        require_platform_signature: false,
    })
    .unwrap_err()
    .to_string();
    assert!(err.starts_with("GRDR-AIRGAP-0008:"), "{err}");
    assert!(
        !state_dir.join("verify-artefact-watermarks.json").exists(),
        "Sigstore rejection must not mutate tuf_state_dir"
    );

    let _ = std::fs::remove_dir_all(&inputs.dir);
}

#[test]
pub(crate) fn a_bundle_that_is_not_utf8_is_a_malformed_bundle() {
    let inputs = inputs();
    std::fs::write(
        inputs.dir.join("artefact.sigstore.json"),
        [0xff, 0xfe, 0x00],
    )
    .unwrap();
    let pin = canonical_sha256(TRUSTED_ROOT.as_bytes());
    let err = run(&inputs, Some(&pin)).unwrap_err().to_string();
    assert!(err.starts_with("GRDR-AIRGAP-0014:"), "{err}");
    let _ = std::fs::remove_dir_all(&inputs.dir);
}

#[test]
fn json_failure_carries_the_refusal_code_and_reason() {
    let inputs = inputs();
    let pin = canonical_sha256(TRUSTED_ROOT.as_bytes());
    let err = run(&inputs, Some(&pin)).unwrap_err();
    let doc = failure_json(&err);
    assert_eq!(doc["verified"], false);
    assert_eq!(doc["code"], "GRDR-AIRGAP-0008");
    assert_eq!(doc["reason"], "artefact-mismatch");
    assert!(
        doc["error"]
            .as_str()
            .unwrap()
            .starts_with("GRDR-AIRGAP-0008:")
    );

    let other = failure_json(&AirgapCliError::InvalidInput("bad flag".into()));
    assert!(other.get("code").is_none() && other.get("reason").is_none());
    let _ = std::fs::remove_dir_all(&inputs.dir);
}

#[derive(clap::Parser)]
struct TestCli {
    #[command(flatten)]
    args: VerifyArtefactCliArgs,
}

fn parse_args(overrides: &[&str]) -> VerifyArtefactCliArgs {
    use clap::Parser;
    let base = [
        "grdr",
        "--artefact",
        "a",
        "--bundle",
        "b",
        "--trusted-root",
        "t",
    ];
    TestCli::try_parse_from(base.iter().chain(overrides))
        .unwrap()
        .args
}

#[test]
fn an_empty_identity_override_is_refused() {
    for flag in [
        "--expected-issuer",
        "--expected-repository",
        "--expected-workflow",
        "--expected-ref",
        "--expected-builder-id",
        "--expected-build-type",
    ] {
        for empty in ["", "  "] {
            let err = parse_args(&[flag, empty]).release_identity().unwrap_err();
            assert!(
                matches!(&err, AirgapCliError::InvalidInput(m) if m.contains(flag)),
                "{flag} {empty:?}: {err:?}"
            );
        }
    }
    let identity = parse_args(&["--expected-builder-id", "builder"])
        .release_identity()
        .unwrap();
    assert_eq!(identity.builder_id, "builder");
}
