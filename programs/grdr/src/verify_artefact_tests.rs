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
fn an_unpinned_trusted_root_is_refused_before_any_bundle_is_read() {
    let inputs = inputs();
    let err = run(&inputs, None).unwrap_err().to_string();
    assert!(err.contains("is not pinned"), "{err}");
    let _ = std::fs::remove_dir_all(&inputs.dir);
}

#[test]
fn a_mismatched_trusted_root_pin_is_refused() {
    let inputs = inputs();
    let wrong = canonical_sha256(b"another root");
    let err = run(&inputs, Some(&wrong)).unwrap_err().to_string();
    assert!(err.contains("is not pinned"), "{err}");
    let _ = std::fs::remove_dir_all(&inputs.dir);
}

#[test]
fn a_correct_pin_still_requires_the_bundle_to_match_the_artefact() {
    let inputs = inputs();
    let pin = canonical_sha256(TRUSTED_ROOT.as_bytes());
    let err = run(&inputs, Some(&pin)).unwrap_err().to_string();
    assert!(err.contains("Sigstore verification failed"), "{err}");
    let _ = std::fs::remove_dir_all(&inputs.dir);
}
