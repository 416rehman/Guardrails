// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Predicate-type pin and SLSA v1 provenance checks of a verified statement.

use serde_json::json;

use super::*;

const BUILDER: &str = "https://github.com/actions/runner/github-hosted";
const BUILD_TYPE: &str = "https://actions.github.io/buildtypes/workflow/v1";

fn identity() -> ReleaseIdentity {
    ReleaseIdentity {
        issuer: "https://token.actions.githubusercontent.com".into(),
        repository: "416rehman/Guardrails".into(),
        workflow_path: ".github/workflows/release.yml".into(),
        source_ref: "refs/heads/main".into(),
        builder_id: BUILDER.into(),
        build_type: BUILD_TYPE.into(),
    }
}

fn provenance() -> Value {
    json!({
        "buildDefinition": {
            "buildType": BUILD_TYPE,
            "externalParameters": {
                "workflow": {
                    "ref": "refs/heads/main",
                    "repository": "https://github.com/416rehman/Guardrails",
                    "path": ".github/workflows/release.yml"
                }
            }
        },
        "runDetails": { "builder": { "id": BUILDER } }
    })
}

fn statement(predicate_type: &str, predicate: Value) -> Statement {
    serde_json::from_value(json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "name": "grdr.tar", "digest": { "sha256": "ab".repeat(32) } }],
        "predicateType": predicate_type,
        "predicate": predicate,
    }))
    .unwrap()
}

fn refusal(result: Result<(), AirgapCliError>) -> SigstoreRefusal {
    match result {
        Err(AirgapCliError::Sigstore { refusal, .. }) => refusal,
        other => panic!("expected a Sigstore refusal, got {other:?}"),
    }
}

#[test]
fn cosign_signature_and_pinned_provenance_are_accepted() {
    check_statement(&statement(COSIGN_SIGN_PREDICATE, json!({})), &identity()).unwrap();
    check_statement(&statement(SLSA_PROVENANCE_V1, provenance()), &identity()).unwrap();
}

#[test]
fn an_unknown_predicate_type_is_refused() {
    for predicate_type in [
        "https://sigstore.dev/cosign/sign/v2",
        "https://slsa.dev/provenance/v0.2",
        "https://in-toto.io/attestation/vulns/v0.1",
        "",
    ] {
        let err = check_statement(&statement(predicate_type, provenance()), &identity());
        assert_eq!(refusal(err), SigstoreRefusal::Statement, "{predicate_type}");
    }
}

#[test]
fn provenance_that_does_not_name_the_pinned_build_is_refused() {
    let edits: [(&str, &str, Value); 8] = [
        (
            "builder",
            "/runDetails/builder/id",
            json!("https://github.com/actions/runner/self-hosted"),
        ),
        (
            "build type",
            "/buildDefinition/buildType",
            json!("https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1"),
        ),
        (
            "repository",
            "/buildDefinition/externalParameters/workflow/repository",
            json!("https://github.com/someone/Guardrails"),
        ),
        (
            "repository host",
            "/buildDefinition/externalParameters/workflow/repository",
            json!("https://evil.example/416rehman/Guardrails"),
        ),
        (
            "ref",
            "/buildDefinition/externalParameters/workflow/ref",
            json!("refs/heads/feature"),
        ),
        (
            "workflow",
            "/buildDefinition/externalParameters/workflow/path",
            json!(".github/workflows/other.yml"),
        ),
        ("missing builder", "/runDetails", json!({})),
        (
            "missing workflow",
            "/buildDefinition/externalParameters",
            json!({}),
        ),
    ];
    for (what, pointer, value) in edits {
        let mut predicate = provenance();
        *predicate.pointer_mut(pointer).unwrap() = value;
        let err = check_statement(&statement(SLSA_PROVENANCE_V1, predicate), &identity());
        assert_eq!(refusal(err), SigstoreRefusal::Statement, "{what}");
    }
}

#[test]
fn a_ref_prefix_pin_accepts_any_ref_below_it() {
    let mut pinned = identity();
    pinned.source_ref = "refs/tags/".into();
    let mut predicate = provenance();
    *predicate
        .pointer_mut("/buildDefinition/externalParameters/workflow/ref")
        .unwrap() = json!("refs/tags/v1.2.3");
    check_statement(&statement(SLSA_PROVENANCE_V1, predicate), &pinned).unwrap();
}

#[test]
fn provenance_missing_a_claim_is_refused_even_when_the_pin_is_empty() {
    let pointers = [
        "/runDetails/builder/id",
        "/buildDefinition/buildType",
        "/buildDefinition/externalParameters/workflow/repository",
        "/buildDefinition/externalParameters/workflow/ref",
        "/buildDefinition/externalParameters/workflow/path",
    ];
    let mut pinned = identity();
    pinned.builder_id.clear();
    pinned.build_type.clear();
    for pointer in pointers {
        let mut removed = provenance();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        removed
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(key);
        let mut blank = provenance();
        *blank.pointer_mut(pointer).unwrap() = json!("");
        for predicate in [removed, blank] {
            let err = check_statement(&statement(SLSA_PROVENANCE_V1, predicate), &pinned);
            assert_eq!(refusal(err), SigstoreRefusal::Statement, "{pointer}");
        }
    }
}
