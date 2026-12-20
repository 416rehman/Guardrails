// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_identity::attest::{FederatedWorkloadClaim, FederatedWorkloadSource};
use jiff::Timestamp;
use serde_json::json;

use super::*;

fn token(sub: &str, extra: serde_json::Value) -> WorkloadOidcClaims {
    let mut body = json!({
        "iss": "https://issuer.example.test",
        "sub": sub,
        "aud": "https://grdr.example.test",
        "jti": "j1",
        "iat": 1,
        "exp": 2,
    });
    if let (Some(base), Some(more)) = (body.as_object_mut(), extra.as_object()) {
        base.extend(more.clone());
    }
    serde_json::from_value(body).expect("claims")
}

fn claim(source: FederatedWorkloadSource, scope: &str, workload: &str) -> FederatedWorkloadClaim {
    FederatedWorkloadClaim {
        source,
        issuer: "https://issuer.example.test".into(),
        subject: "unused".into(),
        trust_domain: "org-default".into(),
        cluster_or_repo: scope.into(),
        workload_ref: workload.into(),
        digest: None,
        expires_at: Timestamp::MAX,
    }
}

#[test]
fn scalar_and_nested_claims_are_matchable_by_name() {
    let claims = token(
        "repo:org/app:ref:refs/heads/main",
        json!({"repository": "org/app", "ref": "refs/heads/main", "kubernetes.io": {"namespace": "ci", "serviceaccount": {"name": "runner"}}, "list": ["a"]}),
    );
    let view = claims
        .claim_view(FederatedWorkloadSource::GitHubActionsOidc)
        .expect("claim view");
    assert_eq!(view.get("repository"), Some("org/app"));
    assert_eq!(view.get("ref"), Some("refs/heads/main"));
    assert_eq!(
        view.get("kubernetes.io.serviceaccount.name"),
        Some("runner")
    );
    assert_eq!(view.get("list"), None);
}

#[test]
fn kubernetes_subject_gives_namespace_and_service_account() {
    let claims = token("system:serviceaccount:team-a:builder", json!({}));
    let view = claims
        .claim_view(FederatedWorkloadSource::KubernetesOidc)
        .expect("claim view");
    assert_eq!(view.get("namespace"), Some("team-a"));
    assert_eq!(view.get("service_account"), Some("builder"));
}

#[test]
fn a_subject_segment_cannot_satisfy_both_scope_and_workload() {
    let cases = [
        (
            FederatedWorkloadSource::KubernetesOidc,
            "system:serviceaccount:team-a:builder",
            json!({}),
            ("team-a", "builder"),
            ("builder", "builder"),
        ),
        (
            FederatedWorkloadSource::AwsIrsa,
            "system:serviceaccount:team-a:builder",
            json!({}),
            ("team-a", "builder"),
            ("builder", "builder"),
        ),
        (
            FederatedWorkloadSource::SpireFederation,
            "spiffe://corp.example.test/ns/team-a/sa/builder",
            json!({}),
            ("corp.example.test", "builder"),
            ("builder", "builder"),
        ),
        (
            FederatedWorkloadSource::GcpWif,
            "108234",
            json!({"email": "builder@proj-1.iam.gserviceaccount.com", "email_verified": true}),
            ("proj-1", "builder"),
            ("builder", "builder"),
        ),
    ];
    for (source, sub, extra, (good_scope, good_workload), (bad_scope, bad_workload)) in cases {
        let view = token(sub, extra).claim_view(source).expect("claim view");
        assert!(
            view.binds(source, &claim(source, good_scope, good_workload)),
            "{source:?}"
        );
        assert!(
            !view.binds(source, &claim(source, bad_scope, bad_workload)),
            "{source:?}"
        );
        assert!(
            !view.binds(source, &claim(source, good_scope, "other")),
            "{source:?}"
        );
        assert!(
            !view.binds(source, &claim(source, "other", good_workload)),
            "{source:?}"
        );
    }
}

#[test]
fn repository_hosts_bind_the_repository_and_parsed_ref() {
    let view = token(
        "repo:org/app:ref:refs/heads/main",
        json!({"repository": "org/app"}),
    )
    .claim_view(FederatedWorkloadSource::GitHubActionsOidc)
    .expect("claim view");
    let source = FederatedWorkloadSource::GitHubActionsOidc;
    assert!(view.binds(source, &claim(source, "org/app", "main")));
    assert!(view.binds(source, &claim(source, "org/app", "refs/heads/main")));
    assert!(!view.binds(source, &claim(source, "org/app", "repo")));
    assert!(!view.binds(source, &claim(source, "org/app", "ref")));
    assert!(!view.binds(source, &claim(source, "org/app", "org")));
    assert!(!view.binds(source, &claim(source, "evil/prod", "main")));
    assert!(!view.binds(source, &claim(source, "org/app", "release")));
}

#[test]
fn spoofed_shadowed_and_malformed_claims_are_rejected() {
    // Attacker claims cannot shadow subject-derived namespace/service_account.
    let k8s = token(
        "system:serviceaccount:team-a:builder",
        json!({"namespace": "admin", "service_account": "root"}),
    )
    .claim_view(FederatedWorkloadSource::KubernetesOidc)
    .expect("view");
    assert_eq!(k8s.get("namespace"), Some("team-a"));
    assert_eq!(k8s.get("service_account"), Some("builder"));

    // Unverified GCP email or string "true" is ignored.
    for extra in [
        json!({"email": "builder@proj-1.iam.gserviceaccount.com"}),
        json!({"email": "builder@proj-1.iam.gserviceaccount.com", "email_verified": "true"}),
        json!({"email": "builder@proj-1.iam.gserviceaccount.com", "email_verified": false}),
    ] {
        let gcp = token("108234", extra)
            .claim_view(FederatedWorkloadSource::GcpWif)
            .expect("view");
        assert_eq!(gcp.get("service_account_email"), None);
    }

    // Mismatched repository/project_path vs sub is rejected.
    assert!(
        token(
            "repo:org/app:ref:refs/heads/main",
            json!({"repository": "org/other"}),
        )
        .claim_view(FederatedWorkloadSource::GitHubActionsOidc)
        .is_err()
    );
    assert!(
        token(
            "project_path:org/app:ref_type:branch:ref:main",
            json!({"project_path": "org/other"}),
        )
        .claim_view(FederatedWorkloadSource::GitLabOidc)
        .is_err()
    );

    // Extra colons in K8s/AWS and invalid SPIFFE segments are rejected.
    assert!(
        token("system:serviceaccount:team-a:builder:extra", json!({}))
            .claim_view(FederatedWorkloadSource::KubernetesOidc)
            .is_err()
    );
    for bad_spiffe in [
        "spiffe://corp.example.test/",
        "spiffe://corp.example.test/a/",
        "spiffe://corp.example.test//a",
        "spiffe://corp.example.test/a/../b",
    ] {
        assert!(
            token(bad_spiffe, json!({}))
                .claim_view(FederatedWorkloadSource::SpireFederation)
                .is_err(),
            "must reject {bad_spiffe}"
        );
    }

    // Dotted nested key rejected; flat/nested collision drops ambiguous key.
    assert!(
        token(
            "repo:org/app:ref:refs/heads/main",
            json!({"repository": "org/app", "nested": {"a.b": "evil"}}),
        )
        .claim_view(FederatedWorkloadSource::GitHubActionsOidc)
        .is_err()
    );
    let collided = token(
        "repo:org/app:ref:refs/heads/main",
        json!({"repository": "org/app", "a.b": "one", "a": {"b": "two"}}),
    )
    .claim_view(FederatedWorkloadSource::GitHubActionsOidc)
    .expect("view");
    assert_eq!(collided.get("a.b"), None);

    // Mismatched GitHub ref and GitLab ref_type/ref claims rejected.
    assert!(
        token(
            "repo:org/app:ref:refs/heads/main",
            json!({"repository": "org/app", "ref": "refs/heads/evil"}),
        )
        .claim_view(FederatedWorkloadSource::GitHubActionsOidc)
        .is_err()
    );
    assert!(
        token(
            "project_path:org/app:ref_type:branch:ref:main",
            json!({"project_path": "org/app", "ref_type": "tag"}),
        )
        .claim_view(FederatedWorkloadSource::GitLabOidc)
        .is_err()
    );
    assert!(
        token(
            "project_path:org/app:ref_type:branch:ref:main",
            json!({"project_path": "org/app", "ref": "other"}),
        )
        .claim_view(FederatedWorkloadSource::GitLabOidc)
        .is_err()
    );
}
