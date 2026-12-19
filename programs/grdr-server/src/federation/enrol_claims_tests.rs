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
    let view = claims.claim_view(FederatedWorkloadSource::GitHubActionsOidc);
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
    let view = claims.claim_view(FederatedWorkloadSource::KubernetesOidc);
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
            json!({"email": "builder@proj-1.iam.gserviceaccount.com"}),
            ("proj-1", "builder"),
            ("builder", "builder"),
        ),
    ];
    for (source, sub, extra, (good_scope, good_workload), (bad_scope, bad_workload)) in cases {
        let view = token(sub, extra).claim_view(source);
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
fn repository_hosts_bind_the_repository_and_a_subject_segment() {
    let view = token(
        "repo:org/app:ref:refs/heads/main",
        json!({"repository": "org/app"}),
    )
    .claim_view(FederatedWorkloadSource::GitHubActionsOidc);
    let source = FederatedWorkloadSource::GitHubActionsOidc;
    assert!(view.binds(source, &claim(source, "org/app", "main")));
    assert!(!view.binds(source, &claim(source, "evil/prod", "main")));
    assert!(!view.binds(source, &claim(source, "org/app", "release")));
}
