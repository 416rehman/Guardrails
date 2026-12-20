// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_compat::{
    CODE_COMPAT_UNKNOWN_RELEASE, ReleaseCatalogue, SemVer, UpgradePreflightEvaluation,
    UpgradePreflightStatus, evaluate_release_upgrade, parse_release_manifest,
};

const RUNNING: SemVer = SemVer::new(0, 1, 0);

fn manifest(version: &str, avoid: bool, schema_rev: u32, wire_major: u32) -> String {
    format!(
        r#"{{"schema_version":"grdr.release-manifest.v1","bundle_version":"{version}","channel":"stable","released_at":"2026-12-01T00:00:00Z","avoid":{avoid},"avoid_reason":"bad migration","wire_major":{wire_major},"schema_rev":{schema_rev},"commit":"x"}}"#
    )
}

fn catalogue(versions: &[&str]) -> ReleaseCatalogue {
    let mut cat = ReleaseCatalogue::default();
    for v in versions {
        publish(&mut cat, v, false, 1, 1);
    }
    cat
}

fn publish(
    cat: &mut ReleaseCatalogue,
    version: &str,
    avoid: bool,
    schema_rev: u32,
    wire_major: u32,
) {
    let record = parse_release_manifest(&manifest(version, avoid, schema_rev, wire_major));
    assert!(record.is_ok(), "{record:?}");
    if let Ok(record) = record {
        cat.insert(record);
    }
}

fn row<'a>(
    eval: &'a UpgradePreflightEvaluation,
    component: &str,
) -> Option<&'a grdr_compat::UpgradePreflightCheck> {
    eval.checks.iter().find(|c| c.component == component)
}

#[test]
fn two_minors_ahead_passes_and_three_names_the_intermediate_hop() {
    let cat = catalogue(&["0.3.0", "0.4.0"]);
    let two = evaluate_release_upgrade(&cat, RUNNING, SemVer::new(0, 3, 0), &[], true)
        .expect("catalogued target");
    assert!(two.overall_compatible, "{:?}", two.checks);

    let three = evaluate_release_upgrade(&cat, RUNNING, SemVer::new(0, 4, 0), &[], true)
        .expect("catalogued target");
    assert!(!three.overall_compatible);
    let path = row(&three, "upgrade-path").expect("row present");
    assert_eq!(path.status, UpgradePreflightStatus::Incompatible);
    assert!(path.remediation.contains("0.3.0"), "{}", path.remediation);
}

#[test]
fn a_release_outside_the_catalogue_is_refused() {
    let cat = catalogue(&["0.3.0"]);
    let err = evaluate_release_upgrade(&cat, RUNNING, SemVer::new(1, 9, 0), &[], true)
        .expect_err("not catalogued");
    assert_eq!(err.code(), CODE_COMPAT_UNKNOWN_RELEASE);
    let err = evaluate_release_upgrade(&cat, RUNNING, SemVer::new(0, 1, 1), &[], true)
        .expect_err("unreleased patch");
    assert_eq!(err.code(), CODE_COMPAT_UNKNOWN_RELEASE);
}

#[test]
fn each_fleet_version_is_reported_and_the_one_outside_the_window_blocks() {
    let cat = catalogue(&["0.5.0"]);
    let fleet = ["0.4.0", "0.1.0", "0.4.0"];
    let eval = evaluate_release_upgrade(
        &cat,
        SemVer::new(0, 4, 0),
        SemVer::new(0, 5, 0),
        &fleet,
        true,
    )
    .expect("catalogued target");
    let near = row(&eval, "daemon-fleet 0.4.0").expect("row present");
    assert_eq!(near.status, UpgradePreflightStatus::Compatible);
    assert!(near.warnings[0].starts_with("2 machine(s)"));
    let far = row(&eval, "daemon-fleet 0.1.0").expect("row present");
    assert_eq!(far.status, UpgradePreflightStatus::Incompatible);
    assert!(far.remediation.contains("0.3.0"), "{}", far.remediation);
    assert!(!eval.overall_compatible);
}

#[test]
fn an_unreadable_fleet_version_blocks_instead_of_passing() {
    let cat = catalogue(&["0.3.0"]);
    let eval = evaluate_release_upgrade(&cat, RUNNING, SemVer::new(0, 3, 0), &["dev"], true)
        .expect("catalogued target");
    assert_eq!(
        row(&eval, "daemon-fleet dev").expect("row present").status,
        UpgradePreflightStatus::Incompatible
    );
    assert!(!eval.overall_compatible);
}

#[test]
fn an_avoided_release_and_a_wire_change_block_and_a_schema_change_warns() {
    let mut cat = ReleaseCatalogue::default();
    publish(&mut cat, "0.2.0", true, 1, 1);
    publish(&mut cat, "0.3.0", false, 2, 1);
    publish(&mut cat, "0.2.1", false, 1, 2);

    let avoided =
        evaluate_release_upgrade(&cat, RUNNING, SemVer::new(0, 2, 0), &[], true).expect("ok");
    assert!(!avoided.overall_compatible);
    assert_eq!(
        row(&avoided, "release-catalogue")
            .expect("row present")
            .warnings,
        ["bad migration"]
    );

    let schema =
        evaluate_release_upgrade(&cat, RUNNING, SemVer::new(0, 3, 0), &[], true).expect("ok");
    assert!(schema.overall_compatible);
    assert_eq!(
        row(&schema, "schema").expect("row present").status,
        UpgradePreflightStatus::CompatibleWithWarnings
    );

    let wire =
        evaluate_release_upgrade(&cat, RUNNING, SemVer::new(0, 2, 1), &[], true).expect("ok");
    assert!(!wire.overall_compatible);
}

#[test]
fn a_manifest_with_the_wrong_schema_or_version_is_rejected() {
    assert!(
        parse_release_manifest(
            r#"{"schema_version":"other","bundle_version":"0.2.0","wire_major":1,"schema_rev":1}"#
        )
        .is_err()
    );
    assert!(parse_release_manifest(&manifest("not-a-version", false, 1, 1)).is_err());
    assert!(parse_release_manifest("{").is_err());
}
