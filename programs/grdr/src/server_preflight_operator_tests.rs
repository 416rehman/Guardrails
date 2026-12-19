// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Preflight judges the Operator Plane's database login: it must be given, and it must be the
//! `grdr_operator` role on the application's database.

use grdr_rel_postgres::CODE_PG_CONFIG;

use super::probe_types::PreflightCheck;
use super::{CheckOutcome, PreflightOptions, build_preflight_report};

const CHECK: &str = "postgres_operator_dsn";
const APPLICATION: &str = "postgres://grdr_runtime@pg.example.test:5432/grdr?sslmode=verify-full";

fn operator_check(operator_dsn: Option<&str>) -> PreflightCheck {
    let object_store_dir = std::env::temp_dir();
    let mut opts = PreflightOptions::for_profile("ha");
    opts.postgres_dsn = Some(APPLICATION);
    opts.operator_dsn = operator_dsn;
    opts.object_store_dir = Some(&object_store_dir);
    build_preflight_report(&opts)
        .checks
        .into_iter()
        .find(|check| check.name == CHECK)
        .unwrap_or_else(|| panic!("no {CHECK} check"))
}

#[test]
fn the_operator_login_is_required_and_must_be_the_operator_role() {
    let missing = operator_check(None);
    assert_eq!(missing.outcome, CheckOutcome::Fail);
    assert!(
        missing
            .detail
            .contains("Missing the operator PostgreSQL DSN")
    );

    for wrong in [
        APPLICATION,
        "postgres://someone@pg.example.test:5432/grdr?sslmode=verify-full",
        "postgres://grdr_operator@pg.example.test:5432/other?sslmode=verify-full",
        "postgres://grdr_operator@elsewhere.example.test:5432/grdr?sslmode=verify-full",
    ] {
        let check = operator_check(Some(wrong));
        assert_eq!(check.outcome, CheckOutcome::Fail, "{wrong}");
        assert_eq!(check.code.as_deref(), Some(CODE_PG_CONFIG), "{wrong}");
    }

    let ok = operator_check(Some(
        "postgres://grdr_operator@pg.example.test:5432/grdr?sslmode=verify-full",
    ));
    assert_eq!(ok.outcome, CheckOutcome::Pass, "{ok:?}");
}

#[test]
fn an_operator_login_is_not_judged_when_the_application_one_is_already_refused() {
    let object_store_dir = std::env::temp_dir();
    let mut opts = PreflightOptions::for_profile("ha");
    opts.postgres_dsn = Some("postgres://grdr_runtime@pg.example.test:5432/grdr?sslmode=disable");
    opts.operator_dsn = Some("postgres://grdr_operator@pg.example.test:5432/grdr?sslmode=disable");
    opts.object_store_dir = Some(&object_store_dir);
    let report = build_preflight_report(&opts);
    assert!(report.checks.iter().all(|check| check.name != CHECK));
}
