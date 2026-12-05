// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::{Read, Write};

use grdr_server_config::state_layout::{CODE_IMPORT_UNFINISHED, IMPORT_LEASE};

use crate::server_preflight::pg_scram::query_pg_rows;
use crate::server_preflight::probe_types::{
    ErrCodeSlot, PreflightThresholds, ProbeOutcomeKind, RawProbeResult,
};

const VERSION_SQL: &str = "SHOW server_version_num";
const VERSION_NUM_PER_MAJOR: u32 = 10_000;
const CHECK: &str = "postgres_server_version";
const IMPORT_CHECK: &str = "postgres_unfinished_import";

/// Refuses a database an embedded import is still writing; the cluster refuses to start on it.
pub(super) fn probe_unfinished_import(
    io: &mut (impl Read + Write),
    thresholds: &PreflightThresholds,
) -> RawProbeResult {
    let sql = format!(
        "SELECT holder FROM grdr_job_lease WHERE name = '{IMPORT_LEASE}' AND holder IS NOT NULL \
         AND expiry > floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint"
    );
    evaluate_unfinished_import(query_pg_rows(io, &sql, thresholds))
}

pub(super) fn evaluate_unfinished_import(
    rows: Result<Vec<Vec<Option<String>>>, String>,
) -> RawProbeResult {
    let finding = |kind, err_slot, detail, remedy| RawProbeResult {
        id: "PF-06",
        name: IMPORT_CHECK,
        kind,
        err_slot,
        detail,
        remedy,
    };
    match rows {
        Ok(rows) => match rows
            .into_iter()
            .next()
            .and_then(|r| r.into_iter().next().flatten())
        {
            None => finding(
                ProbeOutcomeKind::Pass,
                ErrCodeSlot::None,
                "No embedded import is in progress in this database.".into(),
                None,
            ),
            Some(holder) => finding(
                ProbeOutcomeKind::Fail,
                ErrCodeSlot::PgConfig,
                format!(
                    "[{CODE_IMPORT_UNFINISHED}] An embedded import into this database has not finished ({holder})."
                ),
                Some(
                    "Finish it with `grdr server migrate --resume` from the same embedded directory.",
                ),
            ),
        },
        Err(detail) => finding(
            ProbeOutcomeKind::Fail,
            ErrCodeSlot::PgConfig,
            format!("Could not read the import lease; apply the schema first: {detail}"),
            Some("Run `grdr server migrate --schema` against this database."),
        ),
    }
}

/// Confirms the server runs the PostgreSQL major named in `contracts/support.toml`; older
/// and untested newer majors are both refused.
pub(super) fn probe_postgres_version(
    io: &mut (impl Read + Write),
    thresholds: &PreflightThresholds,
) -> RawProbeResult {
    let required = match grdr_compat::load_embedded_support_contract() {
        Ok(contract) => contract.platform.postgresql_major,
        Err(err) => {
            return result(
                ProbeOutcomeKind::Fail,
                ErrCodeSlot::PgConfig,
                format!("The embedded support contract failed to load: {err}"),
                Some("Rebuild grdr from a tree with a valid contracts/support.toml."),
            );
        }
    };
    evaluate_server_version(query_pg_rows(io, VERSION_SQL, thresholds), required)
}

pub(super) fn evaluate_server_version(
    rows: Result<Vec<Vec<Option<String>>>, String>,
    required_major: u32,
) -> RawProbeResult {
    let raw = match rows {
        Ok(rows) => rows
            .into_iter()
            .next()
            .and_then(|r| r.into_iter().next().flatten()),
        Err(detail) => {
            return result(
                ProbeOutcomeKind::Fail,
                ErrCodeSlot::PgTcp,
                detail,
                Some("Check PostgreSQL connectivity and the runtime role's login."),
            );
        }
    };
    let Some(num) = raw.as_deref().and_then(|v| v.trim().parse::<u32>().ok()) else {
        return result(
            ProbeOutcomeKind::Fail,
            ErrCodeSlot::PgConfig,
            "PostgreSQL did not report a numeric server_version_num.".into(),
            Some("Connect to a PostgreSQL server rather than a proxy that hides its version."),
        );
    };
    let major = num / VERSION_NUM_PER_MAJOR;
    match major.cmp(&required_major) {
        std::cmp::Ordering::Less => result(
            ProbeOutcomeKind::Fail,
            ErrCodeSlot::PgConfig,
            format!("PostgreSQL {major} is older than the supported PostgreSQL {required_major}."),
            Some("Upgrade the database to the supported PostgreSQL major version."),
        ),
        std::cmp::Ordering::Greater => result(
            ProbeOutcomeKind::Fail,
            ErrCodeSlot::PgConfig,
            format!(
                "PostgreSQL {major} has not been tested; this release supports PostgreSQL {required_major}."
            ),
            Some(
                "Run the tested PostgreSQL major version, or upgrade Guardrails to a release that supports this one.",
            ),
        ),
        std::cmp::Ordering::Equal => result(
            ProbeOutcomeKind::Pass,
            ErrCodeSlot::None,
            format!("PostgreSQL {major} is the supported PostgreSQL {required_major}."),
            None,
        ),
    }
}

fn result(
    kind: ProbeOutcomeKind,
    err_slot: ErrCodeSlot,
    detail: String,
    remedy: Option<&'static str>,
) -> RawProbeResult {
    RawProbeResult {
        id: "PF-06",
        name: CHECK,
        kind,
        err_slot,
        detail,
        remedy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(v: &str) -> Result<Vec<Vec<Option<String>>>, String> {
        Ok(vec![vec![Some(v.to_string())]])
    }

    #[test]
    fn server_version_accepts_supported_major_and_refuses_older_or_unknown() {
        assert_eq!(
            evaluate_server_version(row("180001"), 18).kind,
            ProbeOutcomeKind::Pass
        );
        let newer = evaluate_server_version(row("190000"), 18);
        assert_eq!(newer.kind, ProbeOutcomeKind::Fail);
        assert!(newer.detail.contains("not been tested"));
        let old = evaluate_server_version(row("170005"), 18);
        assert_eq!(old.kind, ProbeOutcomeKind::Fail);
        assert!(old.detail.contains("PostgreSQL 17"));
        assert_eq!(
            evaluate_server_version(row("x"), 18).kind,
            ProbeOutcomeKind::Fail
        );
        assert_eq!(
            evaluate_server_version(Ok(Vec::new()), 18).kind,
            ProbeOutcomeKind::Fail
        );
        assert_eq!(
            evaluate_server_version(Err("password authentication failed".into()), 18).kind,
            ProbeOutcomeKind::Fail
        );
    }

    #[test]
    fn unfinished_import_lease_fails_preflight() {
        assert_eq!(
            evaluate_unfinished_import(Ok(Vec::new())).kind,
            ProbeOutcomeKind::Pass
        );
        let held = evaluate_unfinished_import(row("migrate:abc"));
        assert_eq!(held.kind, ProbeOutcomeKind::Fail);
        assert!(held.detail.contains(CODE_IMPORT_UNFINISHED));
        assert_eq!(
            evaluate_unfinished_import(Err("relation does not exist".into())).kind,
            ProbeOutcomeKind::Fail
        );
    }
}
