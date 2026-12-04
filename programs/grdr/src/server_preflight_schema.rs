// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::SchemaStatus;
use grdr_rel_sqlite::SqliteRelationalStore;

use crate::server_preflight::probe_types::{
    CheckOutcome, PreflightCheck, PreflightOptions, mk_check,
};

const CHECK_ID: &str = "PF-13";
const CHECK_NAME: &str = "relational_schema";

pub(super) fn check_embedded_schema(opts: &PreflightOptions<'_>) -> Option<PreflightCheck> {
    Some(schema_check(SqliteRelationalStore::inspect_file(
        &opts.data_dir?.join("relational.sqlite3"),
    )))
}

pub(super) fn schema_check(status: Result<SchemaStatus, CodedError>) -> PreflightCheck {
    match status {
        Ok(status) => match status.ensure_runnable() {
            Ok(()) => mk_check(
                CHECK_ID,
                CHECK_NAME,
                CheckOutcome::Pass,
                describe(&status),
                None,
                None,
            ),
            Err(err) => mk_check(
                CHECK_ID,
                CHECK_NAME,
                CheckOutcome::Fail,
                describe(&status),
                Some(err.code),
                Some(&err.next_step),
            ),
        },
        Err(err) => mk_check(
            CHECK_ID,
            CHECK_NAME,
            CheckOutcome::Fail,
            format!("Could not read the schema ledger: {}", err.message),
            Some(err.code),
            Some(&err.next_step),
        ),
    }
}

fn describe(status: &SchemaStatus) -> String {
    let names = |items: Vec<String>| {
        if items.is_empty() {
            "none".to_string()
        } else {
            items.join(", ")
        }
    };
    format!(
        "Schema version {} (this release knows {}, the database needs {}). Applied: {}. Pending: {}. Unknown to this release: {}.",
        status.database_version,
        status.known_version,
        status.required_version,
        names(status.applied.iter().map(|m| m.name.clone()).collect()),
        names(
            status
                .pending
                .iter()
                .map(|m| format!("{} ({})", m.name, m.phase.as_str()))
                .collect()
        ),
        names(status.unknown.iter().map(|m| m.name.clone()).collect()),
    )
}
