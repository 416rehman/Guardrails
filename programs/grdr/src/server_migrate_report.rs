// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::ExitCode;

use serde::Serialize;

use crate::server_migrate::ParityRecord;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MigrationReport {
    pub target_profile: String,
    pub dry_run: bool,
    pub organisations_migrated: usize,
    pub state_dir: String,
    pub object_store_dir: String,
    pub verification: Vec<ParityRecord>,
    /// Present when signed-webhook destinations move: the cluster signs them with its own
    /// delivery key, so receivers that pin the embedded server's key must add this one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_signing: Option<DeliverySigningReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeliverySigningReport {
    /// `organisation/destination` of every signed-webhook destination that moved.
    pub destinations: Vec<String>,
    /// The cluster's delivery key; `None` on a dry run, which does not read the target.
    pub key_id: Option<String>,
    pub public_key_b64: Option<String>,
}

pub(super) fn print(report: &MigrationReport, json: bool) -> ExitCode {
    if !json {
        print_human(report);
        return ExitCode::SUCCESS;
    }
    match serde_json::to_string_pretty(report) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("GRDR-MIGRATE-0004: failed encoding migration report: {err}");
            ExitCode::FAILURE
        }
    }
}

fn print_human(report: &MigrationReport) {
    let verb = if report.dry_run {
        "Would migrate"
    } else {
        "Migrated"
    };
    println!(
        "{verb} the embedded server into `{}` ({} organisations). State: {}. Object store: {}.",
        report.target_profile,
        report.organisations_migrated,
        report.state_dir,
        report.object_store_dir
    );
    for record in &report.verification {
        if report.dry_run {
            println!("  - {}: {} items", record.item, record.source_count);
        } else {
            println!(
                "  - {}: {} items verified (sha256 {})",
                record.item, record.target_count, record.target_digest
            );
        }
    }
    if let Some(signing) = &report.delivery_signing {
        let key = match (&signing.key_id, &signing.public_key_b64) {
            (Some(id), Some(public)) => format!("the cluster's delivery key `{id}` ({public})"),
            _ => "the cluster's delivery key, shown when the migration runs".to_string(),
        };
        println!(
            "Signed webhooks are signed with {key} from now on; receivers that pin the embedded server's key must trust it: {}.",
            signing.destinations.join(", ")
        );
    }
}
