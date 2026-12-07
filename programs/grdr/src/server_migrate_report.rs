// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fmt::Write as _;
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
    /// Organisations whose moved egress settings let destinations reach internal ranges, which
    /// were chosen for the embedded host's network, for the operator to review.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub internal_egress: Vec<InternalEgressReport>,
    /// Secret store references used by moved destinations and the exact cluster host
    /// environment variables required for each destination to keep delivering.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub destination_secrets: Vec<DestinationSecretReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DestinationSecretReport {
    pub organisation: String,
    pub destination: String,
    pub store: String,
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub openbao_entry: Option<String>,
    pub env_vars: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InternalEgressReport {
    pub organisation: String,
    /// `allowed_internal_ranges`, as CIDR.
    pub ranges: Vec<String>,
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
        print!("{}", format_human(report));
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

pub(super) fn format_human(report: &MigrationReport) -> String {
    let mut out = String::new();
    let verb = if report.dry_run {
        "Would migrate"
    } else {
        "Migrated"
    };
    let _ = writeln!(
        out,
        "{verb} the embedded server into `{}` ({} organisations). State: {}. Object store: {}.",
        report.target_profile,
        report.organisations_migrated,
        report.state_dir,
        report.object_store_dir
    );
    for record in &report.verification {
        if report.dry_run {
            let _ = writeln!(out, "  - {}: {} items", record.item, record.source_count);
        } else {
            let _ = writeln!(
                out,
                "  - {}: {} items verified ({} {})",
                record.item,
                record.target_count,
                record.digest_algorithm.label(),
                record.target_digest
            );
        }
    }
    if let Some(signing) = &report.delivery_signing {
        let key = match (&signing.key_id, &signing.public_key_b64) {
            (Some(id), Some(public)) => format!("the cluster's delivery key `{id}` ({public})"),
            _ => "the cluster's delivery key, shown when the migration runs".to_string(),
        };
        let _ = writeln!(
            out,
            "Signed webhooks are signed with {key} from now on; receivers that pin the embedded server's key must trust it: {}.",
            signing.destinations.join(", ")
        );
    }
    if !report.internal_egress.is_empty() {
        let orgs: Vec<String> = report
            .internal_egress
            .iter()
            .map(|egress| format!("{} ({})", egress.organisation, egress.ranges.join(", ")))
            .collect();
        let _ = writeln!(
            out,
            "Export destinations may reach these internal ranges, chosen for the embedded server's network; check they do not cover the cluster's own services (PostgreSQL, NATS, OpenBao, cloud metadata): {}.",
            orgs.join("; ")
        );
    }
    if !report.destination_secrets.is_empty() {
        let _ = writeln!(
            out,
            "Cluster hosts need these export destination secrets configured before delivering:"
        );
        for entry in &report.destination_secrets {
            let target = match entry.openbao_entry.as_deref() {
                Some(openbao_entry) => {
                    format!(
                        " -> OpenBao entry `{openbao_entry}` via {}",
                        entry.env_vars.join(", ")
                    )
                }
                None if !entry.env_vars.is_empty() => format!(" -> {}", entry.env_vars.join(", ")),
                None => String::new(),
            };
            let _ = writeln!(
                out,
                "  - {}/{} ({} key `{}`{target})",
                entry.organisation, entry.destination, entry.store, entry.key
            );
        }
    }
    out
}
