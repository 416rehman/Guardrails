// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The read-only half of `grdr init`: what is on this machine, what Guardrails watches, and what
//! leaves the machine. Nothing here writes.

use grdr_agents::discover_local_agents;
use grdr_model::{DecisionReceipt, DiscoveryReport, InstallProfile, Verdict};
use grdr_ports::LocalFsPort;
use serde::Serialize;

use crate::cli_commands::{PRIVACY_CAPTURE_SCOPE, PRIVACY_RETENTION_DAYS};
use crate::cli_inspect::{default_data_dir, load_local_receipts};
use crate::egress::{EgressCliArgs, EgressDestination, evaluate_egress};
use crate::egress_config::resolve_cli_egress_options;

/// Receipts already on this device, counted by what Guardrails decided or would have decided.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionTally {
    pub sessions: usize,
    pub blocked: usize,
    pub asked: usize,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Watches {
    pub capture: &'static str,
    pub retention_days: u16,
}

#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "state",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub(crate) enum EgressView {
    Destinations {
        destinations: Vec<EgressDestination>,
    },
    Unavailable {
        message: String,
    },
}

pub(crate) struct Scan {
    pub report: DiscoveryReport,
    pub sessions: SessionTally,
    pub watches: Watches,
    pub egress: EgressView,
}

pub(crate) fn gather(profile: InstallProfile, fs: &dyn LocalFsPort) -> Scan {
    Scan {
        report: discover_local_agents(profile, "grdr-hook", fs),
        sessions: load_local_receipts(&default_data_dir())
            .map_or_else(|_| SessionTally::default(), |receipts| tally(&receipts)),
        watches: Watches {
            capture: PRIVACY_CAPTURE_SCOPE,
            retention_days: PRIVACY_RETENTION_DAYS,
        },
        egress: egress_view(),
    }
}

fn egress_view() -> EgressView {
    match resolve_cli_egress_options(EgressCliArgs::default())
        .and_then(|opts| evaluate_egress(&opts))
    {
        Ok(report) => EgressView::Destinations {
            destinations: report.destinations,
        },
        Err(err) => EgressView::Unavailable {
            message: err.to_string(),
        },
    }
}

fn tally(receipts: &[DecisionReceipt]) -> SessionTally {
    let mut sessions: Vec<&str> = receipts.iter().map(|r| r.session_id.as_str()).collect();
    sessions.sort_unstable();
    sessions.dedup();
    let count = |wanted: Verdict| {
        receipts
            .iter()
            .filter(|r| r.would_be.unwrap_or(r.verdict) == wanted)
            .count()
    };
    SessionTally {
        sessions: sessions.len(),
        blocked: count(Verdict::Deny),
        asked: count(Verdict::StepUp),
    }
}
