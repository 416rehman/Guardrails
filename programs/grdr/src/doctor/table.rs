// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Single declarative section table for `grdr doctor` (FR3 / DP3).
//! Adding a new check is a table row plus one probe function without changing the report shape.

use crate::doctor::model::{AssuranceRequirement, DoctorSectionSpec};
use crate::doctor::probes_core::{probe_daemon, probe_hooks, probe_profile, probe_service};
use crate::doctor::probes_crypto::probe_crypto;
use crate::doctor::probes_enrolment::probe_enrolment;
use crate::doctor::probes_env::{probe_net, probe_processes, probe_telemetry, probe_updates};
use crate::doctor::probes_install::probe_install;

pub const DOCTOR_SECTIONS: &[DoctorSectionSpec] = &[
    DoctorSectionSpec {
        id: "service",
        aliases: &["svc"],
        title: "OS Service",
        protected_requirement: AssuranceRequirement::Required,
        user_requirement: AssuranceRequirement::RequiredWhenConfigured,
        probe: probe_service,
    },
    DoctorSectionSpec {
        id: "daemon",
        aliases: &["ipc"],
        title: "Daemon IPC",
        protected_requirement: AssuranceRequirement::Required,
        user_requirement: AssuranceRequirement::Required,
        probe: probe_daemon,
    },
    DoctorSectionSpec {
        id: "profile",
        aliases: &["tamper"],
        title: "Install Profile & Tamper Grade",
        protected_requirement: AssuranceRequirement::Required,
        user_requirement: AssuranceRequirement::Required,
        probe: probe_profile,
    },
    DoctorSectionSpec {
        id: "enrolment",
        aliases: &["enrollment", "server"],
        title: "Enrolment & Server Reachability",
        protected_requirement: AssuranceRequirement::RequiredWhenConfigured,
        user_requirement: AssuranceRequirement::RequiredWhenConfigured,
        probe: probe_enrolment,
    },
    DoctorSectionSpec {
        id: "hooks",
        aliases: &["hook", "agents"],
        title: "Agent Hook Health",
        protected_requirement: AssuranceRequirement::RequiredWhenConfigured,
        user_requirement: AssuranceRequirement::RequiredWhenConfigured,
        probe: probe_hooks,
    },
    DoctorSectionSpec {
        id: "updates",
        aliases: &["update", "versions"],
        title: "Update Authority & Versions",
        protected_requirement: AssuranceRequirement::RequiredWhenConfigured,
        user_requirement: AssuranceRequirement::AdvisoryOnly,
        probe: probe_updates,
    },
    DoctorSectionSpec {
        id: "install",
        aliases: &["installation", "method"],
        title: "Install Method & Update Authority",
        protected_requirement: AssuranceRequirement::AdvisoryOnly,
        user_requirement: AssuranceRequirement::AdvisoryOnly,
        probe: probe_install,
    },
    DoctorSectionSpec {
        id: "net",
        aliases: &["network", "egress"],
        title: "Network Mode & Egress",
        protected_requirement: AssuranceRequirement::RequiredWhenConfigured,
        user_requirement: AssuranceRequirement::RequiredWhenConfigured,
        probe: probe_net,
    },
    DoctorSectionSpec {
        id: "crypto",
        aliases: &["fips"],
        title: "Cryptographic Module",
        protected_requirement: AssuranceRequirement::RequiredWhenConfigured,
        user_requirement: AssuranceRequirement::RequiredWhenConfigured,
        probe: probe_crypto,
    },
    DoctorSectionSpec {
        id: "telemetry",
        aliases: &["windows-telemetry"],
        title: "Platform Telemetry Exposure",
        protected_requirement: AssuranceRequirement::AdvisoryOnly,
        user_requirement: AssuranceRequirement::AdvisoryOnly,
        probe: probe_telemetry,
    },
    DoctorSectionSpec {
        id: "processes",
        aliases: &["proc", "inventory"],
        title: "Active Coding-Agent Processes",
        protected_requirement: AssuranceRequirement::AdvisoryOnly,
        user_requirement: AssuranceRequirement::AdvisoryOnly,
        probe: probe_processes,
    },
];

#[must_use]
pub fn resolve_section_spec(raw: &str) -> Option<&'static DoctorSectionSpec> {
    let needle = raw.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }
    DOCTOR_SECTIONS.iter().find(|spec| {
        spec.id == needle
            || spec
                .aliases
                .iter()
                .any(|alias| alias.eq_ignore_ascii_case(&needle))
    })
}

#[must_use]
pub fn supported_section_ids() -> Vec<&'static str> {
    DOCTOR_SECTIONS.iter().map(|spec| spec.id).collect()
}
