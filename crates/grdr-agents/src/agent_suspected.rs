// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Pass 3 outcome for a program no catalogue entry names: the advisory fact `discovery.agent_suspected`
//! and the triage finding it raises (`docs/design/05` section 5).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use grdr_discover::discover::{
    BehaviorVerdict, BehavioralAssessment, DiscoveryAdvisoryFact, IdentityHints, ProgramIdentity,
};

use crate::catalogue::AgentCatalogue;
use crate::parse::redact_executable_path;
use crate::triage::{TriageItem, triage_finding_from_assessment};
use crate::windows_process_parse::WindowsProcessEntry;

/// Where an advisory fact comes from. A heuristic fact reads as absent in Cedar (`D-09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FactOrigin {
    Heuristic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryFactRecord {
    pub fact_id: String,
    pub origin: FactOrigin,
    pub policy_readable: bool,
    pub process_name: String,
}

/// One uncatalogued program the classifier judged an agent, with the fact and identity a triage
/// finding is built from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspectedProgram {
    pub fact: AdvisoryFactRecord,
    pub identity: ProgramIdentity,
    pub assessment: BehavioralAssessment,
    pub executable_path: String,
}

impl SuspectedProgram {
    /// The triage finding for this program on one device of one organisation.
    #[must_use]
    pub fn triage_finding(&self, org_id: &str, device_id: &str) -> Option<TriageItem> {
        triage_finding_from_assessment(org_id, device_id, &self.identity, &self.assessment)
    }
}

/// Whether the catalogue already names this program, by agent name or by command.
fn catalogue_knows(catalogue: &AgentCatalogue, process_name: &str) -> bool {
    let bare = |name: &str| {
        name.trim()
            .to_ascii_lowercase()
            .trim_end_matches(".exe")
            .to_owned()
    };
    let wanted = bare(process_name);
    catalogue.resolve(&wanted).is_some()
        || catalogue.agents().iter().any(|manifest| {
            manifest
                .routes
                .binaries
                .iter()
                .chain(&manifest.routes.windows_exes)
                .any(|command| bare(command) == wanted)
        })
}

/// One finding per uncatalogued program whose behaviour reached `agent-suspected` or above.
#[must_use]
pub(crate) fn suspected_programs(
    assessments: &[BehavioralAssessment],
    catalogued_processes: &BTreeSet<String>,
    catalogue: &AgentCatalogue,
    processes: &[WindowsProcessEntry],
) -> Vec<SuspectedProgram> {
    let mut seen = BTreeSet::new();
    assessments
        .iter()
        .filter(|assessment| {
            matches!(
                assessment.verdict,
                BehaviorVerdict::AgentSuspected | BehaviorVerdict::AgentClassified
            )
        })
        .filter_map(|assessment| {
            let key = assessment.process_name.to_ascii_lowercase();
            let known = catalogued_processes.contains(&key) || catalogue_knows(catalogue, &key);
            if known || !seen.insert(key.clone()) {
                return None;
            }
            let executable_path = processes
                .iter()
                .find(|proc_entry| proc_entry.image_name.eq_ignore_ascii_case(&key))
                .and_then(|proc_entry| proc_entry.executable_path.as_deref())
                .map(redact_executable_path)
                .unwrap_or_default();
            let identity = ProgramIdentity::from_hints(&IdentityHints {
                executable_path: executable_path.clone(),
                ..IdentityHints::default()
            });
            let fact = DiscoveryAdvisoryFact::AgentSuspected;
            Some(SuspectedProgram {
                fact: AdvisoryFactRecord {
                    fact_id: fact.fact_id().to_owned(),
                    origin: FactOrigin::Heuristic,
                    policy_readable: fact.is_policy_readable(),
                    process_name: assessment.process_name.clone(),
                },
                identity,
                assessment: assessment.clone(),
                executable_path,
            })
        })
        .collect()
}
