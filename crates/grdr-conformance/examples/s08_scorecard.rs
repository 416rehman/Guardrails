// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::error::Error;
use std::io::{self, BufReader};

use grdr_conformance::{ConformanceError, HostScenarioSuite, S08Scorecard, evaluate_host_suite};
use grdr_schema::limits::load_embedded_limits;

fn main() -> Result<(), Box<dyn Error>> {
    let suites: Vec<HostScenarioSuite> =
        serde_json::from_reader(BufReader::new(io::stdin().lock()))?;
    if suites.is_empty() {
        return Err(scorecard_error("expected at least one recorded host suite").into());
    }

    let thresholds = load_embedded_limits()?.endpoint.attribution;
    let mut cells = BTreeSet::new();
    let mut rows = Vec::with_capacity(suites.len());
    for suite in &suites {
        let cell = (
            suite.agent_id.to_ascii_lowercase(),
            suite.surface.to_ascii_lowercase(),
            suite.shared_host.to_ascii_lowercase(),
            suite.platform,
        );
        if !cells.insert(cell) {
            return Err(
                scorecard_error("duplicate suite for one agent, host, surface and OS").into(),
            );
        }
        rows.push(evaluate_host_suite(suite, &thresholds)?);
    }
    serde_json::to_writer_pretty(io::stdout().lock(), &S08Scorecard { thresholds, rows })?;
    Ok(())
}

fn scorecard_error(detail: &str) -> ConformanceError {
    ConformanceError::ScenarioFailed {
        scenario_id: "S08-SCORECARD".into(),
        detail: detail.into(),
    }
}
