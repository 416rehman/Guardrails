// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The goldens `grdr-schema` commits for each kit event class must satisfy the vendored OCSF
//! class schemas, so the mapper's output is checked against the standard, not only against itself.

use std::fs;
use std::path::PathBuf;

use serde_json::Value;

use crate::ocsf_schema_check::validate_event;

const VERSIONS: [&str; 2] = ["1.9.0", "1.3.0"];

fn golden_dir(version: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../grdr-schema/tests/kit/golden")
        .join(format!("ocsf-{version}"))
}

#[test]
fn every_kit_golden_satisfies_the_vendored_ocsf_schema() {
    let mut broken = Vec::new();
    for version in VERSIONS {
        let entries = fs::read_dir(golden_dir(version)).expect("golden directory");
        let mut checked = 0_usize;
        for entry in entries {
            let path = entry.expect("golden entry").path();
            let text = fs::read_to_string(&path).expect("golden file");
            let event: Value = serde_json::from_str(&text).expect("golden is JSON");
            assert_eq!(event["metadata"]["version"], version, "{}", path.display());
            if let Err(problems) = validate_event(&event) {
                broken.push(format!("{}: {problems:?}", path.display()));
            }
            checked += 1;
        }
        assert!(
            checked >= 20,
            "OCSF {version}: only {checked} goldens found"
        );
    }
    assert!(
        broken.is_empty(),
        "goldens break the OCSF schema:\n{}",
        broken.join("\n")
    );
}
