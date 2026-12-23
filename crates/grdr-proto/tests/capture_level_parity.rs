// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The wire enum of the capture level agrees with `capture.toml`, the one definition of it.

use grdr_proto::canonical::common_types::capture_level_serde;
use grdr_schema::capture::{CAPTURE_LEVELS, CaptureLevel};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Carrier {
    #[serde(with = "capture_level_serde")]
    level: i32,
}

fn carrier(level: i32) -> Carrier {
    Carrier { level }
}

#[test]
fn every_capture_level_has_its_rank_as_the_wire_number_and_its_name_on_the_wire() {
    for spec in CAPTURE_LEVELS {
        let level = CaptureLevel::from_name(spec.name).expect("a level of capture.toml");
        assert_eq!(level.rank(), spec.rank, "{}", spec.name);
        let json = serde_json::to_string(&carrier(i32::from(spec.rank))).expect("encode");
        assert_eq!(
            json,
            format!(
                r#"{{"level":"CAPTURE_LEVEL_{}"}}"#,
                spec.name.to_ascii_uppercase()
            )
        );
        let by_name: Carrier = serde_json::from_str(&format!(r#"{{"level":"{}"}}"#, spec.name))
            .expect("the wire name decodes");
        assert_eq!(by_name.level, i32::from(spec.rank));
    }
}

#[test]
fn a_name_outside_capture_toml_does_not_decode() {
    for name in ["structural", "CAPTURE_LEVEL_STRUCTURAL", "metadata-only"] {
        let json = format!(r#"{{"level":"{name}"}}"#);
        assert!(serde_json::from_str::<Carrier>(&json).is_err(), "{name}");
    }
}
