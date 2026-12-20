// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! STIX/MISP TLP marking and warninglist helpers (`docs/design/14`).

use std::collections::BTreeSet;

use serde_json::Value;

use crate::record::TlpLevel;

pub(crate) const STIX_TLP_RED_V1_ID: &str =
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed";
pub(crate) const STIX_TLP_RED_V2_ID: &str =
    "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1";
const STIX_TLP_WHITE_V1_ID: &str = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9";
const STIX_TLP_CLEAR_V2_ID: &str = "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487";
pub(crate) const STIX_TLP_GREEN_V1_ID: &str =
    "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da";
pub(crate) const STIX_TLP_GREEN_V2_ID: &str =
    "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb";
const STIX_TLP_AMBER_V1_ID: &str = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82";
const STIX_TLP_AMBER_V2_ID: &str = "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421";
pub(crate) const STIX_TLP_AMBER_STRICT_V2_ID: &str =
    "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003";

pub(crate) fn tlp_marking_ref(tlp: TlpLevel) -> &'static str {
    match tlp {
        TlpLevel::Clear => STIX_TLP_CLEAR_V2_ID,
        TlpLevel::Green => STIX_TLP_GREEN_V2_ID,
        TlpLevel::Amber => STIX_TLP_AMBER_V2_ID,
        TlpLevel::AmberStrict => STIX_TLP_AMBER_STRICT_V2_ID,
    }
}

pub(crate) fn extract_stix_tlp_level(obj: &Value, all_objects: &[Value]) -> Option<TlpLevel> {
    let mut strictest: Option<TlpLevel> = None;
    let mut consider = |raw: &str| {
        if let Some(level) = resolve_tlp_ref(raw, all_objects) {
            strictest = Some(strictest.map_or(level, |cur| cur.max(level)));
        }
    };
    if let Some(refs) = obj.get("object_marking_refs").and_then(Value::as_array) {
        for r in refs {
            if let Some(id) = r.as_str() {
                consider(id);
            }
        }
    }
    if let Some(marks) = obj.get("granular_markings").and_then(Value::as_array) {
        for m in marks {
            if let Some(id) = m.get("marking_ref").and_then(Value::as_str) {
                consider(id);
            }
        }
    }
    strictest
}

fn resolve_tlp_ref(raw: &str, all_objects: &[Value]) -> Option<TlpLevel> {
    let low = raw.trim().to_ascii_lowercase();
    match low.as_str() {
        STIX_TLP_CLEAR_V2_ID | STIX_TLP_WHITE_V1_ID | "tlp:clear" | "tlp:white" => {
            Some(TlpLevel::Clear)
        }
        STIX_TLP_GREEN_V1_ID | STIX_TLP_GREEN_V2_ID | "tlp:green" => Some(TlpLevel::Green),
        STIX_TLP_AMBER_V1_ID | STIX_TLP_AMBER_V2_ID | "tlp:amber" => Some(TlpLevel::Amber),
        STIX_TLP_AMBER_STRICT_V2_ID | "tlp:amber+strict" => Some(TlpLevel::AmberStrict),
        _ => {
            let def = all_objects.iter().find(|o| {
                o.get("type").and_then(Value::as_str).map(str::trim) == Some("marking-definition")
                    && o.get("id")
                        .and_then(Value::as_str)
                        .is_some_and(|oid| oid.trim().eq_ignore_ascii_case(&low))
            })?;
            let level = def
                .get("definition")
                .and_then(|d| d.get("tlp"))
                .and_then(Value::as_str)?;
            match level.trim().to_ascii_lowercase().as_str() {
                "clear" | "white" | "tlp:clear" | "tlp:white" => Some(TlpLevel::Clear),
                "green" | "tlp:green" => Some(TlpLevel::Green),
                "amber" | "tlp:amber" => Some(TlpLevel::Amber),
                "amber+strict" | "tlp:amber+strict" => Some(TlpLevel::AmberStrict),
                _ => None,
            }
        }
    }
}

pub(crate) fn collect_tlp_red_marking_ids(objects: &[Value]) -> BTreeSet<String> {
    let mut ids = BTreeSet::from([STIX_TLP_RED_V1_ID.to_owned(), STIX_TLP_RED_V2_ID.to_owned()]);
    for obj in objects {
        if obj.get("type").and_then(Value::as_str).map(str::trim) != Some("marking-definition") {
            continue;
        }
        let Some(id) = obj.get("id").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        if id.is_empty() {
            continue;
        }
        let is_tlp_red_def = obj
            .get("definition")
            .and_then(|d| d.get("tlp"))
            .and_then(Value::as_str)
            .is_some_and(|t| {
                let trimmed = t.trim();
                trimmed.eq_ignore_ascii_case("red") || trimmed.eq_ignore_ascii_case("tlp:red")
            });
        let is_named_red = obj
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|n| n.trim().eq_ignore_ascii_case("tlp:red"));
        if is_tlp_red_def || is_named_red {
            ids.insert(id.to_ascii_lowercase());
        }
    }
    ids
}

fn is_tlp_red_ref(raw: &str, tlp_red_ids: &BTreeSet<String>) -> bool {
    let low = raw.trim().to_ascii_lowercase();
    low == "tlp:red" || tlp_red_ids.contains(&low)
}

pub(crate) fn stix_obj_has_tlp_red(obj: &Value, tlp_red_ids: &BTreeSet<String>) -> bool {
    let ref_hit = obj
        .get("object_marking_refs")
        .and_then(Value::as_array)
        .is_some_and(|refs| {
            refs.iter()
                .any(|r| r.as_str().is_some_and(|s| is_tlp_red_ref(s, tlp_red_ids)))
        });
    let granular_hit = obj
        .get("granular_markings")
        .and_then(Value::as_array)
        .is_some_and(|marks| {
            marks.iter().any(|m| {
                m.get("marking_ref")
                    .and_then(Value::as_str)
                    .is_some_and(|s| is_tlp_red_ref(s, tlp_red_ids))
            })
        });
    let label_hit = obj
        .get("labels")
        .and_then(Value::as_array)
        .is_some_and(|labels| {
            labels.iter().any(|l| {
                l.as_str()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("tlp:red"))
            })
        });
    ref_hit || granular_hit || label_hit || has_tlp_red(obj)
}

pub(crate) fn has_warninglist_tag(node: &Value) -> bool {
    node.get("Tag")
        .and_then(Value::as_array)
        .is_some_and(|tags| {
            tags.iter().any(|t| {
                t.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.to_ascii_lowercase().contains("warninglist"))
            })
        })
}

pub(crate) fn has_tlp_red(node: &Value) -> bool {
    node.get("Tag")
        .and_then(Value::as_array)
        .is_some_and(|tags| {
            tags.iter().any(|t| {
                t.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("tlp:red"))
            })
        })
}
