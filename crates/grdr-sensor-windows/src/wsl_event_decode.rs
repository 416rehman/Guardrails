// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Bounded decoder for event JSON sent by a WSL2 guest. Fields the host owns (`device_id`,
//! `device_name`, `control_point`, `provenance`, `workload`, and `wsl.*` attributes) are never
//! accepted from the guest, and collection/string caps reject heap-amplifying payloads during
//! deserialization.

use std::collections::BTreeMap;
use std::fmt;

use grdr_model::{
    ActionAttempt, ActionClass, ControlPoint, ProvenanceSource, SecondaryAction, SpanKind,
};
use grdr_windows_wire::wsl_stream::{
    MAX_GUEST_ATTR_KEY_BYTES, MAX_GUEST_ATTR_VALUE_BYTES, MAX_GUEST_ATTRIBUTES,
    MAX_GUEST_SECONDARY_ACTIONS, MAX_GUEST_SECONDARY_STRING_BYTES, MAX_GUEST_STRING_BYTES,
    WSL_GUEST_ATTR_PREFIX,
};
use jiff::Timestamp;
use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};

#[derive(Deserialize)]
struct BoundedSecondaryAction {
    #[serde(deserialize_with = "bounded_secondary_string")]
    command: String,
    action_class: ActionClass,
    #[serde(deserialize_with = "bounded_secondary_string")]
    target: String,
}

#[derive(Deserialize)]
struct GuestEvent {
    #[serde(deserialize_with = "bounded_string")]
    id: String,
    #[serde(deserialize_with = "bounded_string")]
    session_id: String,
    #[serde(deserialize_with = "bounded_string")]
    agent_name: String,
    action_class: ActionClass,
    #[serde(deserialize_with = "bounded_string")]
    target: String,
    #[serde(deserialize_with = "bounded_string")]
    summary: String,
    timestamp: Timestamp,
    #[serde(default, deserialize_with = "bounded_opt_string")]
    user_id: Option<String>,
    #[serde(default, deserialize_with = "bounded_opt_string")]
    user_display: Option<String>,
    #[serde(default)]
    turn_index: u32,
    #[serde(default, deserialize_with = "bounded_opt_string")]
    span_id: Option<String>,
    #[serde(default, deserialize_with = "bounded_opt_string")]
    parent_span_id: Option<String>,
    #[serde(default)]
    span_kind: SpanKind,
    #[serde(default)]
    duration_ms: u64,
    #[serde(default, deserialize_with = "bounded_secondary_actions")]
    secondary_actions: Vec<SecondaryAction>,
    #[serde(default, deserialize_with = "bounded_opt_string")]
    skill_used: Option<String>,
    #[serde(default)]
    compaction: bool,
    #[serde(default, deserialize_with = "bounded_attributes")]
    attributes: BTreeMap<String, String>,
}

pub(crate) fn decode_guest_event(payload: &[u8]) -> Result<ActionAttempt, ()> {
    let event: GuestEvent = serde_json::from_slice(payload).map_err(|_| ())?;
    Ok(ActionAttempt {
        id: event.id,
        session_id: event.session_id,
        device_id: String::new(),
        device_name: String::new(),
        agent_name: event.agent_name,
        action_class: event.action_class,
        control_point: ControlPoint::Sensor,
        target: event.target,
        summary: event.summary,
        timestamp: event.timestamp,
        user_id: event.user_id,
        user_display: event.user_display,
        turn_index: event.turn_index,
        span_id: event.span_id,
        parent_span_id: event.parent_span_id,
        span_kind: event.span_kind,
        duration_ms: event.duration_ms,
        provenance: ProvenanceSource::Observed,
        secondary_actions: event.secondary_actions,
        skill_used: event.skill_used,
        compaction: event.compaction,
        workload: None,
        attributes: event.attributes,
    })
}

fn bounded_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value.len() > MAX_GUEST_STRING_BYTES {
        return Err(de::Error::custom("guest string field exceeds limit"));
    }
    Ok(value)
}

fn bounded_opt_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    if value
        .as_ref()
        .is_some_and(|s| s.len() > MAX_GUEST_STRING_BYTES)
    {
        return Err(de::Error::custom("guest string field exceeds limit"));
    }
    Ok(value)
}

fn bounded_secondary_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value.len() > MAX_GUEST_SECONDARY_STRING_BYTES {
        return Err(de::Error::custom("secondary action field exceeds limit"));
    }
    Ok(value)
}

fn bounded_secondary_actions<'de, D>(deserializer: D) -> Result<Vec<SecondaryAction>, D::Error>
where
    D: Deserializer<'de>,
{
    struct BoundedSeq;

    impl<'de> Visitor<'de> for BoundedSeq {
        type Value = Vec<SecondaryAction>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a bounded list of secondary actions")
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element::<BoundedSecondaryAction>()? {
                if out.len() >= MAX_GUEST_SECONDARY_ACTIONS {
                    return Err(de::Error::custom("too many secondary actions"));
                }
                out.push(SecondaryAction {
                    command: item.command,
                    action_class: item.action_class,
                    target: item.target,
                });
            }
            Ok(out)
        }
    }

    deserializer.deserialize_seq(BoundedSeq)
}

fn bounded_attributes<'de, D>(deserializer: D) -> Result<BTreeMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct BoundedMap;

    impl<'de> Visitor<'de> for BoundedMap {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a bounded map of guest attributes")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut out = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, String>()? {
                if key.starts_with(WSL_GUEST_ATTR_PREFIX) {
                    continue;
                }
                if key.len() > MAX_GUEST_ATTR_KEY_BYTES || value.len() > MAX_GUEST_ATTR_VALUE_BYTES
                {
                    return Err(de::Error::custom("guest attribute exceeds size limit"));
                }
                if out.len() >= MAX_GUEST_ATTRIBUTES {
                    return Err(de::Error::custom("too many guest attributes"));
                }
                out.insert(key, value);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_map(BoundedMap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wsl_event_queue::fixtures::attempt;

    #[test]
    fn guest_event_rejects_map_and_string_amplification_and_drops_wsl_keys() {
        let mut ok = attempt("ok");
        ok.attributes.insert("wsl.distro".into(), "forged".into());
        ok.attributes.insert("kept".into(), "yes".into());
        let decoded = decode_guest_event(&serde_json::to_vec(&ok).expect("json")).expect("valid");
        assert!(!decoded.attributes.contains_key("wsl.distro"));
        assert_eq!(
            decoded.attributes.get("kept").map(String::as_str),
            Some("yes")
        );

        let mut too_many = attempt("many");
        for idx in 0..=MAX_GUEST_ATTRIBUTES {
            too_many.attributes.insert(format!("k{idx}"), "v".into());
        }
        assert!(decode_guest_event(&serde_json::to_vec(&too_many).expect("json")).is_err());

        let mut huge_target = attempt("huge");
        huge_target.target = "x".repeat(MAX_GUEST_STRING_BYTES + 1);
        assert!(decode_guest_event(&serde_json::to_vec(&huge_target).expect("json")).is_err());

        let mut too_many_secondary = attempt("sec");
        too_many_secondary.secondary_actions = vec![
            SecondaryAction {
                command: "cat".into(),
                action_class: ActionClass::FileRead,
                target: "a".into(),
            };
            MAX_GUEST_SECONDARY_ACTIONS + 1
        ];
        assert!(
            decode_guest_event(&serde_json::to_vec(&too_many_secondary).expect("json")).is_err()
        );

        let mut huge_secondary_cmd = attempt("sec-cmd");
        huge_secondary_cmd.secondary_actions = vec![SecondaryAction {
            command: "c".repeat(MAX_GUEST_SECONDARY_STRING_BYTES + 1),
            action_class: ActionClass::FileRead,
            target: "a".into(),
        }];
        assert!(
            decode_guest_event(&serde_json::to_vec(&huge_secondary_cmd).expect("json")).is_err()
        );

        let mut huge_secondary_target = attempt("sec-tgt");
        huge_secondary_target.secondary_actions = vec![SecondaryAction {
            command: "cat".into(),
            action_class: ActionClass::FileRead,
            target: "t".repeat(MAX_GUEST_SECONDARY_STRING_BYTES + 1),
        }];
        assert!(
            decode_guest_event(&serde_json::to_vec(&huge_secondary_target).expect("json")).is_err()
        );
    }
}
