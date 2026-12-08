// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Explicit ProtoJSON `Serialize` and `Deserialize` codecs for [`KitEvent`].
//!
//! Avoids `serde`'s `#[serde(flatten)]` on `Option<Enum>`, which silently turns nested decode
//! errors inside an optional flattened oneof into `None` rather than reporting a decode failure.

use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::kit::{KitEnvelope, KitEvent, KitIdentity, kit_event};

const KNOWN_FIELDS: &[&str] = &[
    "envelope",
    "identity",
    "agentDetected",
    "agentRemoved",
    "sessionStarted",
    "sessionEnded",
    "promptSubmitted",
    "toolCall",
    "mcpCall",
    "fileAccess",
    "secretAccess",
    "networkEgress",
    "kitHealth",
];

struct KitEventVisitor;

fn set_payload<E: de::Error>(
    slot: &mut Option<kit_event::Payload>,
    field: &'static str,
    val: kit_event::Payload,
) -> Result<(), E> {
    if slot.is_some() {
        return Err(E::custom(format!(
            "multiple KitEvent payload oneof arms specified (unexpected '{field}')"
        )));
    }
    *slot = Some(val);
    Ok(())
}

impl<'de> Visitor<'de> for KitEventVisitor {
    type Value = KitEvent;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a ProtoJSON KitEvent object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut envelope: Option<Option<KitEnvelope>> = None;
        let mut identity: Option<Option<KitIdentity>> = None;
        let mut payload: Option<kit_event::Payload> = None;

        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "envelope" => {
                    if envelope.is_some() {
                        return Err(de::Error::duplicate_field("envelope"));
                    }
                    envelope = Some(map.next_value()?);
                }
                "identity" => {
                    if identity.is_some() {
                        return Err(de::Error::duplicate_field("identity"));
                    }
                    identity = Some(map.next_value()?);
                }
                "agentDetected" => {
                    let v = map.next_value()?;
                    set_payload(
                        &mut payload,
                        "agentDetected",
                        kit_event::Payload::AgentDetected(v),
                    )?;
                }
                "agentRemoved" => {
                    let v = map.next_value()?;
                    set_payload(
                        &mut payload,
                        "agentRemoved",
                        kit_event::Payload::AgentRemoved(v),
                    )?;
                }
                "sessionStarted" => {
                    let v = map.next_value()?;
                    set_payload(
                        &mut payload,
                        "sessionStarted",
                        kit_event::Payload::SessionStarted(v),
                    )?;
                }
                "sessionEnded" => {
                    let v = map.next_value()?;
                    set_payload(
                        &mut payload,
                        "sessionEnded",
                        kit_event::Payload::SessionEnded(v),
                    )?;
                }
                "promptSubmitted" => {
                    let v = map.next_value()?;
                    set_payload(
                        &mut payload,
                        "promptSubmitted",
                        kit_event::Payload::PromptSubmitted(v),
                    )?;
                }
                "toolCall" => {
                    let v = map.next_value()?;
                    set_payload(&mut payload, "toolCall", kit_event::Payload::ToolCall(v))?;
                }
                "mcpCall" => {
                    let v = map.next_value()?;
                    set_payload(&mut payload, "mcpCall", kit_event::Payload::McpCall(v))?;
                }
                "fileAccess" => {
                    let v = map.next_value()?;
                    set_payload(
                        &mut payload,
                        "fileAccess",
                        kit_event::Payload::FileAccess(v),
                    )?;
                }
                "secretAccess" => {
                    let v = map.next_value()?;
                    set_payload(
                        &mut payload,
                        "secretAccess",
                        kit_event::Payload::SecretAccess(v),
                    )?;
                }
                "networkEgress" => {
                    let v = map.next_value()?;
                    set_payload(
                        &mut payload,
                        "networkEgress",
                        kit_event::Payload::NetworkEgress(v),
                    )?;
                }
                "kitHealth" => {
                    let v = map.next_value()?;
                    set_payload(&mut payload, "kitHealth", kit_event::Payload::KitHealth(v))?;
                }
                other => {
                    return Err(de::Error::unknown_field(other, KNOWN_FIELDS));
                }
            }
        }

        Ok(KitEvent {
            envelope: envelope.unwrap_or(None),
            identity: identity.unwrap_or(None),
            payload,
        })
    }
}

impl Serialize for KitEvent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let len = usize::from(self.envelope.is_some())
            .saturating_add(usize::from(self.identity.is_some()))
            .saturating_add(usize::from(self.payload.is_some()));
        let mut map = serializer.serialize_map(Some(len))?;
        if let Some(env) = &self.envelope {
            map.serialize_entry("envelope", env)?;
        }
        if let Some(ident) = &self.identity {
            map.serialize_entry("identity", ident)?;
        }
        if let Some(payload) = &self.payload {
            match payload {
                kit_event::Payload::AgentDetected(v) => map.serialize_entry("agentDetected", v)?,
                kit_event::Payload::AgentRemoved(v) => map.serialize_entry("agentRemoved", v)?,
                kit_event::Payload::SessionStarted(v) => {
                    map.serialize_entry("sessionStarted", v)?
                }
                kit_event::Payload::SessionEnded(v) => map.serialize_entry("sessionEnded", v)?,
                kit_event::Payload::PromptSubmitted(v) => {
                    map.serialize_entry("promptSubmitted", v)?
                }
                kit_event::Payload::ToolCall(v) => map.serialize_entry("toolCall", v)?,
                kit_event::Payload::McpCall(v) => map.serialize_entry("mcpCall", v)?,
                kit_event::Payload::FileAccess(v) => map.serialize_entry("fileAccess", v)?,
                kit_event::Payload::SecretAccess(v) => map.serialize_entry("secretAccess", v)?,
                kit_event::Payload::NetworkEgress(v) => map.serialize_entry("networkEgress", v)?,
                kit_event::Payload::KitHealth(v) => map.serialize_entry("kitHealth", v)?,
            }
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for KitEvent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(KitEventVisitor)
    }
}
