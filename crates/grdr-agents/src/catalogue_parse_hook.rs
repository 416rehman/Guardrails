// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Parses an agent manifest's optional `hook.format` block and required `observe_response`.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::Deserializer as _;
use serde::de::{self, DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};

use grdr_discover::yaml::YamlValue;
use grdr_model::CodedError;

use crate::catalogue::{HookFormat, HookInstallLayout, ObserveResponse};
use crate::catalogue_parse::{cat_err, clean_str_list, opt_clean_str};
use crate::hook_dialects::{BlockSignal, HookResponseFormat};

pub const FORBIDDEN_OBSERVE_TOKENS: [&str; 8] = [
    "allow",
    "deny",
    "block",
    "ask",
    "permissiondecision",
    "permission",
    "continue",
    "decision",
];

#[derive(Clone, Copy)]
enum ObserveReject {
    DuplicateKey,
    VerdictToken(&'static str),
}

struct ObserveObjectVisitor<'a> {
    reject: &'a Cell<Option<ObserveReject>>,
}

struct ObserveValueSeed<'a> {
    reject: &'a Cell<Option<ObserveReject>>,
}

struct ObserveValueVisitor<'a> {
    reject: &'a Cell<Option<ObserveReject>>,
}

impl<'de> Visitor<'de> for ObserveObjectVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        visit_checked_map(map, self.reject)
    }
}

impl<'de> DeserializeSeed<'de> for ObserveValueSeed<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(ObserveValueVisitor {
            reject: self.reject,
        })
    }
}

impl<'de> Visitor<'de> for ObserveValueVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        check_text(value, self.reject)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq
            .next_element_seed(ObserveValueSeed {
                reject: self.reject,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        visit_checked_map(map, self.reject)
    }
}

pub(crate) fn parse_hook_format(
    hook_map: &BTreeMap<String, YamlValue>,
    layout: HookInstallLayout,
    id: &str,
) -> Result<Option<HookFormat>, CodedError> {
    let Some(raw) = opt_clean_str(hook_map, "response_format", "GRDR-AGENTS-0004")? else {
        let stray = [
            "block_signal",
            "modify_field",
            "default_event",
            "event_hints",
            "tool_hints",
            "observe_response",
        ]
        .into_iter()
        .find(|key| hook_map.contains_key(*key));
        return match stray {
            Some(key) => Err(cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` sets hook.{key} without hook.response_format"),
            )),
            None => Ok(None),
        };
    };
    let response_format = HookResponseFormat::from_id(&raw).ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}` names unknown hook.response_format `{raw}`"),
        )
    })?;
    let block_signal = match opt_clean_str(hook_map, "block_signal", "GRDR-AGENTS-0004")? {
        None => BlockSignal::default(),
        Some(raw) => BlockSignal::from_id(&raw).ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` names unknown hook.block_signal `{raw}`"),
            )
        })?,
    };
    if layout == HookInstallLayout::PluginModule && block_signal == BlockSignal::Reply {
        return Err(cat_err(
            "GRDR-AGENTS-0004",
            format!(
                "agent `{id}` cannot use hook.block_signal `reply` with hook.install_layout `plugin-module`"
            ),
        ));
    }
    let default_event =
        opt_clean_str(hook_map, "default_event", "GRDR-AGENTS-0004")?.ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` sets hook.response_format without hook.default_event"),
            )
        })?;
    let observe_response = parse_observe_response(hook_map, id, response_format)?;
    Ok(Some(HookFormat {
        response_format,
        block_signal,
        observe_response,
        modify_field: opt_clean_str(hook_map, "modify_field", "GRDR-AGENTS-0004")?
            .unwrap_or_default(),
        default_event,
        event_hints: clean_str_list(hook_map, "event_hints", "GRDR-AGENTS-0004")?,
        tool_hints: clean_str_list(hook_map, "tool_hints", "GRDR-AGENTS-0004")?,
    }))
}

fn parse_observe_response(
    hook_map: &BTreeMap<String, YamlValue>,
    id: &str,
    response_format: HookResponseFormat,
) -> Result<ObserveResponse, CodedError> {
    let map = hook_map
        .get("observe_response")
        .and_then(YamlValue::as_map)
        .ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` sets hook.response_format without hook.observe_response"),
            )
        })?;
    let stdout_val = map.get("stdout").ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}` hook.observe_response missing `stdout`"),
        )
    })?;
    let stdout = stdout_val.as_str().ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}` hook.observe_response.stdout must be a string"),
        )
    })?;
    if stdout.chars().any(char::is_control) {
        return Err(cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}` hook.observe_response.stdout contains control character"),
        ));
    }
    if let Some(forbidden) = find_forbidden_observe_token(stdout) {
        return Err(verdict_token_err(id, forbidden));
    }
    if response_format.expects_json_stdout() && !stdout.is_empty() {
        validate_observe_json(id, stdout)?;
    }
    let exit_raw = map
        .get("exit_code")
        .and_then(YamlValue::as_i64)
        .ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` hook.observe_response missing integer `exit_code`"),
            )
        })?;
    if exit_raw != 0 {
        return Err(cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}` hook.observe_response.exit_code must be 0"),
        ));
    }
    Ok(ObserveResponse {
        stdout: stdout.to_owned(),
        exit_code: 0,
    })
}

fn validate_observe_json(id: &str, stdout: &str) -> Result<(), CodedError> {
    let trimmed = stdout.trim_start();
    if !trimmed.is_empty() && !trimmed.starts_with('{') {
        return Err(cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}` hook.observe_response.stdout must be a JSON object"),
        ));
    }
    let reject = Cell::new(None);
    let mut de = serde_json::Deserializer::from_str(stdout);
    let result = de
        .deserialize_map(ObserveObjectVisitor { reject: &reject })
        .and_then(|()| de.end());
    let Err(err) = result else {
        return Ok(());
    };
    match reject.get() {
        Some(ObserveReject::VerdictToken(forbidden)) => Err(verdict_token_err(id, forbidden)),
        Some(ObserveReject::DuplicateKey) => Err(cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}` hook.observe_response.stdout contains duplicate JSON key"),
        )),
        None => Err(cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}` hook.observe_response.stdout is not valid JSON: {err}"),
        )),
    }
}

fn visit_checked_map<'de, A: MapAccess<'de>>(
    mut map: A,
    reject: &Cell<Option<ObserveReject>>,
) -> Result<(), A::Error> {
    let mut seen = BTreeSet::new();
    while let Some(key) = map.next_key::<String>()? {
        check_text::<A::Error>(&key, reject)?;
        if !seen.insert(key) {
            reject.set(Some(ObserveReject::DuplicateKey));
            return Err(A::Error::custom("duplicate JSON key"));
        }
        map.next_value_seed(ObserveValueSeed { reject })?;
    }
    Ok(())
}

fn check_text<E: de::Error>(text: &str, reject: &Cell<Option<ObserveReject>>) -> Result<(), E> {
    if let Some(forbidden) = find_forbidden_observe_token(text) {
        reject.set(Some(ObserveReject::VerdictToken(forbidden)));
        return Err(E::custom(forbidden));
    }
    Ok(())
}

fn verdict_token_err(id: &str, forbidden: &str) -> CodedError {
    cat_err(
        "GRDR-AGENTS-0004",
        format!("agent `{id}` hook.observe_response.stdout contains verdict token `{forbidden}`"),
    )
}

fn find_forbidden_observe_token(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    FORBIDDEN_OBSERVE_TOKENS
        .iter()
        .copied()
        .find(|token| lower.contains(*token))
}
