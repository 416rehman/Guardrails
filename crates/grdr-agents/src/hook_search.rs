// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Search-tool field extraction from raw hook JSON into structured `ActionAttempt.attributes`.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::hook_codec::{MAX_HOOK_STDIN_BYTES, class_list};
use crate::hook_codec_fields::field_keys;
use crate::hook_dialects::HookDialectTable;

const MAX_SEARCH_RULES: usize = 64;
const MAX_SEARCH_RULE_BYTES: usize = 1024;
const MAX_TOOL_INPUT_DEPTH: u8 = 2;

#[derive(Default)]
struct ScannedSearchPayload {
    tool: Option<String>,
    rules: Vec<String>,
    hidden: bool,
    overflow: bool,
}

impl ScannedSearchPayload {
    fn push_rule(&mut self, prefix: char, pattern: &str) {
        if pattern.trim().is_empty() {
            return;
        }
        if self.overflow
            || self.rules.len() >= MAX_SEARCH_RULES
            || pattern.len().saturating_add(1) > MAX_SEARCH_RULE_BYTES
        {
            self.overflow = true;
            self.rules.clear();
            return;
        }
        let mut entry = String::with_capacity(pattern.len().saturating_add(1));
        entry.push(prefix);
        entry.push_str(pattern);
        self.rules.push(entry);
    }
}

struct RootSearchVisitor<'a> {
    table: &'a HookDialectTable,
}

impl<'de> Visitor<'de> for RootSearchVisitor<'_> {
    type Value = ScannedSearchPayload;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = ScannedSearchPayload::default();
        let tool_keys = field_keys(self.table, "tool", true);
        let input_keys = field_keys(self.table, "tool_input", true);
        while let Some(key) = map.next_key::<String>()? {
            if tool_keys.iter().any(|k| k == &key) {
                if let Some(val) = map.next_value::<OptString>()?.0
                    && !val.trim().is_empty()
                    && out.tool.is_none()
                {
                    out.tool = Some(val);
                }
            } else if input_keys.iter().any(|k| k == &key) {
                map.next_value_seed(ToolInputSeed {
                    table: self.table,
                    out: &mut out,
                    depth: 0,
                })?;
            } else {
                let _ = map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(out)
    }
}

struct ToolInputSeed<'a> {
    table: &'a HookDialectTable,
    out: &'a mut ScannedSearchPayload,
    depth: u8,
}

impl<'de> DeserializeSeed<'de> for ToolInputSeed<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ToolInputSeed<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("tool input object or string")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let glob_keys = field_keys(self.table, "search_glob", false);
        let exclude_keys = field_keys(self.table, "search_exclude", false);
        let hidden_keys = field_keys(self.table, "search_hidden", false);
        let params_keys = field_keys(self.table, "tool_input", false);
        while let Some(key) = map.next_key::<String>()? {
            if glob_keys.iter().any(|k| k == &key) {
                map.next_value_seed(RuleSeed {
                    prefix: '+',
                    out: self.out,
                })?;
            } else if exclude_keys.iter().any(|k| k == &key) {
                map.next_value_seed(RuleSeed {
                    prefix: '-',
                    out: self.out,
                })?;
            } else if hidden_keys.iter().any(|k| k == &key) {
                self.out.hidden |= map.next_value::<HiddenFlag>()?.0;
            } else if params_keys.iter().any(|k| k == &key) {
                if self.depth >= MAX_TOOL_INPUT_DEPTH {
                    self.out.overflow = true;
                    self.out.rules.clear();
                    let _ = map.next_value::<IgnoredAny>()?;
                } else {
                    map.next_value_seed(ToolInputSeed {
                        table: self.table,
                        out: self.out,
                        depth: self.depth.saturating_add(1),
                    })?;
                }
            } else {
                let _ = map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<(), E> {
        let trimmed = value.trim_start_matches('\u{FEFF}').trim_start();
        if trimmed.starts_with('{') {
            let mut de = serde_json::Deserializer::from_str(trimmed);
            let res = ToolInputSeed {
                table: self.table,
                out: self.out,
                depth: self.depth,
            }
            .deserialize(&mut de);
            if res.is_err() || de.end().is_err() {
                self.out.overflow = true;
                self.out.rules.clear();
            }
        }
        Ok(())
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(())
    }
}

struct RuleSeed<'a> {
    prefix: char,
    out: &'a mut ScannedSearchPayload,
}

impl<'de> DeserializeSeed<'de> for RuleSeed<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for RuleSeed<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("string or array of strings")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<(), E> {
        self.out.push_rule(self.prefix, value);
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(item) = seq.next_element::<OptString>()? {
            if let Some(val) = item.0 {
                self.out.push_rule(self.prefix, &val);
            }
        }
        Ok(())
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(())
    }
}

struct OptString(Option<String>);

impl<'de> de::Deserialize<'de> for OptString {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OptString;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("optional string")
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(OptString(Some(value.to_owned())))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptString(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptString(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptString(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptString(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptString(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptString(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(OptString(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct HiddenFlag(bool);

impl<'de> de::Deserialize<'de> for HiddenFlag {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = HiddenFlag;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("boolean or string")
            }
            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(HiddenFlag(value))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(HiddenFlag(value.eq_ignore_ascii_case("true")))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(HiddenFlag(false))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(HiddenFlag(false))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(HiddenFlag(false))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(HiddenFlag(false))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(HiddenFlag(false))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(HiddenFlag(false))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Returns true when `tool_name` matches a catalogue `read_exact` search/list tool.
pub fn is_search_tool(tool_name: &str) -> bool {
    HookDialectTable::embedded().is_ok_and(|table| is_search_tool_name(table, tool_name))
}

pub(crate) fn is_search_tool_name(table: &HookDialectTable, tool_name: &str) -> bool {
    let lower = tool_name.trim().to_ascii_lowercase();
    !lower.is_empty()
        && class_list(table, "read_exact")
            .iter()
            .any(|item| item == &lower)
}

pub(crate) fn build_search_attributes(
    table: &HookDialectTable,
    tool_raw: &str,
    search_rules: &[String],
    search_hidden: bool,
) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    if !tool_raw.trim().is_empty() {
        attrs.insert("tool.name".into(), tool_raw.to_owned());
    }
    if is_search_tool_name(table, tool_raw) || !search_rules.is_empty() || search_hidden {
        attrs.insert("search.tool".into(), "true".into());
        if !search_rules.is_empty()
            && let Ok(json) = serde_json::to_string(search_rules)
        {
            attrs.insert("search.rules".into(), json);
        }
        if search_hidden {
            attrs.insert("search.hidden".into(), "true".into());
        }
    }
    attrs
}

/// Streams structured search-tool attributes (`search.tool`, ordered `search.rules`,
/// ORed `search.hidden`, `tool.name`) directly from raw hook JSON without DOM overwrites.
pub fn extract_search_attributes(tool_name: &str, raw: &[u8]) -> BTreeMap<String, String> {
    let Ok(table) = HookDialectTable::embedded() else {
        return BTreeMap::new();
    };
    extract_search_attributes_with_table(table, tool_name, raw)
}

pub(crate) fn extract_search_attributes_with_table(
    table: &HookDialectTable,
    tool_name: &str,
    raw: &[u8],
) -> BTreeMap<String, String> {
    if raw.len() > MAX_HOOK_STDIN_BYTES {
        return BTreeMap::new();
    }
    let Ok(text) = std::str::from_utf8(raw) else {
        return BTreeMap::new();
    };
    let clean_raw = text.trim_start_matches('\u{FEFF}');
    let mut de = serde_json::Deserializer::from_str(clean_raw);
    let Ok(scanned) = serde::Deserializer::deserialize_map(&mut de, RootSearchVisitor { table })
    else {
        let mut attrs = BTreeMap::new();
        if is_search_tool_name(table, tool_name) {
            attrs.insert("tool.name".into(), tool_name.to_owned());
            attrs.insert("search.tool".into(), "true".into());
        }
        return attrs;
    };
    let effective_tool = scanned
        .tool
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(tool_name);
    let rules = if scanned.overflow {
        &[][..]
    } else {
        &scanned.rules
    };
    let hidden = scanned.hidden || scanned.overflow;
    build_search_attributes(table, effective_tool, rules, hidden)
}
