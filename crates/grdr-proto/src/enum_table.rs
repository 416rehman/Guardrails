// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Descriptor-generated enum value tables shared by wire encoders and AIP-160 filters.

/// One non-unspecified protobuf enum value paired with its `(wire_name)` option.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnumValueEntry {
    pub number: i32,
    pub proto_name: &'static str,
    pub wire_name: &'static str,
}

/// Complete generated value table for a `grdr.common.v1alpha1` protobuf enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnumValueTable {
    pub enum_name: &'static str,
    pub unspecified_name: &'static str,
    pub entries: &'static [EnumValueEntry],
}

/// Filterable resource field metadata derived from protobuf `(filterable) = true` options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilterableEnumField {
    pub message: &'static str,
    pub field: &'static str,
    pub table: &'static EnumValueTable,
}

impl EnumValueTable {
    pub const fn to_proto_str(&self, value: i32) -> Option<&'static str> {
        if value == 0 && !self.unspecified_name.is_empty() {
            return Some(self.unspecified_name);
        }
        let mut rest = self.entries;
        while let [head, tail @ ..] = rest {
            if head.number == value {
                return Some(head.proto_name);
            }
            rest = tail;
        }
        None
    }

    pub const fn to_wire_name(&self, value: i32) -> Option<&'static str> {
        let mut rest = self.entries;
        while let [head, tail @ ..] = rest {
            if head.number == value {
                return Some(head.wire_name);
            }
            rest = tail;
        }
        None
    }

    pub fn from_proto_or_wire(&self, raw: &str) -> Option<i32> {
        let trimmed = raw.trim();
        let upper = trimmed.to_ascii_uppercase().replace(['-', '.'], "_");
        let lower = trimmed.to_ascii_lowercase();
        if !self.unspecified_name.is_empty()
            && (trimmed == self.unspecified_name || upper == self.unspecified_name)
        {
            return Some(0);
        }
        for entry in self.entries {
            if trimmed == entry.proto_name || upper == entry.proto_name || lower == entry.wire_name
            {
                return Some(entry.number);
            }
        }
        None
    }

    /// Resolves an AIP-160 filter value matching either the proto name or `wire_name`.
    pub fn resolve_filter_value(&self, raw: &str) -> Option<&'static EnumValueEntry> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        self.entries.iter().find(|entry| {
            entry.proto_name.eq_ignore_ascii_case(trimmed)
                || entry.wire_name.eq_ignore_ascii_case(trimmed)
        })
    }

    pub fn accepted_values_display(&self) -> String {
        self.entries
            .iter()
            .map(|entry| format!("{} ({})", entry.proto_name, entry.wire_name))
            .collect::<Vec<_>>()
            .join(", ")
    }
}
