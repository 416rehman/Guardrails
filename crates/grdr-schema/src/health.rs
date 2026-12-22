// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Health condition and sensor reason codes, generated from `schema/health.toml`.
//!
//! A code is the one key shared by the registry, its `health.<code>.*` language tokens and the
//! daemon output. A [`HealthCode`] exists only for a registered condition.

use serde::{Serialize, Serializer};

mod generated;
#[cfg(test)]
mod registry;

pub use generated::{ALL, SENSOR_REDUCED, SENSOR_UNAVAILABLE, SensorReasonCode};

/// A registered health condition code. Only the `health` module can construct one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthCode(&'static str);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Deserialize), serde(rename_all = "snake_case"))]
pub enum HealthSeverity {
    Info,
    Warn,
    Degraded,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(test, derive(serde::Deserialize), serde(rename_all = "snake_case"))]
pub enum HealthScope {
    Device,
    Component,
    Collector,
    AgentInstance,
    ActionClass,
}

#[derive(Debug)]
pub struct HealthCondition {
    code: HealthCode,
    pub severity: HealthSeverity,
    pub scopes: &'static [HealthScope],
    pub owner: &'static str,
}

/// The language token parts every registered code has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthText {
    Meaning,
    Cause,
    Fix,
}

impl HealthCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

impl HealthCondition {
    #[must_use]
    pub const fn code(&self) -> HealthCode {
        self.code
    }
}

impl HealthText {
    pub const ALL: [Self; 3] = [Self::Meaning, Self::Cause, Self::Fix];

    #[must_use]
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Meaning => "meaning",
            Self::Cause => "cause",
            Self::Fix => "fix",
        }
    }
}

impl Serialize for HealthCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0)
    }
}

impl Serialize for SensorReasonCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// The registered condition for `code`, if there is one.
#[must_use]
pub fn find(code: &str) -> Option<&'static HealthCondition> {
    ALL.iter().find(|entry| entry.code.as_str() == code)
}

/// The language token id of one part of a registered code, for example `health.poll_failed.fix`.
#[must_use]
pub fn token_id(code: &str, part: HealthText) -> String {
    format!("health.{code}.{}", part.suffix())
}
