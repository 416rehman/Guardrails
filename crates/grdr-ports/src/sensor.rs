// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Enriched OS sensor observations carrying local process identity and artifact hashes
//! (`#566`) alongside canonical `ActionAttempt` telemetry.

use serde::{Deserialize, Serialize};

use grdr_model::ActionAttempt;

/// Local OS process and executable provenance extracted alongside a sensor event.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SensorProcessMetadata {
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    pub start_time: Option<u64>,
    pub uid: Option<u32>,
    pub windows_sid: Option<String>,
    pub cgroup_id: Option<u64>,
    pub executable_path: Option<String>,
    pub cwd: Option<String>,
    pub sha256: Option<String>,
    pub job_name: Option<String>,
    pub es_pidversion: Option<u32>,
    pub contained: Option<bool>,
}

/// One OS sensor event paired with its raw local process metadata for daemon attribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorEvent {
    pub attempt: ActionAttempt,
    pub meta: SensorProcessMetadata,
}

impl SensorEvent {
    #[must_use]
    pub fn from_attempt(attempt: ActionAttempt) -> Self {
        Self {
            attempt,
            meta: SensorProcessMetadata::default(),
        }
    }

    #[must_use]
    pub fn with_meta(mut self, meta: SensorProcessMetadata) -> Self {
        self.meta = meta;
        self
    }
}
