// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use clap::ValueEnum;
use grdr_model::CodedError;
use grdr_schema::limits::{LimitsConfig, ScaleProfile, load_embedded_limits};

use crate::error::{CODE_BENCH_PROFILE, failed};

/// The two sizes of a run: `smoke` is CI-sized, `full` is for dedicated hardware.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ProfileName {
    Smoke,
    Full,
}

/// A profile and the budgets it is judged against, both read from `contracts/limits.toml`.
#[derive(Clone, Debug)]
pub struct Plan {
    pub name: ProfileName,
    pub scale: ScaleProfile,
    pub limits: LimitsConfig,
}

impl ProfileName {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::Full => "full",
        }
    }
}

impl Plan {
    pub fn load(name: ProfileName) -> Result<Self, CodedError> {
        let limits = load_embedded_limits()
            .map_err(|err| failed(CODE_BENCH_PROFILE, "load the limits", err))?;
        let scale = match name {
            ProfileName::Smoke => limits.server.scale.smoke.clone(),
            ProfileName::Full => limits.server.scale.full.clone(),
        };
        Ok(Self {
            name,
            scale,
            limits,
        })
    }

    /// Events one organisation sends in the run.
    pub fn events_per_organisation(&self) -> u64 {
        u64::from(self.scale.devices_per_organisation)
            .saturating_mul(u64::from(self.scale.events_per_device))
    }

    pub fn events_total(&self) -> u64 {
        self.events_per_organisation()
            .saturating_mul(u64::from(self.scale.organisations))
    }
}
