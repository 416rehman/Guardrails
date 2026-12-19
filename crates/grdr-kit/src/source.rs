// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Data-driven telemetry source mechanism and scheduling context (`P14`).

use std::sync::Arc;
use std::time::Duration;

use grdr_kit_schema::{ChannelKind, ControlPoint, KitIdentity, kit_event};
use grdr_ports::{Clock, LocalFsPort};

use crate::config::{CatalogueSource, KitSourceSpec, ValidatedKitConfig};
use crate::discovery::DiscoverySource;
use crate::error::KitError;

/// Unfiltered observation emitted by a telemetry source before envelope stamping and P8 filtering.
#[derive(Debug, Clone)]
pub(crate) struct SourceObservation {
    pub(crate) identity: KitIdentity,
    pub(crate) payload: kit_event::Payload,
    pub(crate) agent_version: Option<String>,
    pub(crate) control_point: ControlPoint,
    pub(crate) channel: ChannelKind,
    pub(crate) source_component: String,
}

/// Pluggable data-driven telemetry source polled by the runtime scheduler.
pub(crate) trait TelemetrySource: Send {
    fn name(&self) -> &'static str;
    fn poll_interval(&self) -> Duration;
    fn poll(&mut self) -> Result<Vec<SourceObservation>, KitError>;

    fn control_point(&self) -> ControlPoint {
        ControlPoint::Sensor
    }

    fn channel(&self) -> ChannelKind {
        ChannelKind::Other
    }
}

pub(crate) fn build_sources(
    validated: &ValidatedKitConfig,
    catalogue_source: &CatalogueSource,
    fs: &Arc<dyn LocalFsPort>,
    clock: &Arc<dyn Clock>,
) -> Result<Vec<Box<dyn TelemetrySource>>, KitError> {
    let mut out: Vec<Box<dyn TelemetrySource>> = Vec::with_capacity(validated.sources.len());
    for spec in &validated.sources {
        match spec {
            KitSourceSpec::Discovery(disc_cfg) => {
                let source = DiscoverySource::new(
                    validated,
                    disc_cfg,
                    catalogue_source,
                    Arc::clone(fs),
                    Arc::clone(clock),
                )?;
                out.push(Box::new(source));
            }
        }
    }
    Ok(out)
}
