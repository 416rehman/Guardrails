// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! OTLP relay destinations: collectors that receive the telemetry agents and gateways send to the
//! server, byte for byte, through the same durable queue, retry and egress rules as every other
//! destination.

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_model::CodedError;
use grdr_ports::OrgId;
use serde::{Deserialize, Serialize};

use super::OutboxWorker;
use super::deliver::DispatchError;
use super::dispatch::OutboxDestinationSpec;
use super::sink_manifest::Codec;
use super::sink_spec::SinkSpec;

/// The three OTLP signals. The path segment is fixed by the OTLP/HTTP specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtlpSignal {
    Traces,
    Logs,
    Metrics,
}

/// How the sender encoded a batch. The relay never converts between the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtlpEncoding {
    Json,
    Protobuf,
}

/// One accepted batch, queued for the collectors that take its signal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayedBatch {
    pub signal: OtlpSignal,
    pub encoding: OtlpEncoding,
    pub body_base64: String,
}

impl OtlpSignal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Traces => "traces",
            Self::Logs => "logs",
            Self::Metrics => "metrics",
        }
    }
}

impl OtlpEncoding {
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::Protobuf => "application/x-protobuf",
        }
    }

    pub fn from_content_type(raw: &str) -> Option<Self> {
        let media = raw.split(';').next().unwrap_or("").trim();
        [Self::Json, Self::Protobuf]
            .into_iter()
            .find(|encoding| media.eq_ignore_ascii_case(encoding.content_type()))
    }
}

impl RelayedBatch {
    pub fn new(signal: OtlpSignal, encoding: OtlpEncoding, body: &[u8]) -> Self {
        Self {
            signal,
            encoding,
            body_base64: STANDARD.encode(body),
        }
    }

    /// The batch as the sender sent it.
    pub fn body(&self) -> Result<Vec<u8>, base64::DecodeError> {
        STANDARD.decode(&self.body_base64)
    }
}

impl SinkSpec {
    /// The signals a relay destination takes, or none for any other sink.
    pub fn relayed_signals(&self) -> Option<&BTreeSet<OtlpSignal>> {
        let manifest = self.manifest().ok()?;
        if manifest.codec == Some(Codec::OtlpRelay) {
            self.settings.signals.as_ref()
        } else {
            None
        }
    }
}

/// The collector URL for `signal`, per the OTLP/HTTP rule that a base endpoint gets
/// `/v1/<signal>` appended to its path while preserving any query string.
pub fn relay_url(base: &str, signal: OtlpSignal) -> Result<String, DispatchError> {
    let mut url = url::Url::parse(base)
        .map_err(|_| DispatchError::Permanent("The collector endpoint URL is invalid.".into()))?;
    if url.cannot_be_a_base() {
        return Err(DispatchError::Permanent(
            "The collector endpoint URL must be hierarchical.".into(),
        ));
    }
    let path = format!(
        "{}/v1/{}",
        url.path().trim_end_matches('/'),
        signal.as_str()
    );
    url.set_path(&path);
    Ok(url.into())
}

impl OutboxWorker {
    /// The relay destinations of `org_id` that take `signal` and can receive new work.
    pub fn relay_destinations(
        &self,
        org_id: &OrgId,
        signal: OtlpSignal,
    ) -> Result<Vec<OutboxDestinationSpec>, CodedError> {
        Ok(self
            .active_destinations(org_id)?
            .into_iter()
            .filter(|dest| {
                dest.sink_kind
                    .relayed_signals()
                    .is_some_and(|signals| signals.contains(&signal))
            })
            .collect())
    }

    /// Every relay destination of `org_id`, whatever its signals, that can receive new work.
    pub fn all_relay_destinations(
        &self,
        org_id: &OrgId,
    ) -> Result<Vec<OutboxDestinationSpec>, CodedError> {
        Ok(self
            .active_destinations(org_id)?
            .into_iter()
            .filter(|dest| dest.sink_kind.relayed_signals().is_some())
            .collect())
    }

    /// How many relay destinations can receive new work, across every organisation.
    pub fn relay_destination_total(&self) -> Result<usize, CodedError> {
        Ok(self
            .lock_engine()?
            .orgs
            .values()
            .flat_map(|org| org.destinations.values())
            .filter(|dest| !dest.paused && dest.sink_kind.relayed_signals().is_some())
            .count())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_url_appends_the_signal_path_once() {
        assert_eq!(
            relay_url("https://otel.example/", OtlpSignal::Traces).expect("url"),
            "https://otel.example/v1/traces"
        );
        assert_eq!(
            relay_url("https://otel.example/team", OtlpSignal::Metrics).expect("url"),
            "https://otel.example/team/v1/metrics"
        );
        assert_eq!(
            relay_url(
                "https://otel.example:4318/team?token=abc",
                OtlpSignal::Traces
            )
            .expect("url"),
            "https://otel.example:4318/team/v1/traces?token=abc"
        );
        assert!(relay_url("not a url", OtlpSignal::Logs).is_err());
        assert!(relay_url("mailto:otel@example", OtlpSignal::Logs).is_err());
    }

    #[test]
    fn encodings_come_from_the_media_type_only() {
        assert_eq!(
            OtlpEncoding::from_content_type("application/x-protobuf"),
            Some(OtlpEncoding::Protobuf)
        );
        assert_eq!(
            OtlpEncoding::from_content_type("Application/JSON; charset=utf-8"),
            Some(OtlpEncoding::Json)
        );
        assert_eq!(OtlpEncoding::from_content_type("text/plain"), None);
        assert_eq!(OtlpEncoding::from_content_type(""), None);
    }

    #[test]
    fn a_batch_round_trips_its_bytes() {
        let batch = RelayedBatch::new(OtlpSignal::Logs, OtlpEncoding::Protobuf, &[0, 1, 255]);
        assert_eq!(batch.body().expect("decode"), vec![0, 1, 255]);
    }
}
