// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::transport::{BackendConnection, BackendTransportPolicy, PeerVerification};

use crate::config::{CODE_NATS_CONFIG, NatsConfig, NatsTransportMode};

impl NatsConfig {
    pub fn with_transport_policy(mut self, policy: BackendTransportPolicy) -> Self {
        self.transport_policy = policy;
        self
    }

    /// Builds server NATS connection settings under the profile transport rule.
    pub fn for_policy(
        server_url: &str,
        ca_pem: Option<&str>,
        credentials: Option<&str>,
        policy: BackendTransportPolicy,
    ) -> Result<Self, CodedError> {
        let mut config = Self::parse_url(server_url)?.with_transport_policy(policy);
        config.tls_ca_pem = ca_pem.map(str::to_owned);
        if let Some(credentials) = credentials {
            config = config.with_creds_bundle(credentials)?;
        }
        config.validate()?;
        Ok(config)
    }

    /// Only `tls://` verifies the server; the in-process bus has no network peer.
    pub fn peer_verification(&self) -> PeerVerification {
        match &self.transport {
            NatsTransportMode::JetStreamTcp { server_url } if !server_url.starts_with("tls://") => {
                PeerVerification::Unverified
            }
            NatsTransportMode::EmbeddedMemory | NatsTransportMode::JetStreamTcp { .. } => {
                PeerVerification::VerifiedTls
            }
        }
    }

    pub(crate) fn check_transport_policy(&self) -> Result<(), CodedError> {
        self.transport_policy
            .check(BackendConnection::Nats, self.peer_verification())
    }

    /// The validated server URL, for a check that dials NATS directly.
    pub(crate) fn checked_server_url(&self) -> Result<&str, CodedError> {
        self.validate()?;
        match &self.transport {
            NatsTransportMode::JetStreamTcp { server_url } => Ok(server_url),
            NatsTransportMode::EmbeddedMemory => Err(CodedError::new(
                CODE_NATS_CONFIG,
                "The in-process NATS bus has no server to check.",
                "Set storage.bus.url to tls://host:port.",
            )),
        }
    }
}
