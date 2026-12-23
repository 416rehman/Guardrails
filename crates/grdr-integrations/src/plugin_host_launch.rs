// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Out-of-process gRPC plugin startup handshake, Describe/Configure validation, and credential push.

use std::sync::Arc;
use std::time::Duration;

use grdr_proto::canonical::plugin::{ConfigEntry, ConfigureRequest, DescribeRequest};
use jiff::Timestamp;

use crate::IntegrationError;
use crate::plugin_creds::{MintedShortLivedCredential, exchange_short_lived_plugin_credential};
use crate::plugin_grpc::{GrpcPluginClient, sanitize_plugin_text};
use crate::plugin_host::GrpcPluginHost;
use crate::plugin_host_adapter::validate_describe_response;
use crate::plugin_host_state::{ActiveRuntime, ChildKillGuard};

impl GrpcPluginHost {
    pub(crate) async fn launch_and_initialize(&self) -> Result<ActiveRuntime, IntegrationError> {
        let platform = Arc::clone(&self.platform);
        let binary_path = self.config.binary_path.clone();
        let binary_sha256 = self.config.registration.binary_sha256.clone();
        let signing_identity = self.config.registration.signing_identity.clone();
        let pinned = tokio::task::spawn_blocking(move || {
            platform.verify_binary(&binary_path, &binary_sha256, &signing_identity)
        })
        .await
        .map_err(|e| {
            IntegrationError::PluginSupervisor(format!("binary verification task: {e}"))
        })??;
        let startup_timeout = Duration::from_millis(self.limits.plugin_startup_timeout_ms.max(1));
        let rpc_timeout = Duration::from_millis(self.limits.plugin_rpc_timeout_ms.max(1));
        let spawned = self
            .platform
            .spawn_and_connect(
                &pinned,
                &self.config.registration.unix_socket_path,
                startup_timeout,
            )
            .await?;
        let mut kill_guard = ChildKillGuard(Some(spawned.process));
        let client = Arc::new(
            GrpcPluginClient::connect(
                spawned.stream,
                self.limits.plugin_max_message_bytes,
                rpc_timeout,
            )
            .await?,
        );
        let describe = client
            .describe(DescribeRequest {
                host_version: env!("CARGO_PKG_VERSION").to_owned(),
            })
            .await?;
        validate_describe_response(&describe, &self.config)?;

        let settings = self
            .config
            .settings
            .iter()
            .map(|(k, v)| ConfigEntry {
                key: k.clone(),
                value: v.clone(),
            })
            .collect();
        let cfg_resp = client
            .configure(ConfigureRequest {
                instance_id: self.config.instance_id.clone(),
                organisation_id: self.config.organisation_id.clone(),
                settings,
                capture_ceiling: self.config.capture_ceiling.as_str().to_owned(),
            })
            .await?;
        if !cfg_resp.accepted {
            let reason = sanitize_plugin_text(&cfg_resp.message, self.error_max_chars());
            return Err(IntegrationError::InvalidManifest(format!(
                "plugin rejected configuration: {reason}"
            )));
        }
        let initial_cred = self.mint_and_push_credential(&client).await?;
        let process = kill_guard.defuse()?;
        Ok(ActiveRuntime {
            process,
            client,
            describe,
            active_credential: initial_cred,
            generation: 0,
        })
    }

    pub(crate) async fn mint_and_push_credential(
        &self,
        client: &GrpcPluginClient,
    ) -> Result<Option<MintedShortLivedCredential>, IntegrationError> {
        let Some(root) = &self.config.root_credential else {
            return Ok(None);
        };
        let now = Timestamp::now();
        let minted = exchange_short_lived_plugin_credential(
            &self.config.registration,
            root,
            self.config.credential_ttl_secs,
            &self.config.egress,
            now,
        )
        .await?;
        let cred_resp = client.credential(minted.into_proto_request()).await?;
        if !cred_resp.accepted {
            let reason = sanitize_plugin_text(&cred_resp.message, self.error_max_chars());
            return Err(IntegrationError::PluginCredentialExchange(format!(
                "plugin rejected short-lived credential: {reason}"
            )));
        }
        Ok(Some(minted))
    }
}
