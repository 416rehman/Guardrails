// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use clap::Args;
use grdr_model::CodedError;

use super::CODE_ROUTER_CONFIG;

/// Options of the `router` target and of a cell that checks organisations against it.
#[derive(Debug, Args)]
pub(crate) struct RouterFlags {
    /// Listen address of the `router` target, in host:port form.
    #[arg(long, env = "GRDR_ROUTER_BIND")]
    pub(crate) router_bind: Option<String>,

    /// Directory shard the `router` serves (SQLite file); repeat for each shard.
    #[arg(long, env = "GRDR_ROUTER_DIRECTORY", value_delimiter = ',')]
    pub(crate) router_directory: Vec<PathBuf>,

    /// Key file that signs routes; created on first start.
    #[arg(long, env = "GRDR_ROUTER_KEY_FILE")]
    pub(crate) router_key_file: Option<PathBuf>,

    /// Replace the content of the first `--router-directory` shard with this declaration, then exit.
    #[arg(long, value_name = "FILE", requires = "router_directory")]
    pub(crate) router_directory_import: Option<PathBuf>,

    /// Optional TLS hostname covered by the router listener certificate.
    #[arg(long, env = "GRDR_ROUTER_TLS_HOST")]
    pub(crate) router_tls_host: Option<String>,

    /// Optional HTTPS certificate chain PEM path for the router listener.
    #[arg(long, env = "GRDR_ROUTER_TLS_CERT_FILE")]
    pub(crate) router_tls_cert_file: Option<PathBuf>,

    /// Optional HTTPS private key PEM path for the router listener.
    #[arg(long, env = "GRDR_ROUTER_TLS_KEY_FILE")]
    pub(crate) router_tls_key_file: Option<PathBuf>,

    /// Optional PEM client CA bundle for router listener mTLS.
    #[arg(long, env = "GRDR_ROUTER_CLIENT_CA_FILE")]
    pub(crate) router_client_ca_file: Option<PathBuf>,

    /// File holding the bearer token required for `LookupProviderRoutes`.
    #[arg(long, env = "GRDR_ROUTER_PROVIDER_TOKEN_FILE")]
    pub(crate) router_provider_token_file: Option<PathBuf>,

    /// Identifier of this cell; a request for an organisation the directory places elsewhere is
    /// answered with 421.
    #[arg(long, env = "GRDR_CELL_ID")]
    pub(crate) cell_id: Option<String>,

    /// Origin of the router this cell asks which cell hosts an organisation.
    #[arg(long, env = "GRDR_CELL_ROUTER_URL")]
    pub(crate) cell_router_url: Option<String>,

    /// Base64 Ed25519 public key that verifies the router's routes.
    #[arg(long, env = "GRDR_CELL_ROUTER_KEY")]
    pub(crate) cell_router_key: Option<String>,

    /// Optional PEM client certificate chain for mutual TLS to the router.
    #[arg(long, env = "GRDR_CELL_ROUTER_CLIENT_CERT_FILE")]
    pub(crate) cell_router_client_cert_file: Option<PathBuf>,

    /// Optional PEM client private key for mutual TLS to the router.
    #[arg(long, env = "GRDR_CELL_ROUTER_CLIENT_KEY_FILE")]
    pub(crate) cell_router_client_key_file: Option<PathBuf>,
}

impl RouterFlags {
    /// True when the operator set up a router, so `all` includes the `router` target.
    pub(crate) fn is_configured(&self) -> bool {
        self.router_bind.is_some()
            && !self.router_directory.is_empty()
            && self.router_key_file.is_some()
    }

    pub(crate) fn cell_guard_configured(&self) -> bool {
        self.cell_id.is_some() && self.cell_router_url.is_some() && self.cell_router_key.is_some()
    }

    /// Refuses any half-configured router or cell-guard flag set so typos never disable checks silently.
    pub(crate) fn validate_partial(&self) -> Result<(), CodedError> {
        let cell_any = self.cell_id.is_some()
            || self.cell_router_url.is_some()
            || self.cell_router_key.is_some();
        let cell_mtls_any = self.cell_router_client_cert_file.is_some()
            || self.cell_router_client_key_file.is_some();
        if (cell_any || cell_mtls_any) && !self.cell_guard_configured() {
            return Err(config_error(
                "Partial cell router configuration: --cell-id, --cell-router-url, and --cell-router-key must all be set together.",
            ));
        }
        if self.cell_router_client_cert_file.is_some() != self.cell_router_client_key_file.is_some()
        {
            return Err(config_error(
                "--cell-router-client-cert-file and --cell-router-client-key-file must be set together.",
            ));
        }

        if self.router_directory_import.is_some() {
            if self.router_directory.is_empty() {
                return Err(config_error(
                    "--router-directory-import requires --router-directory.",
                ));
            }
            return Ok(());
        }

        let router_tls_any = self.router_tls_host.is_some()
            || self.router_tls_cert_file.is_some()
            || self.router_tls_key_file.is_some()
            || self.router_client_ca_file.is_some();
        let router_any = self.router_bind.is_some()
            || !self.router_directory.is_empty()
            || self.router_key_file.is_some()
            || self.router_provider_token_file.is_some()
            || router_tls_any;
        if router_any && !self.is_configured() {
            return Err(config_error(
                "Partial router configuration: --router-bind, --router-directory, and --router-key-file must all be set together.",
            ));
        }
        if self.router_tls_cert_file.is_some() != self.router_tls_key_file.is_some() {
            return Err(config_error(
                "--router-tls-cert-file and --router-tls-key-file must be set together.",
            ));
        }
        if (self.router_tls_host.is_some() || self.router_client_ca_file.is_some())
            && self.router_tls_cert_file.is_none()
        {
            return Err(config_error(
                "--router-tls-host and --router-client-ca-file require --router-tls-cert-file and --router-tls-key-file.",
            ));
        }
        Ok(())
    }
}

fn config_error(message: &str) -> CodedError {
    CodedError::new(
        CODE_ROUTER_CONFIG,
        message.to_owned(),
        "Set the complete flag group or remove the partial flags.",
    )
}
