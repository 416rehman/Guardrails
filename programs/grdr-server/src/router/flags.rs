// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use clap::Args;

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

    /// Identifier of this cell; a request for an organisation the directory places elsewhere is
    /// answered with 421.
    #[arg(long, env = "GRDR_CELL_ID", requires_all = ["cell_router_url", "cell_router_key"])]
    pub(crate) cell_id: Option<String>,

    /// Origin of the router this cell asks which cell hosts an organisation.
    #[arg(long, env = "GRDR_CELL_ROUTER_URL")]
    pub(crate) cell_router_url: Option<String>,

    /// Base64 Ed25519 public key that verifies the router's routes.
    #[arg(long, env = "GRDR_CELL_ROUTER_KEY")]
    pub(crate) cell_router_key: Option<String>,
}

impl RouterFlags {
    /// True when the operator set up a router, so `all` includes the `router` target.
    pub(crate) fn is_configured(&self) -> bool {
        self.router_bind.is_some() && !self.router_directory.is_empty()
    }
}
