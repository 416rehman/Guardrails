// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use crate::auth::SecretToken;
use clap::Parser;

use crate::boot_config::BootFlags;
use crate::router::RouterFlags;
use crate::targets::TargetChoice;

#[derive(Parser)]
#[command(
    name = "grdr-server",
    about = "API server and isolated Operator Plane host"
)]
// grdr:allow-s4 clap parses independent CLI flags
pub(crate) struct Args {
    #[command(flatten)]
    pub(crate) boot: BootFlags,

    /// The target this process runs: `all`, or one of the targets declared in
    /// `contracts/architecture.toml` (decide, approve, ingest, control, store, notify, operator,
    /// query, api, router).
    #[arg(long, env = "GRDR_TARGET", default_value = "all", value_parser = TargetChoice::parse)]
    pub(crate) target: TargetChoice,

    #[command(flatten)]
    pub(crate) router: RouterFlags,

    /// Optional runtime limits contract for federation.
    #[arg(long, env = "GRDR_FEDERATION_LIMITS_FILE")]
    pub(crate) federation_limits_file: Option<PathBuf>,

    #[arg(long, env = "GRDR_POSTGRES_DSN", hide_env_values = true)]
    pub(crate) postgres_dsn: Option<SecretToken>,

    /// The operator realm's PostgreSQL connection, which logs in as the `grdr_operator` role,
    /// the only one granted `operator_kv`.
    #[arg(long, env = "GRDR_OPERATOR_POSTGRES_DSN", hide_env_values = true)]
    pub(crate) operator_postgres_dsn: Option<SecretToken>,

    /// Read a separate PostgreSQL migration DSN from stdin at boot.
    #[arg(long, conflicts_with_all = ["apply_outbox_config", "memory", "provision_outbox_secret"])]
    pub(crate) postgres_migration_dsn_stdin: bool,

    /// Apply the destinations file to the shared delivery queue and exit.
    #[arg(long, conflicts_with_all = ["postgres_migration_dsn_stdin", "memory", "provision_outbox_secret"])]
    pub(crate) apply_outbox_config: bool,

    /// Store one outbox SecretRef value (read from stdin) in the OS keystore, then exit.
    #[arg(long, value_name = "ORG:KEY")]
    pub(crate) provision_outbox_secret: Option<String>,

    #[arg(long, default_value_t = false)]
    pub(crate) memory: bool,

    /// JSON file defining the browser sign-in configuration for each listener.
    #[arg(long, env = "GRDR_BROWSER_AUTH_FILE")]
    pub(crate) browser_auth_file: Option<PathBuf>,

    /// Acknowledge that memory storage drops queued deliveries on restart.
    #[arg(long)]
    pub(crate) ephemeral_outbox: bool,

    /// Seed sample devices, integrations and browser policies. Development builds only.
    #[cfg(feature = "demo-seed")]
    #[arg(long, default_value_t = false)]
    pub(crate) demo_seed: bool,

    #[arg(long, env = "GRDR_API_TOKEN", hide_env_values = true)]
    pub(crate) api_token: Option<SecretToken>,

    #[arg(long, env = "GRDR_OPERATOR_TOKEN", hide_env_values = true)]
    pub(crate) operator_token: Option<SecretToken>,

    /// The console's https address, the base of the links in chat and paging alerts.
    #[arg(long, env = "GRDR_CONSOLE_URL")]
    pub(crate) console_url: Option<String>,

    #[arg(long, env = "GRDR_ENROLL_TOKEN", hide_env_values = true)]
    pub(crate) enroll_token: Option<SecretToken>,

    #[arg(long, env = "GRDR_OPERATOR_CORS_ORIGINS", value_delimiter = ',')]
    pub(crate) operator_cors_origins: Vec<String>,

    #[arg(long, env = "GRDR_TRUSTED_PROXIES", value_delimiter = ',')]
    pub(crate) trusted_proxies: Vec<String>,

    /// An organisation key this server trusts to sign offline policy bundles, as
    /// `policy-bundle:<key id>=<base64 public key>`; repeat for more.
    #[arg(
        long = "trusted-org-signer",
        env = "GRDR_TRUSTED_ORG_SIGNERS",
        value_delimiter = ';',
        value_name = "SPEC"
    )]
    pub(crate) trusted_org_signers: Vec<String>,

    /// Largest request body the API listeners read; `server.rest.max_body_bytes` in
    /// `contracts/limits.toml` when unset.
    #[arg(long, env = "GRDR_MAX_BODY_BYTES")]
    pub(crate) max_body_bytes: Option<usize>,
}

impl Args {
    pub(crate) fn parse_branded() -> Self {
        let brand = grdr_schema::brand::embedded().map_or(grdr_strings::BRAND_NAME, |b| {
            b.identity.product_name.as_str()
        });
        let about = format!("{brand} API server and isolated Operator Plane host");
        let cmd = <Self as clap::CommandFactory>::command().about(about);
        let matches = cmd.get_matches();
        <Self as clap::FromArgMatches>::from_arg_matches(&matches).unwrap_or_else(|err| err.exit())
    }
}
