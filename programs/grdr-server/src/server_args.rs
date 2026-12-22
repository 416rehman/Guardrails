// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use clap::Parser;

use crate::auth::SecretToken;
use crate::boot_config::BootFlags;
use crate::server_run::ServerLaunchArgs;

#[derive(Parser)]
#[command(name = "grdr-server")]
// grdr:allow-s4 clap parses independent CLI flags
pub struct Args {
    #[command(flatten)]
    pub boot: BootFlags,

    /// Optional runtime limits contract for federation.
    #[arg(long, env = "GRDR_FEDERATION_LIMITS_FILE")]
    pub federation_limits_file: Option<PathBuf>,

    #[arg(long, env = "GRDR_POSTGRES_DSN", hide_env_values = true)]
    pub postgres_dsn: Option<SecretToken>,

    /// The operator realm's PostgreSQL connection, which logs in as the `grdr_operator` role,
    /// the only one granted `operator_kv`.
    #[arg(long, env = "GRDR_OPERATOR_POSTGRES_DSN", hide_env_values = true)]
    pub operator_postgres_dsn: Option<SecretToken>,

    /// Read a separate PostgreSQL migration DSN from stdin at boot.
    #[arg(long, conflicts_with_all = ["apply_outbox_config", "memory", "provision_outbox_secret"])]
    pub postgres_migration_dsn_stdin: bool,

    /// Apply the destinations file to the shared delivery queue and exit.
    #[arg(long, conflicts_with_all = ["postgres_migration_dsn_stdin", "memory", "provision_outbox_secret"])]
    pub apply_outbox_config: bool,

    /// Store one outbox SecretRef value (read from stdin) in the OS keystore, then exit.
    #[arg(long, value_name = "ORG:KEY")]
    pub provision_outbox_secret: Option<String>,

    #[arg(long, default_value_t = false)]
    pub memory: bool,

    /// JSON file defining the browser sign-in configuration for each listener.
    #[arg(long, env = "GRDR_BROWSER_AUTH_FILE")]
    pub browser_auth_file: Option<PathBuf>,

    /// Acknowledge that memory storage drops queued deliveries on restart.
    #[arg(long)]
    pub ephemeral_outbox: bool,

    /// Seed sample devices, integrations and browser policies. Development builds only.
    #[cfg(feature = "demo-seed")]
    #[arg(long, default_value_t = false)]
    pub demo_seed: bool,

    #[arg(long, env = "GRDR_API_TOKEN", hide_env_values = true)]
    pub api_token: Option<SecretToken>,

    #[arg(long, env = "GRDR_OPERATOR_TOKEN", hide_env_values = true)]
    pub operator_token: Option<SecretToken>,

    /// The console's https address, the base of the links in chat and paging alerts.
    #[arg(long, env = "GRDR_CONSOLE_URL")]
    pub console_url: Option<String>,

    #[arg(long, env = "GRDR_ENROLL_TOKEN", hide_env_values = true)]
    pub enroll_token: Option<SecretToken>,

    #[arg(long, env = "GRDR_OPERATOR_CORS_ORIGINS", value_delimiter = ',')]
    pub operator_cors_origins: Vec<String>,

    #[arg(long, env = "GRDR_TRUSTED_PROXIES", value_delimiter = ',')]
    pub trusted_proxies: Vec<String>,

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
    pub max_body_bytes: Option<usize>,
}

impl From<Args> for ServerLaunchArgs {
    fn from(args: Args) -> Self {
        Self {
            boot: args.boot,
            federation_limits_file: args.federation_limits_file,
            postgres_dsn: args.postgres_dsn,
            operator_postgres_dsn: args.operator_postgres_dsn,
            postgres_migration_dsn_stdin: args.postgres_migration_dsn_stdin,
            apply_outbox_config: args.apply_outbox_config,
            provision_outbox_secret: args.provision_outbox_secret,
            memory: args.memory,
            browser_auth_file: args.browser_auth_file,
            ephemeral_outbox: args.ephemeral_outbox,
            #[cfg(feature = "demo-seed")]
            demo_seed: args.demo_seed,
            api_token: args.api_token,
            operator_token: args.operator_token,
            console_url: args.console_url,
            enroll_token: args.enroll_token,
            operator_cors_origins: args.operator_cors_origins,
            trusted_proxies: args.trusted_proxies,
            trusted_org_signers: args.trusted_org_signers,
            max_body_bytes: args.max_body_bytes,
        }
    }
}
