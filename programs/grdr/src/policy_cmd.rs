// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Policy authoring and revision commands.

mod apply;
mod inspect;
mod local;
mod offline;
mod query;
mod replay;
mod server;
mod server_ops;
mod server_review;
mod verify;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;

use crate::cli_commands::CliModeArg;
use crate::cli_inspect::OutputFlags;

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Show active policy layer, effective hash, and local revision history (or server changes).
    Status {
        #[arg(long)]
        context: Option<String>,
        #[command(flatten)]
        output: OutputFlags,
    },
    /// List active policy rules and modes.
    List {
        #[arg(long)]
        pack: Option<String>,
        #[arg(long)]
        context: Option<String>,
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Change a rule's enforcement Mode on the local device layer (or server PolicyChange).
    SetMode {
        /// Rule identifier (e.g. essentials.credential-stores).
        rule: String,
        /// Desired Mode (off, watch, ask, block).
        #[arg(value_enum, ignore_case = true)]
        mode: CliModeArg,
        #[arg(long, default_value = "")]
        reason: String,
        #[arg(long)]
        context: Option<String>,
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Format Cedar policy files losslessly (`--check` exits 1 if changes are needed).
    Fmt {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value_t = false)]
        check: bool,
        #[arg(long)]
        context: Option<String>,
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Compile and validate a local policy pack directory offline (or bundled Essentials).
    Check {
        path: Option<PathBuf>,
        #[arg(long)]
        context: Option<String>,
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Run a policy pack's tests/vectors.yaml suite offline (exits 1 on any failure).
    Test {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        context: Option<String>,
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Replay a draft pack over local history into the four evaluation buckets.
    Replay {
        #[arg(long)]
        draft: PathBuf,
        #[arg(long, default_value = "7d")]
        window: String,
        #[arg(long, value_enum, ignore_case = true)]
        mode: Option<CliModeArg>,
        #[arg(long)]
        history: Option<PathBuf>,
        #[arg(long)]
        context: Option<String>,
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Show semantic diff between active policy (or --base) and a draft pack.
    Diff {
        #[arg(long)]
        draft: Option<PathBuf>,
        #[arg(long)]
        base: Option<PathBuf>,
        #[arg(long)]
        context: Option<String>,
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Deterministically explain a policy rule in plain English.
    Explain {
        rule: String,
        #[arg(long)]
        draft: Option<PathBuf>,
        #[arg(long)]
        context: Option<String>,
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Apply a policy draft or change (`exit 3` proposal from agent lineage).
    Apply {
        #[arg(long)]
        draft: Option<PathBuf>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long, default_value = "")]
        reason: String,
        #[arg(long)]
        context: Option<String>,
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Roll back local policy as a new revision (on server context, cancels pending/rolling-out change only).
    Undo {
        #[arg(long)]
        to: Option<u64>,
        #[arg(long, default_value = "")]
        reason: String,
        #[arg(long)]
        context: Option<String>,
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Pull or reload active policy packs from local daemon or server context.
    Pull {
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        context: Option<String>,
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Scaffold a new local policy pack directory with manifest, Cedar rule, and test vectors.
    Init {
        #[arg(default_value = ".")]
        dir: PathBuf,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        context: Option<String>,
        #[command(flatten)]
        output: OutputFlags,
    },
}

impl PolicyCommand {
    pub(crate) const fn contract_verb(&self) -> &'static str {
        match self {
            Self::Status { .. } => "status",
            Self::List { .. } => "list",
            Self::SetMode { .. } => "set-mode",
            Self::Fmt { .. } => "fmt",
            Self::Check { .. } => "check",
            Self::Test { .. } => "test",
            Self::Replay { .. } => "replay",
            Self::Diff { .. } => "diff",
            Self::Explain { .. } => "explain",
            Self::Apply { .. } => "apply",
            Self::Undo { .. } => "undo",
            Self::Pull { .. } => "pull",
            Self::Init { .. } => "init",
        }
    }
}

pub(crate) fn handle_policy_command(cmd: PolicyCommand) -> ExitCode {
    match cmd {
        PolicyCommand::Status { context, output } => query::run_status(context, output),
        PolicyCommand::List {
            pack,
            context,
            output,
        } => query::run_list(pack, context, output),
        PolicyCommand::SetMode {
            rule,
            mode,
            reason,
            context,
            output,
        } => apply::run_set_mode(rule, mode, reason, context, output),
        PolicyCommand::Fmt {
            path,
            check,
            context,
            output,
        } => offline::run_fmt(path, check, context, output),
        PolicyCommand::Check {
            path,
            context,
            output,
        } => verify::run_check(path, context, output),
        PolicyCommand::Test {
            path,
            context,
            output,
        } => verify::run_test(path, context, output),
        PolicyCommand::Replay {
            draft,
            window,
            mode,
            history,
            context,
            output,
        } => replay::run_replay(draft, window, mode, history, context, output),
        PolicyCommand::Diff {
            draft,
            base,
            context,
            output,
        } => inspect::run_diff(draft, base, context, output),
        PolicyCommand::Explain {
            rule,
            draft,
            context,
            output,
        } => inspect::run_explain(rule, draft, context, output),
        PolicyCommand::Apply {
            draft,
            target,
            reason,
            context,
            output,
        } => apply::run_apply(draft, target, reason, context, output),
        PolicyCommand::Undo {
            to,
            reason,
            context,
            output,
        } => apply::run_undo(to, reason, context, output),
        PolicyCommand::Pull {
            out,
            context,
            output,
        } => query::run_pull(out, context, output),
        PolicyCommand::Init {
            dir,
            id,
            name,
            context,
            output,
        } => offline::run_init(dir, id, name, context, output),
    }
}

#[cfg(test)]
mod tests {
    use super::local::{
        PolicyTargetContext, parse_window_duration, resolve_policy_context,
        validate_policy_server_url,
    };

    #[test]
    fn parses_valid_windows_and_rejects_invalid_ones() {
        let (dur, days) = parse_window_duration("7d").expect("7d");
        assert_eq!(dur.as_secs(), 7 * 86_400);
        assert_eq!(days, 7);
        let (h_dur, h_days) = parse_window_duration("24h").expect("24h");
        assert_eq!(h_dur.as_secs(), 86_400);
        assert_eq!(h_days, 1);
        assert!(parse_window_duration("0d").is_err());
        assert!(parse_window_duration("-7d").is_err());
        assert!(parse_window_duration("500d").is_err());
        assert!(parse_window_duration("7w").is_err());
    }

    #[test]
    fn context_validation_allows_https_and_loopback_http_and_rejects_plaintext_remote() {
        assert_eq!(
            resolve_policy_context(None).expect("default"),
            PolicyTargetContext::Local
        );
        assert_eq!(
            resolve_policy_context(Some("local")).expect("local"),
            PolicyTargetContext::Local
        );
        assert!(validate_policy_server_url("https://api.guardrails.example").is_ok());
        assert!(validate_policy_server_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_policy_server_url("http://127.0.0.1:8080/path").is_err());
        assert!(validate_policy_server_url("http://127.0.0.1:8080?x=1").is_err());
        assert!(validate_policy_server_url("http://127.0.0.1:8080#frag").is_err());
        assert!(validate_policy_server_url("https://127.0.0.1:8443/sub").is_err());
        assert!(validate_policy_server_url("http://api.guardrails.example").is_err());
        assert!(validate_policy_server_url("https://169.254.169.254").is_err());
        assert!(validate_policy_server_url("https://user:pass@api.guardrails.example").is_err());
    }
}
