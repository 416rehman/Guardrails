// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `grdr release tuf`: the project TUF `binaries` metadata of a release, built once, signed by the
//! two custodian environments in turn, checked against the pinned root and published in order
//! (docs/design/22 sections 6.1 and 6.4, 24 section 10).

#[path = "release_tuf_build.rs"]
mod build;
#[path = "release_tuf_check.rs"]
mod check;
#[path = "release_tuf_confirm.rs"]
mod confirm;
#[path = "release_tuf_input.rs"]
mod input;
#[path = "release_tuf_sign.rs"]
mod sign;
#[path = "release_tuf_tree.rs"]
mod tree;

#[cfg(test)]
#[path = "release_tuf_tests.rs"]
mod tests;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand, ValueEnum};
use grdr_update::UpdateError;

use crate::airgap::AirgapCliError;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReleaseTufError {
    #[error("GRDR-RELEASE-0001: I/O failure on `{path}`: {detail}")]
    Io { path: String, detail: String },
    #[error("GRDR-RELEASE-0002: `{path}`: {detail}")]
    Input { path: String, detail: String },
    #[error("GRDR-RELEASE-0003: {0}")]
    Refused(String),
    #[error("GRDR-RELEASE-0004: `{file}` is {actual} bytes, over its budget of {limit} bytes")]
    Budget {
        file: String,
        actual: u64,
        limit: u64,
    },
    #[error(
        "GRDR-RELEASE-0005: {role} version {found} is not higher than the published {published}"
    )]
    VersionNotHigher {
        role: &'static str,
        found: u64,
        published: u64,
    },
    #[error("GRDR-RELEASE-0006: {0}")]
    Check(String),
    #[error("GRDR-RELEASE-0007: {0}")]
    Origin(String),
    #[error("{0}")]
    Update(#[from] UpdateError),
    #[error("{0}")]
    Config(#[from] AirgapCliError),
}

#[derive(Debug, Subcommand)]
pub enum ReleaseCommand {
    /// The project TUF metadata of a release.
    Tuf {
        #[command(subcommand)]
        action: TufCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum TufCommand {
    /// Build the unsigned metadata and the DSSE envelope of every `binaries` target of a release.
    Build(build::BuildArgs),
    /// List each `binaries` target of a built tree as `<sha256>  <asset name>`.
    Targets(TreeArgs),
    /// Add this key's signature, read from standard input, to one role of a built tree.
    Sign(sign::SignArgs),
    /// Check a signed tree against the pinned root, the budgets and the last published versions.
    Check(check::CheckArgs),
    /// List the files of a signed tree in the order they are published.
    Plan(TreeArgs),
    /// Wait until an origin serves every file of one publication stage.
    Confirm(confirm::ConfirmArgs),
}

#[derive(Debug, Args)]
pub struct TreeArgs {
    /// The metadata tree: `tuf/` for the roles and `targets/` for the DSSE envelopes.
    #[arg(long)]
    pub tree: PathBuf,
}

/// The TUF roles of the release chain that a custodian key can sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SignedRole {
    Binaries,
    Targets,
    Snapshot,
    Timestamp,
}

impl ReleaseTufError {
    pub(crate) fn io(path: &Path, detail: &str) -> Self {
        Self::Io {
            path: path.display().to_string(),
            detail: detail.to_owned(),
        }
    }

    pub(crate) fn input(path: &Path, detail: &str) -> Self {
        Self::Input {
            path: path.display().to_string(),
            detail: detail.to_owned(),
        }
    }
}

pub fn handle_release_command(cmd: ReleaseCommand) -> ExitCode {
    let ReleaseCommand::Tuf { action } = cmd;
    match run(action) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

fn run(action: TufCommand) -> Result<(), ReleaseTufError> {
    match action {
        TufCommand::Build(args) => build::run(&args),
        TufCommand::Targets(args) => tree::run_targets(&args.tree),
        TufCommand::Sign(args) => sign::run(&args),
        TufCommand::Check(args) => check::run(&args),
        TufCommand::Plan(args) => tree::run_plan(&args.tree),
        TufCommand::Confirm(args) => confirm::run(&args),
    }
}
