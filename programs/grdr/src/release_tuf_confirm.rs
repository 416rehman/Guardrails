// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `grdr release tuf confirm`: the next stage of a release is written only after an origin serves
//! every file of the previous one, so no published file names a file the origin does not have.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::Args;

use super::ReleaseTufError;
use super::tree::{PublishStage, TufTree};
use crate::airgap::airgap_mirror_origin::{MirrorHttpPolicy, MirrorOrigin};
use crate::airgap_limits::airgap_limits;

#[derive(Debug, Args)]
pub struct ConfirmArgs {
    /// The signed tree being published.
    #[arg(long)]
    tree: PathBuf,
    /// The stage whose files the origins must serve.
    #[arg(long, value_enum)]
    stage: PublishStage,
    /// An origin to ask: an `https://` base URL or a directory. Repeat for each origin.
    #[arg(long = "origin", required = true)]
    origins: Vec<String>,
}

pub(super) struct Patience {
    pub(super) timeout: Duration,
    pub(super) poll: Duration,
}

pub(super) fn run(args: &ConfirmArgs) -> Result<(), ReleaseTufError> {
    let limits = &grdr_schema::limits::embedded_limits()
        .map_err(|e| ReleaseTufError::Check(e.to_string()))?
        .release_tuf;
    let http_timeout = Duration::from_secs(airgap_limits()?.mirror_http_timeout_s);
    let origins = args
        .origins
        .iter()
        .map(|spec| {
            MirrorOrigin::open_with_policy(spec, http_timeout, MirrorHttpPolicy::default())
                .map(|origin| (spec.as_str(), origin))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let tree = TufTree::read(&args.tree)?;
    let files: Vec<_> = tree
        .files()?
        .into_iter()
        .filter(|file| file.stage == args.stage)
        .collect();
    let patience = Patience {
        timeout: Duration::from_secs(limits.origin_confirm_timeout_s),
        poll: Duration::from_secs(limits.origin_confirm_poll_s),
    };
    for (spec, origin) in &origins {
        for file in &files {
            wait_until_served(spec, origin, &file.path, &file.bytes, &patience)?;
        }
    }
    println!(
        "{} file(s) of the {:?} stage are served by {} origin(s)",
        files.len(),
        args.stage,
        origins.len()
    );
    Ok(())
}

pub(super) fn wait_until_served(
    spec: &str,
    origin: &MirrorOrigin,
    path: &str,
    expected: &[u8],
    patience: &Patience,
) -> Result<(), ReleaseTufError> {
    let cap = airgap_limits()?.max_meta_json_bytes;
    let started = Instant::now();
    loop {
        if origin
            .read(path, cap)?
            .is_some_and(|served| served == expected)
        {
            return Ok(());
        }
        if started.elapsed() >= patience.timeout {
            return Err(ReleaseTufError::Origin(format!(
                "`{spec}` did not serve `{path}` with the published bytes within {} seconds",
                patience.timeout.as_secs()
            )));
        }
        std::thread::sleep(patience.poll);
    }
}
