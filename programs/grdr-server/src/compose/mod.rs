// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The composition root: boots the process, then serves the targets `--target` selected.

mod boot;
mod serve;
mod tasks;

use std::process::ExitCode;

use crate::server_args::Args;

pub(crate) async fn run(args: Args) -> ExitCode {
    match boot::prepare(args).await {
        Ok(prepared) => serve::serve(prepared).await,
        Err(code) => code,
    }
}
