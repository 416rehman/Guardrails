// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod cells;
mod replay;
mod score;

use std::env;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use grdr_agents::BuildingBlockCatalogue;
use grdr_model::CodedError;

use cells::{Partition, Suite};

const MAX_SUITE_BYTES: u64 = 256 * 1024;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", error.display_line());
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), CodedError> {
    let mut args = env::args_os().skip(1);
    let command = args.next();
    if command
        .as_deref()
        .is_some_and(|command| command == "--replay-client")
    {
        return replay::run_client(args).map_err(|_| replay::workload_error());
    }
    let value = args.next();
    if args.next().is_some() {
        return Err(usage());
    }
    if command
        .as_deref()
        .is_some_and(|command| command == "--exec-tool")
        && value.is_none()
    {
        return Ok(());
    }
    let public = Suite::parse(include_bytes!("public.json"))?;
    let (suite, partition) = match (command.as_deref(), value) {
        (None, None) => (public, Partition::Public),
        (Some(command), Some(path)) if command == "--held-out" => {
            let held_out = read_suite(Path::new(&path))?;
            held_out.check_disjoint(&public)?;
            (held_out, Partition::HeldOut)
        }
        _ => return Err(usage()),
    };

    let catalogue = BuildingBlockCatalogue::embedded()?;
    let lab = replay::Lab::new()?;
    let mut report = score::Report::new(partition);
    for cell in suite.cells {
        for _ in 0..suite.runs_per_cell {
            let sample = lab.run(&cell, &catalogue)?;
            report.record(&cell, sample);
        }
    }
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &report.finish()).map_err(|_| report_error())?;
    stdout.write_all(b"\n").map_err(|_| report_error())
}

fn read_suite(path: &Path) -> Result<Suite, CodedError> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| {
            file.take(MAX_SUITE_BYTES.saturating_add(1))
                .read_to_end(&mut bytes)
        })
        .map_err(|_| cells::invalid_suite("could not read the held-out suite"))?;
    if u64::try_from(bytes.len()).map_or(true, |size| size > MAX_SUITE_BYTES) {
        return Err(cells::invalid_suite(
            "the held-out suite exceeds the size limit",
        ));
    }
    Suite::parse(&bytes)
}

fn usage() -> CodedError {
    CodedError::new(
        "GRDR-DISC-0100",
        "invalid recall runner arguments",
        "Run discovery_recall with no arguments or with --held-out <suite.json>.",
    )
}

fn report_error() -> CodedError {
    CodedError::new(
        "GRDR-DISC-0103",
        "could not write the recall report",
        "Check stdout.",
    )
}

#[cfg(test)]
mod tests;
