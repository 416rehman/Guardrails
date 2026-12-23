// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use grdr_bench::error::{CODE_BENCH_OUTPUT, CODE_BENCH_SERVER};
use grdr_bench::profile::{Plan, ProfileName};
use grdr_bench::report::Report;
use grdr_bench::{bus, cell, lake};
use grdr_model::CodedError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum SuiteChoice {
    S02,
    S03,
    S24,
    All,
}

#[derive(Parser)]
#[command(
    name = "grdr-bench",
    about = "Capacity benchmarks of the server (S-02, S-03, S-24)"
)]
struct Args {
    /// Which benchmark to run.
    #[arg(value_enum)]
    suite: SuiteChoice,

    /// `smoke` is CI-sized; `full` is for dedicated hardware.
    #[arg(long, value_enum, default_value = "smoke")]
    profile: ProfileName,

    /// Write the JSON report to this file instead of standard output.
    #[arg(long)]
    out: Option<PathBuf>,

    /// The `grdr-server` binary S-24 starts; by default the one next to this program.
    #[arg(long, env = "GRDR_BENCH_SERVER")]
    server: Option<PathBuf>,

    /// Exit with failure when a metric is over its budget.
    #[arg(long)]
    check: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args).await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("{}: {} {}", err.code, err.message, err.next_step);
            ExitCode::FAILURE
        }
    }
}

/// Runs the chosen suites and writes their reports; true when every metric is within budget or
/// `--check` is off.
async fn run(args: &Args) -> Result<bool, CodedError> {
    let plan = Plan::load(args.profile)?;
    let mut reports = Vec::new();
    if matches!(args.suite, SuiteChoice::S02 | SuiteChoice::All) {
        reports.push(lake::run(&plan)?);
    }
    if matches!(args.suite, SuiteChoice::S03 | SuiteChoice::All) {
        reports.push(bus::run(&plan)?);
    }
    if matches!(args.suite, SuiteChoice::S24 | SuiteChoice::All) {
        let binary = server_binary(args)?;
        reports.push(cell::run(&plan, &binary).await?);
    }
    write(&reports, args.out.as_deref())?;
    Ok(!args.check || reports.iter().all(|report| report.within_budget))
}

fn server_binary(args: &Args) -> Result<PathBuf, CodedError> {
    if let Some(path) = &args.server {
        return Ok(path.clone());
    }
    let exe = std::env::current_exe().map_err(|err| failed_server(&err))?;
    let name = format!("grdr-server{}", std::env::consts::EXE_SUFFIX);
    exe.parent()
        .map(|dir| dir.join(name))
        .ok_or_else(|| failed_server(&"the benchmark has no directory"))
}

fn failed_server(detail: &dyn std::fmt::Display) -> CodedError {
    CodedError::new(
        CODE_BENCH_SERVER,
        format!("The benchmark could not find the server: {detail}."),
        "Pass --server with the path of the grdr-server binary.",
    )
}

fn write(reports: &[Report], out: Option<&std::path::Path>) -> Result<(), CodedError> {
    let json = serde_json::to_string_pretty(reports).map_err(|err| output_error(&err))?;
    match out {
        Some(path) => std::fs::write(path, json).map_err(|err| output_error(&err)),
        None => {
            println!("{json}");
            Ok(())
        }
    }
}

fn output_error(err: &dyn std::fmt::Display) -> CodedError {
    CodedError::new(
        CODE_BENCH_OUTPUT,
        format!("The benchmark report could not be written: {err}."),
        "Check the output path.",
    )
}
