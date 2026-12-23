// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use grdr_interface_gen::{RunMode, run};

#[derive(Debug, Parser)]
#[command(
    name = "grdr-interface-gen",
    about = "Generate typed Rust, Web, and packaging artifacts from contracts/interface/"
)]
struct Cli {
    /// Repository root containing contracts/interface/
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// Verify checked-in generated files match contracts/interface/ without writing
    #[arg(long)]
    check: bool,
    /// Render deploy/packaging and deploy/helm templates into this output directory
    #[arg(long)]
    render_packaging: Option<PathBuf>,
    /// Override brand manifest path when rendering packaging templates
    #[arg(long)]
    brand: Option<PathBuf>,
    /// Package version substituted for @version@ when rendering packaging templates
    #[arg(long, default_value = env!("CARGO_PKG_VERSION"))]
    pkg_version: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(out_dir) = cli.render_packaging {
        let brand_path = cli
            .brand
            .unwrap_or_else(|| cli.root.join(grdr_schema::brand::MANIFEST_PATH));
        let raw = match std::fs::read_to_string(&brand_path) {
            Ok(raw) => raw,
            Err(err) => {
                eprintln!("read {}: {err}", brand_path.display());
                return ExitCode::FAILURE;
            }
        };
        let brand = match grdr_schema::BrandManifest::parse(&raw) {
            Ok(brand) => brand,
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::FAILURE;
            }
        };
        return match grdr_wire::packaging_render::render_packaging_tree(
            &cli.root,
            &brand,
            &cli.pkg_version,
            &out_dir,
        ) {
            Ok(files) => {
                println!(
                    "Rendered {} packaging artifact(s) into {}.",
                    files.len(),
                    out_dir.display()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        };
    }
    let mode = if cli.check {
        RunMode::Check
    } else {
        RunMode::Write
    };
    match run(&cli.root, mode) {
        Ok(paths) => {
            let verb = if cli.check { "Verified" } else { "Generated" };
            println!("{verb} {} interface artifact(s).", paths.len());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}
