// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[cfg(all(feature = "demo-seed", not(debug_assertions)))]
compile_error!(
    "The `demo-seed` feature is for development builds and cannot be enabled in a release build."
);

use std::process::ExitCode;

use clap::{CommandFactory as _, FromArgMatches as _};
use grdr_server::Args;
use grdr_server::server_run::{ServerLaunchArgs, run_server};

#[tokio::main]
async fn main() -> ExitCode {
    let brand = grdr_schema::brand::embedded().map_or(grdr_strings::BRAND_NAME, |b| {
        b.identity.product_name.as_str()
    });
    let matches = Args::command()
        .about(format!(
            "{brand} API server and isolated Operator Plane host"
        ))
        .get_matches();
    let args = match Args::from_arg_matches(&matches) {
        Ok(args) => args,
        Err(err) => err.exit(),
    };
    run_server(
        ServerLaunchArgs::from(args),
        &format!("{brand} Console and isolated Operator Plane listeners ready"),
    )
    .await
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use grdr_server::Args;

    #[cfg(not(feature = "demo-seed"))]
    #[test]
    fn release_flags_refuse_demo_seed() {
        assert!(Args::try_parse_from(["grdr-server", "--demo-seed"]).is_err());
    }

    #[cfg(feature = "demo-seed")]
    #[test]
    fn development_flags_accept_demo_seed() {
        let args = Args::try_parse_from(["grdr-server", "--demo-seed"]).expect("flags");
        assert!(args.demo_seed);
    }
}
