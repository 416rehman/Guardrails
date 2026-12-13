// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! `grdr-keys-pkcs11`: holds the server's root key in a hardware security module. It loads
//! the HSM vendor's PKCS#11 module in its own process and serves wrap, unwrap and rotate to
//! the server over a local Unix socket, so the vendor library never runs inside the server.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use grdr_ports::KeyError;

const DEFAULT_KEY_LABEL: &str = "grdr-root";

#[derive(Debug, Parser)]
#[command(
    name = "grdr-keys-pkcs11",
    version,
    about = "Serves the server's HSM root key"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Creates root key version 1 inside the HSM, once per root key, and prints its identity.
    Init(Token),
    /// Serves the root key to the server over a Unix socket.
    Serve(ServeArgs),
}

/// Where the root key lives.
#[derive(Debug, Args)]
struct Token {
    /// The HSM vendor's PKCS#11 module.
    #[arg(long, env = "GRDR_PKCS11_MODULE")]
    module: PathBuf,
    /// Label of the token that holds the root key.
    #[arg(long, env = "GRDR_PKCS11_TOKEN_LABEL")]
    token_label: String,
    /// Owner-only file holding the token's user PIN; read again at every login.
    #[arg(long, env = "GRDR_PKCS11_PIN_FILE")]
    pin_file: PathBuf,
    /// Label of the root key versions on the token.
    #[arg(long, env = "GRDR_PKCS11_KEY_LABEL", default_value = DEFAULT_KEY_LABEL)]
    key_label: String,
}

#[derive(Debug, Args)]
struct ServeArgs {
    #[command(flatten)]
    token: Token,
    /// Unix socket the server connects to: the `socket` of the server's `pkcs11` Keys back end.
    #[arg(long, env = "GRDR_KEYS_PKCS11_SOCKET")]
    socket: PathBuf,
    /// Further users allowed to connect, by uid (requires group access to the 0660 socket);
    /// the helper's own user always may.
    #[arg(long, env = "GRDR_PKCS11_ALLOW_UIDS", value_delimiter = ',')]
    allow_uid: Vec<u32>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("grdr-keys-pkcs11: {e} {}", e.error.next_step);
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
fn run(command: Command) -> Result<(), KeyError> {
    use std::time::Duration;

    use grdr_peer_os::unix_peer::current_effective_ids;
    use grdr_schema::limits::load_embedded_limits;

    use grdr_keys_pkcs11::hsm::{HsmRoot, HsmSettings};
    use grdr_keys_pkcs11::serve::{ServeSettings, bind, serve};

    let all_limits = load_embedded_limits().map_err(|e| {
        KeyError::invalid(
            format!("The built-in limits are unreadable: {e}."),
            "Reinstall grdr-keys-pkcs11 from a release.",
        )
    })?;
    let limits = all_limits.server.keys;
    let max_pin_bytes = usize::try_from(all_limits.airgap.max_key_file_bytes).unwrap_or(usize::MAX);
    let settings = |token: Token| HsmSettings {
        module: token.module,
        token_label: token.token_label,
        pin_file: token.pin_file,
        key_label: token.key_label,
        max_versions: limits.max_root_key_versions,
        max_pin_bytes,
    };
    match command {
        Command::Init(token) => {
            let key_ref = HsmRoot::init(settings(token))?;
            println!("{key_ref}");
            Ok(())
        }
        Command::Serve(args) => {
            let (own_uid, _) = current_effective_ids().ok_or_else(|| {
                KeyError::invalid(
                    "The helper cannot read its own user.",
                    "Run grdr-keys-pkcs11 as an ordinary service user.",
                )
            })?;
            let mut allowed_uids = args.allow_uid;
            allowed_uids.push(own_uid);
            let root = HsmRoot::open(settings(args.token))?;
            let serve_settings = ServeSettings {
                socket: args.socket,
                own_uid,
                allowed_uids,
                timeout: Duration::from_millis(limits.kms_request_timeout_ms.max(1)),
                max_frame_bytes: usize::try_from(limits.kms_max_response_bytes)
                    .unwrap_or(usize::MAX),
            };
            let listener = bind(&serve_settings)?;
            eprintln!(
                "grdr-keys-pkcs11: serving {} on {}",
                root.key_ref(),
                serve_settings.socket.display()
            );
            serve(&listener, &root, &serve_settings);
            Ok(())
        }
    }
}

#[cfg(not(unix))]
fn run(_command: Command) -> Result<(), KeyError> {
    Err(KeyError::invalid(
        "The PKCS#11 helper serves a Unix socket.",
        "Run grdr-keys-pkcs11 on Linux.",
    ))
}
