// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! `grdr-keys-pkcs11`: holds the server's root key in a hardware security module. It loads
//! the HSM vendor's PKCS#11 module in its own process and serves wrap, unwrap and rotate to
//! the server over a local Unix socket, so the vendor library never runs inside the server.

#[cfg(unix)]
mod hsm;
#[cfg(unix)]
mod rv;
#[cfg(unix)]
mod serve;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

const DEFAULT_KEY_LABEL: &str = "grdr-root";

#[derive(Debug, Parser)]
#[command(
    name = "grdr-keys-pkcs11",
    version,
    about = "Serves the server's HSM root key"
)]
struct Args {
    /// Unix socket the server connects to (the server's `keys.pkcs11_socket`).
    #[arg(long, env = "GRDR_KEYS_PKCS11_SOCKET")]
    socket: PathBuf,
    /// The HSM vendor's PKCS#11 module.
    #[arg(long, env = "GRDR_PKCS11_MODULE")]
    module: PathBuf,
    /// Label of the token that holds the root key.
    #[arg(long, env = "GRDR_PKCS11_TOKEN_LABEL")]
    token_label: String,
    /// Owner-only file holding the token's user PIN.
    #[arg(long, env = "GRDR_PKCS11_PIN_FILE")]
    pin_file: PathBuf,
    /// Label of the root key versions on the token; version 1 is created when none exists.
    #[arg(long, env = "GRDR_PKCS11_KEY_LABEL", default_value = DEFAULT_KEY_LABEL)]
    key_label: String,
    /// Further users allowed to connect, by uid; the helper's own user always may.
    #[arg(long, env = "GRDR_PKCS11_ALLOW_UIDS", value_delimiter = ',')]
    allow_uid: Vec<u32>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("grdr-keys-pkcs11: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
fn run(args: Args) -> Result<(), String> {
    use std::time::Duration;

    use cryptoki::types::AuthPin;
    use grdr_crypto::{KeyFileScope, read_verified_key_bytes};
    use grdr_peer_os::unix_peer::current_effective_ids;
    use grdr_schema::limits::load_embedded_limits;

    use crate::hsm::{HsmRoot, HsmSettings};
    use crate::serve::{ServeSettings, bind, serve};

    const MAX_PIN_BYTES: usize = 1_024;

    let limits = load_embedded_limits()
        .map_err(|e| format!("built-in limits are unreadable: {e}"))?
        .server
        .keys;
    let pin = read_verified_key_bytes(&args.pin_file, MAX_PIN_BYTES, KeyFileScope::User)
        .map_err(|e| format!("PIN file {} is unusable: {e}", args.pin_file.display()))?
        .ok_or_else(|| format!("PIN file {} does not exist", args.pin_file.display()))?;
    let pin = std::str::from_utf8(&pin)
        .map_err(|_| format!("PIN file {} is not UTF-8", args.pin_file.display()))?
        .trim_end_matches(['\r', '\n']);
    let (own_uid, _) =
        current_effective_ids().ok_or_else(|| "cannot read this process's user".to_owned())?;
    let mut allowed_uids = args.allow_uid;
    allowed_uids.push(own_uid);

    let root = HsmRoot::open(HsmSettings {
        module: args.module,
        token_label: args.token_label,
        pin: AuthPin::from(pin),
        key_label: args.key_label,
        max_versions: limits.max_root_key_versions,
    })
    .map_err(|e| e.to_string())?;
    let settings = ServeSettings {
        socket: args.socket,
        own_uid,
        allowed_uids,
        timeout: Duration::from_millis(limits.kms_request_timeout_ms.max(1)),
        max_frame_bytes: usize::try_from(limits.kms_max_response_bytes).unwrap_or(usize::MAX),
    };
    let listener = bind(&settings)?;
    eprintln!(
        "grdr-keys-pkcs11: serving {} on {}",
        root.key_ref(),
        settings.socket.display()
    );
    serve(&listener, &root, &settings);
    Ok(())
}

#[cfg(not(unix))]
fn run(_args: Args) -> Result<(), String> {
    Err("the PKCS#11 helper serves a Unix socket; run it on Linux".to_owned())
}
