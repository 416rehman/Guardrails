// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! WSL2 guest helper. `grdr_wsl.dll` starts it inside the utility VM with
//! `--enroll-stdin --vsock-port <port> --timeout-ms <ms> --session-id <id>` and writes the
//! single-use enrollment token to stdin. The helper forwards the token and the WSL session id
//! to the host daemon in one `GWSL` frame over `AF_VSOCK`. Once the host accepted it, the
//! helper tells the plug-in, keeps the connection and streams the events of the Linux sensor
//! until the connection ends. Any fault is a non-zero exit so WSL keeps booting.

#[cfg(target_os = "linux")]
mod enroll;
#[cfg(target_os = "linux")]
mod stream;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    match enroll::run(std::env::args().skip(1)) {
        Ok(guest) => stream::run(guest),
        Err(code) => code,
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("GRDR-WINSENS-0008: the WSL guest helper runs only inside a Linux guest");
    std::process::ExitCode::FAILURE
}
