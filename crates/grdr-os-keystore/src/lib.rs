// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Non-exportable signing keys held by the operating system: TPM 2.0 through CNG or
//! `/dev/tpmrm0`, and the Secure Enclave, with an owner-only file key where none is usable
//! (`docs/design/22` sections 4.3 and 7.4).

pub mod device_key_linux;
mod device_key_linux_tpm2;
mod device_key_macos;
#[cfg(target_os = "macos")]
mod device_key_macos_access;
mod device_key_software;
mod device_key_tpm_rc;
mod device_key_verify;
#[cfg(windows)]
mod device_key_windows;
#[cfg(windows)]
mod device_key_windows_cng;
pub mod device_keystore;
mod redact;
