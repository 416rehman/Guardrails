// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Helper modules for `grdr-keys-pkcs11`.

#[cfg(unix)]
pub mod gcm;
#[cfg(unix)]
pub mod hsm;
#[cfg(unix)]
pub mod pin;
#[cfg(unix)]
pub mod rv;
#[cfg(unix)]
pub mod serve;
#[cfg(unix)]
pub mod table;
