// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

pub trait TlsCaKeys {
    fn store_ca_key(&self, pkcs8: &[u8]) -> Result<(), String>;
}
