// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use crate::com::CLSID_GRDR_PROVIDER;
use crate::config::AmsiConfig;
use crate::registry::{delete_tree, set_string};

/// The class id in registry form, derived from the one `GUID` constant the COM entry points use.
fn clsid_text() -> String {
    let guid = &CLSID_GRDR_PROVIDER;
    let tail: String = guid
        .data4
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    let (clock, node) = tail.split_at(4);
    format!(
        "{{{:08X}-{:04X}-{:04X}-{clock}-{node}}}",
        guid.data1, guid.data2, guid.data3
    )
}

fn clsid_key() -> String {
    format!(r"SOFTWARE\Classes\CLSID\{}", clsid_text())
}

fn inproc_key() -> String {
    format!(r"{}\InprocServer32", clsid_key())
}

fn provider_key() -> String {
    format!(r"SOFTWARE\Microsoft\AMSI\Providers\{}", clsid_text())
}

/// Registers the COM class and the AMSI provider entry, and clears the crash history so an
/// administrator who re-registers starts from a clean state.
pub(crate) fn register(dll_path: &str, config: &AmsiConfig) -> Result<(), u32> {
    set_string(&clsid_key(), None, &config.display_name)?;
    set_string(&inproc_key(), None, dll_path)?;
    set_string(&inproc_key(), Some("ThreadingModel"), "Both")?;
    set_string(&provider_key(), None, &config.display_name)?;
    delete_tree(&config.state_subkey())
}

pub(crate) fn unregister() -> Result<(), u32> {
    let provider = delete_tree(&provider_key());
    let class = delete_tree(&clsid_key());
    provider.and(class)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_paths_follow_the_amsi_provider_layout() {
        assert_eq!(
            provider_key(),
            r"SOFTWARE\Microsoft\AMSI\Providers\{9D4B6C21-3E7A-4F8B-9C12-7A1E4D5B8F01}"
        );
        assert!(inproc_key().ends_with(r"\InprocServer32"));
        assert_eq!(clsid_text(), "{9D4B6C21-3E7A-4F8B-9C12-7A1E4D5B8F01}");
    }
}
