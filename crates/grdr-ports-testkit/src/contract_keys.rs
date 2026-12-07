// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared `KeyPort` contract every root key back end must pass.

use grdr_ports::{KeyFailure, KeyPort, RootBinding, WrappedRootSecret};

const SECRET: &[u8; 32] = b"contract-kek-material-32-bytes!!";
const BINDING: &RootBinding<'static> = &RootBinding {
    organisation: "org-contract",
    kek_version: 1,
};
const OTHER_ORG: &RootBinding<'static> = &RootBinding {
    organisation: "org-other",
    kek_version: 1,
};
const OTHER_VERSION: &RootBinding<'static> = &RootBinding {
    organisation: "org-contract",
    kek_version: 2,
};

pub fn assert_key_port_contract(port: &dyn KeyPort) -> Result<(), String> {
    let wrapped = port.root_wrap(BINDING, SECRET).map_err(|e| e.to_string())?;
    if wrapped.backend != port.backend() || wrapped.key_ref != port.key_ref() {
        return Err("wrapped secret does not name the wrapping root key".into());
    }
    if wrapped
        .ciphertext
        .as_bytes()
        .windows(SECRET.len())
        .any(|w| w == SECRET)
    {
        return Err("wrapped secret contains the plaintext".into());
    }
    let opened = port
        .root_unwrap(BINDING, &wrapped)
        .map_err(|e| e.to_string())?;
    if opened.expose() != SECRET {
        return Err("unwrap did not return the wrapped secret".into());
    }

    let again = port.root_wrap(BINDING, SECRET).map_err(|e| e.to_string())?;
    if again.ciphertext == wrapped.ciphertext {
        return Err("two wraps of one secret produced identical ciphertext".into());
    }

    expect_failure(
        port,
        OTHER_ORG,
        &wrapped,
        KeyFailure::Integrity,
        "another organisation",
    )?;
    expect_failure(
        port,
        OTHER_VERSION,
        &wrapped,
        KeyFailure::Integrity,
        "another KEK version",
    )?;
    let mut tampered = wrapped.clone();
    tampered.ciphertext = flip_payload_char(&wrapped.ciphertext);
    expect_failure(
        port,
        BINDING,
        &tampered,
        KeyFailure::Integrity,
        "tampered ciphertext",
    )?;
    let mut foreign = wrapped.clone();
    foreign.key_ref = format!("{}-foreign", wrapped.key_ref);
    expect_failure(
        port,
        BINDING,
        &foreign,
        KeyFailure::Invalid,
        "foreign key_ref",
    )?;

    let first = port.rotate_root().map_err(|e| e.to_string())?;
    let second = port.rotate_root().map_err(|e| e.to_string())?;
    if second <= first {
        return Err("rotate_root did not advance the root key version".into());
    }
    let after = port.root_wrap(BINDING, SECRET).map_err(|e| e.to_string())?;
    let old = port
        .root_unwrap(BINDING, &wrapped)
        .map_err(|e| e.to_string())?;
    let new = port
        .root_unwrap(BINDING, &after)
        .map_err(|e| e.to_string())?;
    if old.expose() != SECRET || new.expose() != SECRET {
        return Err("root rotation broke unwrap of earlier or later versions".into());
    }
    Ok(())
}

fn expect_failure(
    port: &dyn KeyPort,
    binding: &RootBinding<'_>,
    wrapped: &WrappedRootSecret,
    want: KeyFailure,
    case: &str,
) -> Result<(), String> {
    match port.root_unwrap(binding, wrapped) {
        Ok(_) => Err(format!("{case}: unwrap succeeded")),
        Err(e) if e.failure == want => Ok(()),
        Err(e) => Err(format!(
            "{case}: expected {want:?}, got {:?} ({e})",
            e.failure
        )),
    }
}

/// Changes one fully significant base64 character two thirds into the envelope.
fn flip_payload_char(s: &str) -> String {
    let mut chars: Vec<char> = s.chars().collect();
    let at = chars.len().saturating_mul(2) / 3;
    if let Some(c) = chars.get_mut(at) {
        *c = if *c == 'A' { 'B' } else { 'A' };
    }
    chars.into_iter().collect()
}
