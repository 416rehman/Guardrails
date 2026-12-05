// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Every visible string of the desktop console is a language token (D-69); these read one in the
//! language the person picked.

use grdr_strings::MessageKey;
use grdr_ui_model::{detect_locale, say};

/// The token's text with no arguments.
#[must_use]
pub fn tr(key: MessageKey) -> String {
    say(detect_locale(), key, &[])
}

/// The token's text with its named arguments filled in.
#[must_use]
pub fn tr_with(key: MessageKey, args: &[(&str, &str)]) -> String {
    say(detect_locale(), key, args)
}
